"""Route contracts against a recording, loopback-only synthetic service."""
import contextlib
import http.client
import json
import unittest

from semantic_fixture import snapshot
from test_loopback import Upstream, request, service


def route(operation, key_type):
    key = dict(type=key_type, required=True)
    row = dict(type="object", fields={
        "label": dict(type="string", required=True, max_length=4),
        "active": dict(type="boolean"),
    })
    rows = dict(type="array", items=row, max_items=2)
    fields = dict(record=key)
    if operation == "write":
        fields["changes"] = dict(rows, required=True)
    return dict(method="POST", path="/" + operation, semantic=dict(
        operation=operation,
        decisions=dict(object_key="record", granted_key="granted"),
        request_fields=fields,
        response_fields=dict(record=key, granted=dict(type="boolean", required=True), rows=rows),
        error_fields=dict(message=dict(type="string", required=True, max_length=16)),
    ))


@contextlib.contextmanager
def records(mode="enforce", key_type="string"):
    seen = []
    replies = {}

    class RecordingService(Upstream):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, raw))
            target = json.loads(raw)["record"]
            status, body = replies.get((self.path, target), (200, dict(record=target, granted=True)))
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("X-Fixture", "upstream")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    routes = [route(name, key_type) for name in ("read", "write")]
    with service(mode, access_routes=routes, handler=RecordingService) as (port, sock, _):
        def post(path, body, session="p0-session"):
            headers = {"Content-Type": "application/json", "Authorization": "Fixture " + session}
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                return request(client, path, body=raw, headers=headers)

        yield post, sock, seen, replies


class P0Contract(unittest.TestCase):
    def test_unseen_read_is_rechecked_but_read_grant_cannot_free_a_write(self):
        with records() as (post, sock, seen, replies):
            for path in ("/read", "/write"):
                for target in ("order-1", "order-2", "order-3"):
                    replies[path, target] = 200, dict(record=target, granted=False)
                    payload = dict(record=target)
                    if path == "/write":
                        payload["changes"] = [dict(label="test")]
                    code, _, body = post(path, payload)
                    self.assertEqual(code, 200)
                    self.assertFalse(json.loads(body)["granted"])
                if path == "/read":
                    code, _, body = post(path, dict(record="order-4"))
                    self.assertEqual(code, 200)
                    self.assertTrue(json.loads(body)["granted"])

            write = dict(record="order-4", changes=[dict(label="test")])
            self.assertEqual(post("/write", write)[0], 403)
            self.assertEqual([path for path, _ in seen], ["/read"] * 4 + ["/write"] * 3)
            state = snapshot(sock)
            self.assertEqual(state["metrics"]["forwarded_requests"], len(seen))
            read, write = state["sequences"]
            self.assertEqual((read["denied_decisions"], write["denied_decisions"]), (3, 3))
            self.assertEqual((read["initial_rejected"], write["initial_rejected"]), (0, 1))
            self.assertEqual(write["prior_grant_rechecks"], 0)

    def test_mixed_writes_remain_observational(self):
        with records() as (post, sock, seen, replies):
            for target in ("order-1", "order-2", "order-3"):
                replies["/write", target] = 200, dict(record=target, granted=False)
            for target in ("order-1", "note-1", "order-2", "note-2", "order-3", "order-4"):
                payload = dict(record=target, changes=[dict(label="edit")])
                code, _, body = post("/write", payload)
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["granted"], ("/write", target) not in replies)
            self.assertEqual(len(seen), 6)
            write = snapshot(sock)["sequences"][1]
            self.assertEqual(write["denied_decisions"], 3)
            self.assertEqual(write["initial_rejected"], 0)

    def test_integer_keys_do_not_coerce_text_or_unpaired_responses(self):
        with records(key_type="integer") as (post, sock, seen, replies):
            self.assertEqual(post("/read", dict(record=73))[0], 200)
            self.assertEqual(post("/read", dict(record="73"))[0], 400)
            replies["/read", 73] = 200, dict(record=74, granted=False)
            self.assertEqual(post("/read", dict(record=73))[0], 502)
            self.assertEqual(len(seen), 2)
            self.assertEqual(snapshot(sock)["sequences"][0]["denied_decisions"], 0)

    def test_changed_service_grant_recovers_an_opaque_record(self):
        with records() as (post, sock, seen, replies):
            for target in ("kP91Z", "a7VqT", "Xn6wQ"):
                replies["/read", target] = 200, dict(record=target, granted=False)
                self.assertEqual(post("/read", dict(record=target))[0], 200)
            self.assertEqual(snapshot(sock)["sequences"][0]["episodes"], 1)
            del replies["/read", "kP91Z"]
            code, _, body = post("/read", dict(record="kP91Z"))
            self.assertEqual(code, 200)
            self.assertTrue(json.loads(body)["granted"])
            self.assertEqual(len(seen), 4)
            self.assertEqual(snapshot(sock)["sequences"][0]["recovered"], 1)

    def test_only_valid_writes_reach_service_with_original_bytes(self):
        with records() as (post, sock, seen, _):
            valid = b'{ "record": "order-1", "changes": [{"label":"OK","active":false}] }\n'
            self.assertEqual(post("/write", valid)[0], 200)
            self.assertEqual(post("/read", valid)[0], 400)
            invalid = [
                {},
                dict(changes=[{"label": "OK"}], extra="input-marker"),
                dict(changes=[{"label": "OK", "extra": "input-marker"}]),
                dict(changes=[{"active": True}]),
                dict(changes=[{"label": "OK", "active": 1}]),
                dict(changes=[{"label": "가나"}]),
                dict(changes=[{"label": "a"}] * 3),
            ]
            for fields in invalid:
                with self.subTest(fields=fields):
                    status, _, body = post("/write", dict(record="order-1", **fields))
                    self.assertEqual(status, 400)
                    self.assertNotIn(b"input-marker", body)
            self.assertEqual(seen, [("/write", valid)])
            state = snapshot(sock)
            self.assertEqual(state["metrics"]["forwarded_requests"], 1)
            read, write = state["route_security"]
            self.assertEqual(read["blocked_requests"], 1)
            self.assertEqual(write["blocked_requests"], len(invalid))
            self.assertNotIn("input-marker", json.dumps(state))

    def test_separate_success_and_error_envelopes_do_not_leak_rejected_responses(self):
        with records() as (post, sock, seen, replies):
            ok = dict(record="order-1", granted=True, rows=[dict(label="one"), dict(label="two")])
            for status, expected in [(200, ok), (404, dict(message="absent")), (503, dict(message="busy"))]:
                replies["/read", "order-1"] = status, expected
                code, headers, body = post("/read", dict(record="order-1"))
                self.assertEqual((code, json.loads(body)), (status, expected))
                self.assertEqual(headers["X-Fixture"], "upstream")

            invalid = [
                (200, dict(ok, record="order-2")),
                (200, dict(ok, rows=[dict(label="a", extra="output-marker")])),
                (200, dict(ok, rows=[dict(label="a")] * 3)),
                (200, dict(ok, granted="yes")),
                (200, dict(message="absent")),
                (404, dict(record="order-1", granted=False)),
                (503, dict(message="busy", detail="output-marker")),
            ]
            for status, payload in invalid:
                with self.subTest(status=status, payload=payload):
                    replies["/read", "order-1"] = status, payload
                    code, headers, body = post("/read", dict(record="order-1"))
                    self.assertEqual(code, 502)
                    self.assertNotIn("X-Fixture", headers)
                    self.assertEqual(body, b"Invalid upstream response\n")
            state = snapshot(sock)
            self.assertEqual(len(seen), 3 + len(invalid))
            self.assertEqual(state["metrics"]["forwarded_requests"], len(seen))
            self.assertEqual(state["route_security"][0]["blocked_responses"], len(invalid))
            self.assertEqual(state["sequences"][0]["denied_decisions"], 0)
            for marker in ("output-marker", "order-1", "p0-session"):
                self.assertNotIn(marker, json.dumps(state))

    def test_observation_records_both_directions_without_changing_traffic(self):
        with records("observe") as (post, sock, seen, replies):
            raw = b'{"record":"sample","extra":"input-marker"}'
            error = dict(message="busy", detail="output-marker")
            replies["/write", "sample"] = 503, error
            status, _, body = post("/write", raw)
            self.assertEqual(seen, [("/write", raw)])
            self.assertEqual((status, body), (503, json.dumps(error).encode()))
            state = snapshot(sock)
            write = state["route_security"][1]
            for side in ("request", "response"):
                self.assertEqual(write[side + "_violations"], 1)
                self.assertEqual(write["blocked_" + side + "s"], 0)
            for marker in ("input-marker", "output-marker"):
                self.assertNotIn(marker, json.dumps(state))
