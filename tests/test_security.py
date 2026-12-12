"""Single-event defenses with loopback HTTP and synthetic model providers."""
import contextlib
import http.client
import json
import threading
import time
import unittest

from test_cerebral import done, models, wait_for
from test_loopback import ctrl, request, service


ROUTES = [
    dict(method="GET", path="/private", containment_ms=10000,
         response=dict(media_type="application/json", max_bytes=1024)),
    dict(method="POST", path="/write", request=dict(media_type="application/json", max_bytes=4)),
    dict(method="GET", path="/private/large", response=dict(max_bytes=4)),
    dict(method="GET", path="/private/mime", response=dict(media_type="text/plain")),
    dict(method="GET", path="/private/chunked", response=dict(max_bytes=64)),
]


@contextlib.contextmanager
def fixture(mode="enforce", cerebral=None, **kwargs):
    with service(mode, access_routes=ROUTES, cerebral=cerebral, **kwargs) as (port, sock, _):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as client:
            yield client, sock


def status(sock):
    return json.loads(ctrl("status", sock).stdout)


def review(_body, context):
    if "reports" in context:
        return {"action": "hold_route", "summary": "A local integrity finding remains open."}
    if "task" in context:
        risk = "elevated" if context["task"]["role"] == "integrity" else "low"
        return {"risk": risk, "summary": "Reviewed the report."}
    return {"tasks": [{"role": "integrity", "question": "Is the finding material?"},
                      {"role": "collateral", "question": "What is the service impact?"}]}


class Security(unittest.TestCase):
    def test_first_request_and_response_contracts(self):
        with fixture() as (client, sock):
            self.assertEqual(request(client, "/write", body=b"{}")[0], 415)
            headers = {"Content-Type": "application/json; charset=UTF-8"}
            self.assertEqual(request(client, "/write", body=b"[123]", headers=headers)[0], 413)
            self.assertEqual(request(client, "/write", body=b"[12]", headers=headers)[0], 200)
            for suffix in ("large", "mime", "chunked"):
                code, headers, data = request(client, "/private/" + suffix)
                self.assertEqual(code, 502)
                self.assertNotIn("X-Private", headers)
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(data, b"Invalid upstream response\n")
            self.assertEqual(request(client, "/private")[0], 200)
            snap = status(sock)
            self.assertEqual(snap["metrics"]["forwarded_requests"], 5)
            self.assertEqual(snap["route_security"][1]["blocked_requests"], 2)
            self.assertEqual(sum(r["blocked_responses"] for r in snap["route_security"]), 3)
            self.assertFalse(any(r["until_ms"] for r in snap["route_security"]))

    def test_observe_and_local_authority(self):
        with fixture("observe") as (client, sock):
            self.assertEqual(request(client, "/write", body=b"{}")[0], 200)
            self.assertEqual(request(client, "/private/large")[0], 200)
            ctrl("security", sock, "0", "authorization_bypass")
            self.assertEqual(request(client, "/private")[0], 200)
            routes = status(sock)["route_security"]
            self.assertEqual(routes[0]["until_ms"], 0)
            self.assertEqual(routes[1]["request_violations"], 1)
            self.assertEqual(routes[2]["blocked_responses"], 0)
        with fixture() as (client, sock):
            for index in ("1", "42"):
                self.assertNotEqual(ctrl("security", sock, index, "data_exposure", check=False).returncode, 0)
            self.assertEqual(request(client, "/private", headers={"Blackwall-Security": "data_exposure"})[0], 200)
            ctrl("security", sock, "0", "data_exposure")
            self.assertEqual(request(client, "/private?key=xyz")[0], 503)
            self.assertEqual(request(client, "/private", body=b"{}")[0], 200)
            self.assertEqual(request(client, "/")[0], 200)
            ctrl("security", sock, "0", "clear")
            self.assertEqual(request(client, "/private")[0], 200)

    def test_review_extends_only_current_report(self):
        for clear in (True, False):
            entered, release = threading.Event(), threading.Event()
            contexts = []

            def paused(body, context):
                contexts.append(context)
                if "reports" in context:
                    entered.set()
                    release.wait(3)
                return review(body, context)

            with self.subTest(clear=clear), models(paused) as cfg:
                cfg["allow_containment"] = True
                with fixture(cerebral=cfg) as (client, sock):
                    ctrl("security", sock, "0", "integrity_violation")
                    try:
                        self.assertTrue(entered.wait(2))
                        self.assertEqual(request(client, "/private")[0], 503)
                        ctrl("security", sock, "0", "integrity_violation")
                        if clear:
                            ctrl("security", sock, "0", "clear")
                    finally:
                        release.set()
                    snap = wait_for(sock, done)
                    attempt = snap["cerebral"]["attempts"][-1]
                    self.assertEqual(attempt["outcome"]["result"], "stale_evidence" if clear else "route_held")
                    self.assertEqual(len(contexts), 4)
                    self.assertNotIn("/private", json.dumps(contexts))
                    self.assertNotIn("127.0.0.", json.dumps(contexts))
                    route = snap["route_security"][0]
                    if clear:
                        self.assertEqual(request(client, "/private")[0], 200)
                    else:
                        self.assertEqual(route["until_ms"], route["report"]["expires_ms"])
                        client.close()  # The header timeout also bounds idle keep-alive.
                        time.sleep(max(0, (route["report"]["initial_until_ms"] - snap["uptime_ms"]) / 1000 + .05))
                        self.assertEqual(request(client, "/private")[0], 503)
                        self.assertEqual(status(sock)["route_security"][0]["policy_rejected"], 1)
                        ctrl("security", sock, "0", "clear")
                        self.assertEqual(request(client, "/private")[0], 200)

    def test_untrusted_contract_and_disabled_or_uncertain_review_cannot_extend(self):
        for case in ("contract", "disabled", "uncertain"):
            def reply(body, context):
                if case == "uncertain" and context.get("task", {}).get("role") == "collateral":
                    return {"risk": "unclear", "summary": "Unknown service impact."}
                return review(body, context)

            with self.subTest(case=case), models(reply) as cfg:
                cfg["allow_containment"] = case != "disabled"
                with fixture(cerebral=cfg) as (client, sock):
                    if case == "contract":
                        self.assertEqual(request(client, "/private/mime")[0], 502)
                    else:
                        ctrl("security", sock, "0", "authorization_bypass")
                    snap = wait_for(sock, done)
                    attempt = snap["cerebral"]["attempts"][-1]
                    if case == "uncertain":
                        self.assertEqual(attempt["outcome"]["result"], "policy_denied")
                    else:
                        self.assertEqual(attempt["failure"][1], "invalid_output")
                    self.assertFalse(any(r["extensions"] for r in snap["route_security"]))
