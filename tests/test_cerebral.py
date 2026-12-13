"""Synthetic local providers with protocol, concurrency and policy checks."""
import contextlib
import http.client
import http.server
import json
import select
import signal
import threading
import time
import unittest

from test_loopback import ctrl, request, service


@contextlib.contextmanager
def models(reply, timeout=4000, *, bearer=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            if bearer is not None and self.headers.get("Authorization") != "Bearer " + bearer:
                self.send_error(401)
                return
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            context = json.loads(body["input" if self.path == "/v1/responses" else "messages"][1]["content"])
            content = json.dumps(reply(body, context))
            message = {"content": content}
            if self.path == "/api/chat":
                data = {"message": message}
            elif self.path == "/v1/responses":
                data = dict(status="completed", output=[
                    dict(type="reasoning"),
                    dict(type="message", role="assistant", content=[dict(type="output_text", text=content)])],
                    usage=dict(input_tokens=100, output_tokens=30,
                               input_tokens_details=dict(cached_tokens=20),
                               output_tokens_details=dict(reasoning_tokens=12)))
            elif self.path == "/v1/chat/completions":
                data = {"choices": [{"message": message}]}
            else:
                self.send_error(404)
                return
            raw = json.dumps(data).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass  # cancellation is expected on reload and timeout

        def log_message(self, *_args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}"
        try:
            yield {
                "planner": dict(api="chat_completions", model="planner", endpoint=url+"/v1/chat/completions"),
                "workers": {"traffic": dict(api="ollama", model="edge", endpoint=url+"/api/chat")},
                "timeout_ms": timeout, "interval_ms": 1000, "review_pressure": True,
            }
        finally:
            server.shutdown()
            thread.join()


def wait_for(sock, condition, seconds=5):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        data = json.loads(ctrl("status", sock).stdout)
        if condition(data["cerebral"]):
            return data
        time.sleep(.025)
    raise AssertionError(data["cerebral"])


def done(state):
    return state["started"] and not state["running"]


def plan():
    return {"tasks": [{"role": "traffic", "question": "Is pressure sustained?"},
                      {"role": "collateral", "question": "Could clients share a peer?"}]}


def verdict(_body, context):
    if "reports" in context:
        return {"action": "rate_limit", "summary": "Repeated pressure."}
    if "task" in context:
        return {"risk": "elevated", "summary": "Check shared clients."}
    return plan()


class Cerebral(unittest.TestCase):
    def test_delayed_review_rechecks_pressure_after_rule_lease_expires(self):
        for continuing in (False, True):
            entered, release = threading.Event(), threading.Event()

            def delayed(body, context):
                if "reports" in context and context["incident"]["same_peer_samples_10s"] >= 2:
                    entered.set()
                    release.wait(6)
                return verdict(body, context)

            with self.subTest(continuing=continuing), models(delayed, 8000) as config:
                config["allow_rate_limit"] = True
                with service("enforce", agent=True, cerebral=config) as (port, sock, _):
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as app:
                        for cycle in range(3):
                            if cycle:
                                time.sleep(1.1)
                            self.assertEqual([request(app)[0] for _ in range(3)], [200, 200, 429])
                            if cycle == 0:
                                wait_for(sock, done)
                            elif cycle == 1:
                                self.assertTrue(entered.wait(2))
                        time.sleep(2.2)  # expire the deterministic lease and old evidence
                        self.assertEqual(request(app)[0], 200)
                        if continuing:
                            self.assertEqual([request(app)[0] for _ in range(2)], [200, 429])
                        release.set()
                        data = wait_for(sock, lambda s: s["started"] == 2 and done(s))
                        events = data["event_graph"]
                        rec = next(e for e in reversed(events)
                                   if e.get("recommendation", {}).get("reason") == "model_review")
                        execution = next(e for e in events if e.get("caused_by") == rec["id"])
                        trigger = next(e for e in events if e["id"] == rec["caused_by"])
                        self.assertGreater(execution["at_ms"] - trigger["at_ms"], 2000)
                        outcome = execution["outcome"]
                        if continuing:
                            self.assertEqual(outcome["result"], "applied")
                            self.assertLessEqual(execution["at_ms"] - outcome["revalidated_ms"], 2000)
                        else:
                            self.assertEqual(outcome["result"], "stale_evidence")
                        time.sleep(.55)
                        first, second = request(app), request(app)
                        self.assertEqual([first[0], second[0]], [200, 429 if continuing else 200])
                        if continuing and data.get("soak_attribution"):
                            self.assertEqual(second[1]["X-BW-Soak"], "extra-reject")

    def test_model_lease_requires_explicit_permission_and_repeated_peer(self):
        for allowed in (False, True):
            incidents = []

            def inspect_input(body, context):
                if "reports" in context:
                    incidents.append(context["incident"])
                return verdict(body, context)

            with self.subTest(allowed=allowed), models(inspect_input) as config:
                config["allow_rate_limit"] = allowed
                with service("enforce", agent=True, cerebral=config) as (port, sock, _):
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as app:
                        for count in (1, 2):
                            if count == 2:
                                time.sleep(1.1)
                            self.assertEqual([request(app)[0] for _ in range(3)], [200, 200, 429])
                            data = wait_for(sock, lambda s: s["started"] == count and done(s))
                            rec = next(e for e in reversed(data["event_graph"]) if "recommendation" in e)
                            self.assertEqual(rec["recommendation"]["reason"], "model_review")
                            self.assertEqual(rec["decision"], "allow" if allowed and count == 2 else "deny")
                        self.assertEqual(len(incidents), 2)
                        self.assertEqual(incidents[1]["same_peer_samples_10s"], 2)
                        self.assertGreaterEqual(incidents[1]["peer_window"]["elapsed_ms"], 1000)
                        self.assertEqual(incidents[1]["temporary_limit"],
                                         {"budget": {"per_second": 1, "burst": 1}, "duration_ms": 2000}
                                         if allowed else None)
                        if allowed:
                            deadline = time.monotonic() + 1
                            while time.monotonic() < deadline:
                                data = json.loads(ctrl("status", sock).stdout)
                                if any(e.get("caused_by") == rec["id"] and
                                       e.get("outcome", {}).get("result") == "applied"
                                       for e in data["event_graph"]):
                                    break
                            else:
                                self.fail("missing execution for approved model proposal")

    def test_parallel_mixed_backends_redaction_and_policy(self):
        barrier = threading.Barrier(2, timeout=2)
        calls = []

        def reply(body, context):
            calls.append((body, context))
            if "task" in context:
                barrier.wait()  # sequential dispatch cannot pass
            return verdict(body, context)

        with models(reply) as config, service("observe", cerebral=config) as (port, sock, _):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as app:
                for _ in range(4):
                    self.assertEqual(request(app, "/private-path", body=b"private-body")[0], 200)
            data = wait_for(sock, done)
            state = data["cerebral"]
            self.assertIsNone(state["error"])
            self.assertEqual(len(calls), 4)
            incident = calls[0][1]["incident"]
            self.assertIsNone(incident["temporary_limit"])
            window = incident["peer_window"]
            self.assertEqual((window["budget_per_second"], window["burst"]), (4, 2))
            self.assertEqual((window["requests"], window["over_budget"]), (3, 1))
            self.assertFalse(window["paced_flow_recent"])
            self.assertEqual(len(calls[-1][1]["reports"]), 2)
            self.assertEqual({f["model"] for f in state["review"]["findings"]}, {"edge", "planner"})
            self.assertIn("format", next(b for b, _ in calls if b["model"] == "edge"))
            self.assertIn("response_format", calls[0][0])
            for private in ("127.0.0.1", "private-path", "private-body", "database"):
                self.assertNotIn(private, json.dumps(calls))
            event = data["event_graph"][-1]
            self.assertEqual(event["recommendation"]["reason"], "model_review")
            self.assertEqual(event["decision"], "deny")
            self.assertEqual(event["caused_by"], state["trigger"])

    def test_stalled_planner_does_not_block_reflex_or_rule_workers(self):
        entered, release = threading.Event(), threading.Event()

        def pause(_body, _context):
            entered.set()
            release.wait(6)
            return plan()

        with models(pause, 3000) as config, service("enforce", agent=True, cerebral=config) as (port, sock, _):
            try:
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=1)) as app:
                    for i in range(3):
                        if i:
                            time.sleep(1.05)
                        self.assertEqual([request(app)[0] for _ in range(3)], [200, 200, 429])
                        self.assertTrue(entered.wait(.5))
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["error"], "timeout")
                self.assertEqual(data["cerebral"]["skipped"], 2)
                self.assertTrue(any(e.get("outcome", {}).get("result") == "applied"
                                    for e in data["event_graph"]))
            finally:
                release.set()

    def test_reject_untrusted_plan_or_verdict(self):
        duplicate = {"tasks": [plan()["tasks"][0]] * 2}
        for invalid in [duplicate, {"action": "block", "summary": "override"},
                        {"action": "rate_limit", "summary": "ok", "peer": "192.0.2.1"}]:
            def reply(body, context):
                if invalid is duplicate or "reports" in context:
                    return invalid
                return verdict(body, context)

            with self.subTest(invalid=invalid), models(reply) as config, service("observe", cerebral=config) as (_, sock, _):
                ctrl("integrity", sock, "2", "damaged")
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["error"], "invalid_output")
                self.assertFalse(any(e.get("recommendation", {}).get("reason") == "model_review"
                                     for e in data["event_graph"]))

    def test_reload_switches_protocol_and_cancels_previous_generation(self):
        entered, release = threading.Event(), threading.Event()
        handles = []

        def reply(body, context):
            if body["model"] == "planner":
                entered.set()
                release.wait(5)
            return verdict(body, context)

        with models(reply) as config, service("observe", cerebral=config,
                started=lambda *args: handles.extend(args)) as (_, sock, _):
            process, path = handles
            ctrl("integrity", sock, "2", "damaged")
            self.assertTrue(entered.wait(2))
            raw = json.loads(path.read_text())
            raw["cerebral"]["planner"] = config["workers"]["traffic"]
            path.write_text(json.dumps(raw))
            process.send_signal(signal.SIGHUP)
            wait_for(sock, lambda s: s["model"] == "edge" and s["generation"] == 2)
            release.set()
            ctrl("integrity", sock, "2", "degraded")
            data = wait_for(sock, done)
            self.assertIsNone(data["cerebral"]["error"])
            self.assertEqual(sum(e.get("recommendation", {}).get("reason") == "model_review"
                                 for e in data["event_graph"]), 1)
            raw["cerebral"]["planner"]["endpoint"] = "http://example.invalid/api/chat"
            path.write_text(json.dumps(raw))
            process.send_signal(signal.SIGHUP)
            self.assertTrue(select.select([process.stderr], [], [], 2)[0])
            self.assertIn("keeping previous", process.stderr.readline())
            self.assertEqual(json.loads(ctrl("status", sock).stdout)["cerebral"]["generation"], 2)
            raw.pop("cerebral")
            path.write_text(json.dumps(raw))
            process.send_signal(signal.SIGHUP)
            wait_for(sock, lambda s: s is None)


if __name__ == "__main__":
    unittest.main()
