"""Bounded defensive-policy integration checks on private test fixtures."""
import contextlib
import http.client
import json
import signal
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from test_cerebral import done, models, plan, wait_for
from test_loopback import ctrl, request, service


ROUTES = [{"method": "GET", "path": "/denied"}]


def provider(body, context):
    if "reports" in context:
        return {"action": "guard_route", "basis": "multi_source", "summary": "Repeated denials across sources."}
    if "task" in context:
        risk = "elevated" if context["task"]["role"] == "traffic" else "low"
        return {"risk": risk, "summary": "Evaluated local evidence."}
    return plan()


@contextlib.contextmanager
def fixture(reply=provider, allow=True, mode="enforce", **kwargs):
    with models(reply, 6000) as cfg, contextlib.ExitStack() as stack:
        cfg.pop("review_pressure")
        cfg["allow_rate_limit"] = allow
        port, sock, _ = stack.enter_context(service(
            mode, agent=mode == "enforce", cerebral=cfg, access_routes=ROUTES, **kwargs))

        def client(i):
            return stack.enter_context(contextlib.closing(http.client.HTTPConnection(
                "127.0.0.1", port, timeout=3, source_address=(f"127.0.0.{i}", 0))))

        yield client, sock


def denied(conn):
    return request(conn, "/denied")[0]


def trigger(client):
    pair = [client(2), client(3)]
    for conn in pair:
        assert [denied(conn), denied(conn)] == [401, 401]
    return pair


class Access(unittest.TestCase):
    def test_overload_is_reflex_only(self):
        with models(provider) as cfg:
            cfg.pop("review_pressure")
            with service("enforce", agent=True, cerebral=cfg) as (port, sock, _):
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as c:
                    self.assertEqual([request(c)[0] for _ in range(3)], [200, 200, 429])
                state = wait_for(sock, lambda s: s["reflex_only"] > 0)["cerebral"]
                self.assertEqual(state["started"], 0)

    def test_parallel_initial_shield_and_followup_policy(self):
        entered, release = threading.Event(), threading.Event()
        contexts = []

        def paused(body, context):
            contexts.append(context)
            if "reports" in context:
                entered.set()
                release.wait(4)
            return provider(body, context)

        with fixture(paused) as (client, sock):
            peers = [client(i) for i in range(2, 18)]
            try:
                with ThreadPoolExecutor(max_workers=16) as pool:
                    replies = list(pool.map(lambda c: [denied(c) for _ in range(8)], peers))
                self.assertTrue(entered.wait(2))
                self.assertTrue(all(r == [401]*4 + [429]*4 for r in replies))
                status = json.loads(ctrl("status", sock).stdout)
                self.assertEqual(status["access_guards"][0]["reflex_rejected"], 64)
                self.assertTrue(status["cerebral"]["running"])
            finally:
                release.set()
            data = wait_for(sock, done)
            self.assertEqual(data["cerebral"]["attempts"][-1]["outcome"]["result"], "guard_installed")
            self.assertEqual(data["access_guards"][0]["installed"], 1)
            newcomer = client(66)
            self.assertEqual([denied(newcomer) for _ in range(3)], [401, 401, 429])
            self.assertEqual(request(newcomer)[0], 200)
            self.assertEqual(request(newcomer, "/denied", body=b"different method")[0], 401)
            self.assertEqual(denied(client(67)), 401)
            self.assertEqual(json.loads(ctrl("status", sock).stdout)["access_guards"][0]["policy_rejected"], 1)
            for private in ("/denied", "127.0.0.", "managed.example"):
                self.assertNotIn(private, json.dumps(contexts))
            events = {e["id"]: e for e in data["event_graph"]}
            commit = next(e for e in events.values() if e.get("outcome", {}).get("result") == "guard_installed")
            rec = events[commit["caused_by"]]
            self.assertEqual(rec["decision"], "allow")
            self.assertEqual(events[rec["caused_by"]]["signal"]["kind"], "access")

    def test_model_cannot_bypass_permission_or_independent_assessment(self):
        for mode, allow, risk in [("observe", True, "low"), ("enforce", False, "low"),
                                  ("enforce", True, "unclear"), ("enforce", True, "elevated")]:
            def reply(body, context):
                if context.get("task", {}).get("role") == "collateral":
                    return {"risk": risk, "summary": "Check shared clients."}
                return provider(body, context)

            with self.subTest(mode=mode, allow=allow, risk=risk), fixture(reply, allow, mode) as (client, sock):
                peers = trigger(client)
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["attempts"][-1]["outcome"]["result"], "policy_denied")
                self.assertEqual(denied(peers[0]), 401)
                if mode == "observe":
                    self.assertEqual([denied(peers[0]) for _ in range(5)], [401]*5)

    def test_delayed_decision_cannot_use_old_evidence(self):
        gate = threading.Event()

        def paused(body, context):
            if "reports" in context:
                gate.wait(4)
            return provider(body, context)

        with fixture(paused) as (client, sock):
            trigger(client)
            wait_for(sock, lambda s: s["running"])
            time.sleep(2.1)
            gate.set()
            data = wait_for(sock, done)
            self.assertEqual(data["cerebral"]["attempts"][-1]["outcome"]["result"], "stale_evidence")
            self.assertEqual(data["access_guards"][0]["installed"], 0)

    def test_worker_failure_survives_next_review_and_dependency_queues(self):
        gate = threading.Event()

        def fail(body, context):
            if context["incident"]["trigger"] == "access":
                if context.get("task", {}).get("role") == "traffic":
                    gate.wait(3)
                    return {"risk": "invalid"}
                return provider(body, context)
            if "reports" in context:
                return {"action": "inspect", "summary": "Check dependency."}
            return provider(body, context)

        with fixture(fail) as (client, sock):
            trigger(client)
            wait_for(sock, lambda s: s["running"])
            ctrl("integrity", sock, "2", "degraded")
            gate.set()
            state = wait_for(sock, lambda s: s["started"] == 2 and done(s))["cerebral"]
            self.assertEqual(state["attempts"][0]["failure"], [{"worker": "traffic"}, "invalid_output"])
            self.assertEqual(state["attempts"][1]["action"], "inspect")
            self.assertEqual(state["failed"], 1)

    def test_evidence_must_match_and_health_is_checked_at_commit(self):
        for reason in ("invented_confirmation", "dependency_failure", "wrong_action"):
            entered, release = threading.Event(), threading.Event()

            def reply(body, context):
                result = provider(body, context)
                if "reports" in context:
                    entered.set()
                    release.wait(3)
                    if reason == "invented_confirmation":
                        result["basis"] = "confirmed"
                    if reason == "wrong_action":
                        result["action"] = "rate_limit"
                return result

            with self.subTest(reason=reason), fixture(reply) as (client, sock):
                trigger(client)
                self.assertTrue(entered.wait(2))
                if reason == "dependency_failure":
                    ctrl("integrity", sock, "2", "degraded")
                release.set()
                data = wait_for(sock, lambda s: len(s["attempts"]) > 0)
                first = data["cerebral"]["attempts"][0]
                if reason == "wrong_action":
                    self.assertEqual(first["failure"], ["synthesis", "invalid_output"])
                else:
                    self.assertEqual(first["outcome"]["result"], "policy_denied")
                self.assertEqual(data["access_guards"][0]["installed"], 0)

    def test_reload_revokes_policy(self):
        handles = []
        with fixture(started=lambda *a: handles.extend(a)) as (client, sock):
            peers = trigger(client)
            wait_for(sock, done)
            self.assertEqual(denied(peers[0]), 429)
            process, path = handles
            config = json.loads(path.read_text())
            del config["cerebral"]
            path.write_text(json.dumps(config))
            process.send_signal(signal.SIGHUP)
            wait_for(sock, lambda state: state is None)
            self.assertEqual(denied(peers[0]), 401)


if __name__ == "__main__":
    unittest.main()
