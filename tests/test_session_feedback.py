"""Inert simulator: cache isolation, independent decisions and live impact."""
import contextlib
import json
import time
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from semantic_fixture import fixture, send, snapshot
from test_cerebral import models, wait_for, done
from test_security import review


def recommend(body, context):
    if "reports" in context:
        return dict(action="guard_session", summary="Review the bounded restriction.")
    return review(body, context)


class SessionFeedback(unittest.TestCase):
    def test_read_only_rechecks_then_only_the_extension_arm_installs(self):
        synthesis = threading.Barrier(3, timeout=5)
        release = threading.Event()
        sent = []

        def paused(body, context):
            sent.append(body)
            if "reports" in context:
                synthesis.wait()
                release.wait(10)
            return recommend(body, context)

        with models(paused, timeout=15000) as cfg, contextlib.ExitStack() as stack:
            cfg["planner"].update(api="responses", endpoint=cfg["planner"]["endpoint"].replace(
                "/chat/completions", "/responses"))
            clients = []
            for review_only in (True, False):
                config = dict(cfg, allow_session_guard=True, review_only=review_only, max_api_calls=4)
                clients.append(stack.enter_context(fixture(p0=True, cfg=config)))
            try:
                for port, _, _ in clients:
                    for i in range(4):
                        self.assertEqual(send(port, f"denied-{i}")[0], 200)
                synthesis.wait()
                time.sleep(5.15)
                for port, sock, _ in clients:
                    self.assertEqual(send(port, "denied-4")[0], 403)
                    self.assertEqual(snapshot(sock)["sequences"][0]["review_rejected"], 1)
                    self.assertEqual(send(port, "normal-1")[0], 200)
            finally:
                release.set()

            for i, (port, sock, _) in enumerate(clients):
                final = wait_for(sock, done)
                model = final["cerebral"]
                self.assertEqual(model["review_only"], i == 0)
                self.assertEqual(model["api_usage"], dict(calls=4, metered=4, exhausted=0,
                    input_tokens=400, output_tokens=120, cached_tokens=80, reasoning_tokens=48))
                attempt = model["attempts"][-1]
                self.assertEqual(attempt["action"], "guard_session")
                self.assertEqual(attempt["outcome"]["result"], ("policy_denied", "session_guarded")[i])
                self.assertEqual(final["sequences"][0]["extensions"], i)
                self.assertEqual(send(port, "denied-5")[0], (200, 403)[i])
                self.assertEqual(snapshot(sock)["sequences"][0]["policy_rejected"], i)

        self.assertEqual(len(sent), 8)
        for body in sent:
            self.assertIs(body["store"], False)
            self.assertEqual(body["text"]["format"]["type"], "json_schema")
            self.assertEqual(body["max_output_tokens"], 1536)
            self.assertEqual(json.loads(body["input"][1]["content"])["incident"]["sequence"]["operation"],
                             "read")
            for private in ("alpha", "denied-0", "/records", "127.0.0.1"):
                self.assertNotIn(private, json.dumps(body))

    def test_api_budget_depletion_cannot_extend_a_guard(self):
        with models(recommend) as cfg:
            cfg.update(allow_session_guard=True, max_api_calls=1)
            with fixture(p0=True, cfg=cfg) as (port, sock, _):
                for i in range(3):
                    self.assertEqual(send(port, f"denied-{i}")[0], 200)
                data = wait_for(sock, done)
                model = data["cerebral"]
                self.assertEqual(model["api_usage"]["calls"], 1)
                self.assertGreaterEqual(model["api_usage"]["exhausted"], 1)
                self.assertEqual((model["failed"], data["sequences"][0]["extensions"]), (1, 0))
                self.assertIsNone(model["attempts"][-1]["impact"]["installed_ms"])

    def test_interleaving_preserves_independent_evidence_and_multiple_grants(self):
        with fixture() as (port, sock, _):
            for obj in ("denied-10", "order-4", "denied-11", "invoice-5", "denied-12"):
                self.assertEqual(send(port, obj)[0], 200)
            self.assertEqual(send(port, "denied-13")[0], 403)
            for obj in ("order-4", "invoice-5"):
                self.assertEqual(send(port, obj)[0], 200)
            self.assertEqual(send(port, "denied-13", "another")[0], 200)
            # Concurrent unfamiliar objects share one reservation.
            with ThreadPoolExecutor(max_workers=3) as pool:
                codes = list(pool.map(lambda n: send(port, f"transaction:{n}")[0], range(3)))
            self.assertEqual(sorted(codes), [200, 403, 403])
            stats = snapshot(sock)["sequences"][0]
            self.assertEqual((stats["mixed_episodes"], stats["scoped_episodes"]), (1, 1))
            self.assertEqual((stats["prior_grant_rechecks"], stats["scope_granted"]), (2, 1))
            self.assertEqual(stats["effect_reviews"], 0)

    def test_mixed_opaque_objects_are_observation_only(self):
        calls = []

        def inspect(body, context):
            calls.append(context["incident"])
            if "reports" in context:
                return dict(action="inspect", summary="Shared use.")
            return review(body, context)

        with models(inspect) as cfg:
            cfg["allow_session_guard"] = True
            with fixture(cfg=cfg) as (port, sock, _):
                for obj in ("denied-a", "one", "denied-b", "two", "denied-c", "denied-d"):
                    self.assertEqual(send(port, obj)[0], 200)
                data = wait_for(sock, done)
                self.assertEqual(data["sequences"][0]["mixed_episodes"], 1)
                self.assertTrue(all("session_guard_ms" not in item for item in calls))
                self.assertEqual(calls[-1]["sequence"]["intervening_grants"], 2)

    def test_recheck_changes_live_policy_after_installation(self):
        with models(recommend) as cfg:
            cfg["allow_session_guard"] = True
            with fixture(cfg=cfg) as (port, sock, _):
                for obj in ("doc:1", "denied-10", "denied-11", "denied-12"):
                    self.assertEqual(send(port, obj)[0], 200)
                self.assertEqual(wait_for(sock, done)["sequences"][0]["extensions"], 1)
                self.assertEqual(send(port, "denied-13")[0], 403)
                self.assertEqual(send(port, "doc:1")[0], 200)
                self.assertEqual(send(port, "memo/3")[0], 200)
                self.assertEqual(send(port, "denied-14")[0], 403)
                data = snapshot(sock)
                impact = data["cerebral"]["attempts"][-1]["impact"]
                self.assertLessEqual(impact["installed_ms"], impact["narrowed_ms"])
                self.assertEqual(impact["until_ms"] - impact["opened_ms"], 60000)
                self.assertTrue(impact["effect"]["narrowed"])
                self.assertEqual(impact["effect"]["other_grants"], 2)
                self.assertEqual(impact["effect"]["blocked"], 2)
                self.assertEqual(data["sequences"][0]["narrowed"], 1)

    def test_fresh_effect_reaches_synthesis_and_next_review_redacted(self):
        started, release = threading.Event(), threading.Event()
        calls = []

        def delayed(body, context):
            calls.append(context)
            if "task" in context:
                started.set()
                release.wait(3)
            return recommend(body, context)

        with models(delayed) as cfg:
            cfg["allow_session_guard"] = True
            with fixture(cfg=cfg) as (port, sock, _):
                for obj in ("contract-742", "denied-10", "denied-11", "denied-12"):
                    self.assertEqual(send(port, obj)[0], 200)
                try:
                    self.assertTrue(started.wait(2))
                    self.assertEqual(send(port, "contract-742")[0], 200)
                    self.assertEqual(send(port, "denied-13")[0], 403)
                finally:
                    release.set()
                wait_for(sock, done)
                effect = calls[-1]["incident"]["session_effect"]
                self.assertEqual((effect["blocked"], effect["other_grants"]), (1, 1))
                self.assertTrue(effect["narrowed"])
                for n in range(3):
                    send(port, f"denied-{n}", "another-credential")
                wait_for(sock, lambda c: c["started"] == 2 and done(c))
                self.assertEqual(calls[-1]["incident"]["previous_session_effect"], effect)
                for private in ("contract-", "alpha", "denied-", "another-credential"):
                    self.assertNotIn(private, json.dumps(calls))
