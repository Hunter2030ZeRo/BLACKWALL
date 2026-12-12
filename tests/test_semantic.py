"""Defensive body and sequence checks using the local records simulator."""
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import unittest

from semantic_fixture import fixture, send, snapshot
from test_cerebral import models, wait_for, done
from test_security import review


class Semantic(unittest.TestCase):
    def test_fields_pairing_and_privacy(self):
        with fixture() as (port, sock, _):
            self.assertEqual(send(port, "ordinary", description="privileged")[0], 200)
            self.assertEqual(send(port, "ordinary", attributes=[{"PrIvIlEgEd": True}])[0], 400)
            self.assertEqual(send(port, "ordinary", raw=b'{"record":"a","record":"b"}')[0], 400)
            self.assertEqual(send(port, "ordinary", raw=b'{"record":')[0], 400)
            self.assertEqual(send(port, "ordinary", padding="x" * 32768)[0], 400)
            for target in ("confidential", "mismatched"):
                code, headers, payload = send(port, target)
                self.assertEqual(code, 502)
                self.assertNotIn("X-Fixture", headers)
                self.assertNotIn(b"synthetic-marker", payload)
            data = snapshot(sock)
            self.assertEqual(data["metrics"]["forwarded_requests"], 3)
            self.assertEqual(data["route_security"][0]["blocked_responses"], 2)
            self.assertNotIn("synthetic-marker", json.dumps(data))

    def test_retries_separate_sessions_and_recovery(self):
        with fixture() as (port, sock, _):
            for i in range(4):
                self.assertEqual(send(port, "denied-a")[0], 200)
                self.assertEqual(send(port, "denied-" + str(i), None)[0], 200)
            self.assertEqual(snapshot(sock)["sequences"][0]["episodes"], 0)
            for t in ("b", "c"):
                self.assertEqual(send(port, "denied-" + t)[0], 200)
            self.assertEqual(send(port, "ordinary", "other")[0], 200)
            self.assertEqual(send(port, "denied-c")[0], 200)
            self.assertEqual(send(port, "denied-d")[0], 403)
            self.assertEqual(snapshot(sock)["sequences"][0]["initial_rejected"], 1)

    def test_same_session_rechecks_do_not_clear_other_denials(self):
        with fixture() as (port, sock, _):
            self.assertEqual(send(port, "invoice-44")[0], 200)
            for i in range(3):
                self.assertEqual(send(port, f"denied-{i}")[0], 200)
            self.assertEqual(send(port, "invoice-44")[0], 200)
            self.assertEqual(send(port, "invoice-45")[0], 403)
            self.assertEqual(send(port, "summary")[0], 200)
            self.assertEqual(send(port, "summary")[0], 200)
            self.assertEqual(send(port, "another")[0], 403)
            self.assertEqual(send(port, "denied-4")[0], 403)
            stats = snapshot(sock)["sequences"][0]
            self.assertEqual(stats["prior_grant_rechecks"], 2)
            self.assertEqual(stats["distinct_shape_rechecks"], 1)
            self.assertEqual(stats["recovered"], 0)

    def test_parallel_shape_exception_is_reserved_once(self):
        with fixture() as (port, sock, _):
            for i in range(3):
                self.assertEqual(send(port, f"denied-{i}")[0], 200)
            # Every candidate has another shape, but the upstream still denies it.
            with ThreadPoolExecutor(max_workers=4) as pool:
                replies = list(pool.map(lambda t: send(port, t), ("denied-a", "denied-b", "denied-c", "denied-d")))
            self.assertEqual(sorted(code for code, _, _ in replies), [200, 403, 403, 403])
            self.assertFalse(json.loads(next(b for c, _, b in replies if c == 200))["granted"])
            self.assertEqual(snapshot(sock)["sequences"][0]["distinct_shape_rechecks"], 1)

    def test_protection_survives_slow_review_and_releases_on_inspect(self):
        entered, release = threading.Event(), threading.Event()

        def slow(body, context):
            if "reports" in context:
                entered.set()
                release.wait(9)
                return dict(action="inspect", summary="Check for a client error.")
            return review(body, context)

        with models(slow, timeout=12000) as cfg:
            cfg["allow_session_guard"] = True
            with fixture(cfg=cfg) as (port, sock, _):
                for i in range(3):
                    self.assertEqual(send(port, f"denied-{i}")[0], 200)
                try:
                    self.assertTrue(entered.wait(2))
                    time.sleep(5.2)
                    self.assertEqual(send(port, "denied-4")[0], 403)
                    self.assertEqual(snapshot(sock)["sequences"][0]["review_rejected"], 1)
                finally:
                    release.set()
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["attempts"][-1]["action"], "inspect")
                self.assertEqual(send(port, "denied-5")[0], 200)

    def test_observe_keeps_original_document(self):
        with fixture(mode="observe") as (port, sock, _):
            for i in range(5):
                self.assertEqual(send(port, "denied-" + str(i))[0], 200)
            self.assertEqual(send(port, "ordinary", privileged=True)[0], 200)
            self.assertIn(b"synthetic-marker", send(port, "confidential")[2])
            self.assertEqual(snapshot(sock)["sequences"][0]["episodes"], 1)

    def test_delayed_model_is_bound_to_the_live_episode(self):
        for case in ("success", "recovered", "disabled", "collateral"):
            entered, release = threading.Event(), threading.Event()
            contexts = []

            def reply(body, context):
                contexts.append(context)
                if "reports" in context:
                    entered.set()
                    release.wait(3)
                    return dict(action="guard_session", summary="Several distinct decisions.")
                if case == "collateral" and context.get("task", {}).get("role") == "collateral":
                    return dict(risk="unclear", summary="Ambiguous.")
                return review(body, context)

            with self.subTest(case=case), models(reply) as cfg:
                cfg["allow_session_guard"] = case != "disabled"
                with fixture(cfg=cfg) as (port, sock, _):
                    for target in ("a", "b", "c"):
                        self.assertEqual(send(port, "denied-" + target)[0], 200)
                    try:
                        self.assertTrue(entered.wait(2))
                        if case == "recovered":
                            # An in-flight successful decision invalidates the incident.
                            self.assertEqual(send(port, "denied-a", "alpha", recover=True)[0], 200)
                    finally:
                        release.set()
                    result = wait_for(sock, done)
                    self.assertEqual(result["sequences"][0]["extensions"], int(case == "success"))
                    response = result["cerebral"]["attempts"][-1]
                    if case == "disabled":
                        self.assertEqual(response["failure"][1], "invalid_output")
                    else:
                        self.assertEqual(response["outcome"]["result"], {
                            "recovered": "stale_evidence", "success": "session_guarded",
                            "collateral": "policy_denied"}[case])
                    for private in ("alpha", "denied-a", "/records", "127.0.0.1"):
                        self.assertNotIn(private, json.dumps(contexts))
