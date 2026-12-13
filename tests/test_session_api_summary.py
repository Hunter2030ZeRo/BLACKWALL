"""Offline fixtures only. No subprocesses, API calls or timed waits."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from session_api_soak import ARMS, ROLES, SECONDS, schedule
from session_api_summary import summarize


def write_lines(path, values):
    path.write_text("".join(json.dumps(item) + "\n" for item in values))


def fixture(path, seconds):
    plan = sorted(row for row in schedule() if row[0] < seconds)
    meta = dict(seconds=seconds, arms=ARMS, roles=ROLES, ticks_per_second=100,
                wall_seconds=seconds, monotonic_seconds=seconds, expected_per_arm=len(plan),
                schedule_sha256=hashlib.sha256(json.dumps(plan).encode()).hexdigest())
    (path / "meta.json").write_text(json.dumps(meta))
    denied = [i for i, row in enumerate(plan) if row[2].startswith("denied_")]
    # One extra block in each successive arm, with distinct latencies.
    write_lines(path / "requests.jsonl", (
        [i, *[[403 if i in denied[:k] else 200, k * 100, 7] for k in range(1, 4)]]
        for i in range(len(plan))))
    write_lines(path / "resources.jsonl", (
        dict(at_s=t, **{name: dict(ticks=t, rss_kib=1024, vram_mib=None) for name in ARMS})
        for t in range(0, seconds + 1, 5)))
    sample = dict(requests={}, sequence={}, started=0, failed=0, pending=0, running=False)
    write_lines(path / "history.jsonl", (
        dict(second=t, wait=sample, cerebral=sample) for t in range(0, seconds + 1, 30)))
    for k, name in enumerate(ARMS, 1):
        stages = dict(initial_rejected=1, review_rejected=int(k >= 2), policy_rejected=int(k == 3))
        seq = dict(denied_decisions=len(denied) - k, episodes=1, extensions=int(k == 3),
                   effect_reviews=1, scoped_episodes=0, scope_revoked=0, narrowed=0, **stages)
        metrics = dict(forwarded_requests=len(plan) - k, rejected_requests=k, dropped_messages=0)
        impact = dict(episode=1, opened_ms=1, review_ms=2, installed_ms=15 if k == 3 else None,
                      until_ms=100, scoped=False, scope_revoked_ms=None, narrowed_ms=None,
                      effect=dict(blocked=k, narrowed=False), **stages)
        attempt = dict(episode=1, route=0, started_ms=5, elapsed_ms=10, impact=impact, failure=None,
                       action="guard_session", outcome=dict(result="session_guarded") if k == 3 else None)
        model = dict(allow_session_guard=True, review_only=k == 2, started=1, failed=0,
                     running=False, pending=0, dropped=0, expired=0, skipped=0, reflex_only=0,
                     coalesced=0, active_guard_skips=0, attempts=[attempt])
        (path / f"{name}.json").write_text(json.dumps(dict(
            sequences=[seq], metrics=metrics, cerebral=None if k == 1 else model)))


class SessionApiSummary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        fixture(self.path, 30)

    def test_smoke_keeps_pairs_without_historical_claims(self):
        file = self.path / "wait.json"
        data = json.loads(file.read_text())
        data["cerebral"]["api_usage"] = dict(input_tokens=30, notes="private")
        file.write_text(json.dumps(data))
        result = summarize(self.path)
        self.assertEqual(result["arms"]["wait"]["model"]["api_usage"], {"input_tokens": 30})
        self.assertIsNone(result["historical"])
        self.assertFalse(result["valid_for_comparison"])
        self.assertIsNone(result["resources"]["wait"]["vram_mean_mib"])
        self.assertEqual(result["resources"]["wait"]["cpu_one_core_pct"], 1)
        for pair in ("wait_minus_reflex", "cerebral_minus_wait"):
            rows = result["paired"][pair]["requests"]
            self.assertEqual(rows["denied"]["only_after_blocked"], 1)
            self.assertEqual(rows["normal"]["blocked_pct"]["delta_pp"], 0)
            self.assertEqual(rows["mixed_normal"]["p99_us"]["delta"], 100)
        self.assertEqual(result["arms"]["cerebral"]["model"]["queue_plus_elapsed_p99_ms"], 13)

    def test_full_schedule_compares_only_existing_daemons(self):
        fixture(self.path, SECONDS)
        result = summarize(self.path)
        self.assertTrue(result["valid_for_comparison"])
        old = result["historical"]["arms"]
        self.assertEqual(set(old), {"reflex", "cerebral"})
        self.assertEqual(old["cerebral"]["requests"]["denied"]["blocked"]["delta"], 3 - 354)
        self.assertIsNone(old["cerebral"]["resources"]["vram_max_mib"]["delta"])

    def test_api_failure_and_unfinished_work_are_visible(self):
        file = self.path / "wait.json"
        state = json.loads(file.read_text())
        model = state["cerebral"]
        model["failed"] = 1
        model["attempts"][0].update(action=None, failure=[{"worker": "integrity"}, "timeout"])
        file.write_text(json.dumps(state))
        result = summarize(self.path)
        self.assertIn("wait_failed", result["comparison_exclusions"])
        self.assertEqual(result["arms"]["wait"]["model"]["failures"], {"worker/integrity/timeout": 1})
        model.update(failed=0, running=True, attempts=[])
        file.write_text(json.dumps(state))
        result = summarize(self.path)
        self.assertIn("wait_running", result["comparison_exclusions"])
        self.assertIsNone(result["arms"]["wait"]["model"]["elapsed_mean_ms"])

    def test_rejects_invalid_trials(self):
        for filename, mutate, reason in (
            ("meta", lambda d: d.update(wall_seconds=60), "clock drift"),
            ("meta", lambda d: d.update(schedule_sha256="different"), "schedule"),
            ("wait", lambda d: d["sequences"][0].update(extensions=1), "policy extension"),
            ("wait", lambda d: d["cerebral"].update(review_only=False), "review mode"),
            ("cerebral", lambda d: d["metrics"].update(dropped_messages=1), "proxy totals"),
            ("cerebral", lambda d: d["cerebral"].update(started=3), "history truncated"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                fixture(self.path, 30)
                file = self.path / (filename + ".json")
                data = json.loads(file.read_text())
                mutate(data)
                file.write_text(json.dumps(data))
                summarize(self.path)

    def test_missing_samples_and_transport_errors_rejected(self):
        file = self.path / "requests.jsonl"
        rows = [json.loads(row) for row in file.read_text().splitlines()]
        rows[1][2][0] = 0
        write_lines(file, rows)
        with self.assertRaisesRegex(ValueError, "transport"):
            summarize(self.path)
        fixture(self.path, 30)
        file = self.path / "resources.jsonl"
        file.write_text(file.read_text().split("\n", 1)[1])
        with self.assertRaisesRegex(ValueError, "resource samples"):
            summarize(self.path)
