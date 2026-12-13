"""Extend local P0 records with deterministic workflow observations. No live API."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from session_api_soak import ARMS
from session_summary import rows
from test_session_api_summary import write_lines
from workflow_fixture import schedule
from workflow_summary import BASELINE, summarize


def fixture(path):
    for name in ("requests.jsonl", "resources.jsonl", "history.jsonl"):
        shutil.copyfile(BASELINE.parent / name, path / name)
    meta = json.loads(BASELINE.with_name("meta.json").read_text())
    plan = sorted(schedule())
    meta.update(workflow_schedule_sha256=hashlib.sha256(json.dumps(plan).encode()).hexdigest(),
                workflow_expected_per_arm=len(plan))
    (path / "meta.json").write_text(json.dumps(meta))
    entries = []
    for i, (_, _, label, *_) in enumerate(plan):
        if label in ("normal", "retry"):
            item = [200, 5000, 100, True]
        elif label == "unknown":
            item = [200, 1000, 100, False]
        else:
            item = [409, 200, 100, None]
        entries.append([i, item, item, item])
    write_lines(path / "workflow.jsonl", entries)
    for arm in ARMS:
        filename = f"{arm}.json"
        state = json.loads(BASELINE.with_name(filename).read_text())
        state["workflows"] = [dict(duplicates=40, conflicts=20, out_of_order=20, retries=120,
                                   rejected=80, episodes=20, untracked=0, completed=180, replays=120,
                                   denied=20, unconfirmed=0, concurrent=0, forwarded=320,
                                   invalidated=0, review_untracked=0)]
        state["service"] = dict(forwarded=320, mutations=180, commits=60, replays=120, denied=20)
        state["metrics"]["forwarded_requests"] += 320
        state["metrics"]["rejected_requests"] += 80
        if model := state["cerebral"]:
            for a in model["attempts"]:
                a["workflow"] = False
            model["attempts"].extend(dict(workflow=True, episode=i+1, route=1, elapsed_ms=20,
                                           action="inspect", outcome=None, failure=None)
                                     for i in range(20))
            model["started"] += 20
            model["api_usage"].update(calls=320, metered=320)
        (path / filename).write_text(json.dumps(state))


class WorkflowSummary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        fixture(self.path)

    def test_combined_stats_and_unchanged_p0_cohorts(self):
        result = summarize(self.path)
        self.assertTrue(result["valid_for_comparison"], result["comparison_exclusions"])
        self.assertEqual(result["total_per_arm"], 5760)
        a = result["arms"]["reflex"]["requests"]
        self.assertEqual((a["normal"]["n"], a["denied"]["n"]), (4760, 1000))
        self.assertEqual((a["normal"]["p99_us"], a["read_normal"]["p99_us"]), (5000, 2841))
        self.assertEqual(a["workflow_retry"]["passed"], 120)
        self.assertEqual(a["workflow_known_denied"]["blocked_pct"], 100)
        self.assertEqual(a["workflow_denied"]["blocked_pct"], 80)
        self.assertEqual(a["workflow_unknown"]["passed"], 20)
        self.assertEqual(result["arms"]["wait"]["model"]["workflow"]["completed"], 20)
        self.assertEqual(result["paired"]["cerebral_minus_wait"]["requests"]["denied"]
                         ["only_after_blocked"], 8)
        previous = result["historical"]["arms"]["cerebral"]["read_requests"]
        self.assertEqual(previous["denied"]["blocked_pct"]["delta_pp"], 0)
        self.assertEqual(previous["denied"]["n"], 900)

    def test_reject_inconsistent_claims(self):
        for name, mutate, reason in (
            ("reflex", lambda d: d["service"].update(mutations=181), "service mutation"),
            ("wait", lambda d: d["workflows"][0].update(denied=19), "workflow service decisions"),
            ("wait", lambda d: d["cerebral"]["attempts"][-1].update(action="guard_session"),
             "workflow action"),
            ("cerebral", lambda d: d["cerebral"]["attempts"][0]["impact"].update(policy_rejected=1),
             "episode block mismatch"),
            ("meta", lambda d: d.update(wall_seconds=9000), "clock drift"),
            ("meta", lambda d: d.update(workflow_schedule_sha256="wrong"), "workflow schedule"),
        ):
            with self.subTest(name=name, reason=reason):
                file = self.path / (name + ".json")
                original = file.read_text()
                data = json.loads(original)
                mutate(data)
                file.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, reason):
                    summarize(self.path)
                file.write_text(original)

    def test_missing_workflow_or_wrong_decision(self):
        path = self.path / "workflow.jsonl"
        records = rows(path)
        write_lines(path, records[:-1])
        with self.assertRaisesRegex(ValueError, "incomplete workflow"):
            summarize(self.path)
        records[0][1][3] = False
        write_lines(path, records)
        with self.assertRaisesRegex(ValueError, "application decision"):
            summarize(self.path)

    def test_false_positive_on_an_exact_retry_counts_against_normal(self):
        path = self.path / "workflow.jsonl"
        entries = rows(path)
        self.assertEqual(sorted(schedule())[1][2], "retry")
        entries[1][1] = [409, 150, 1, None]
        write_lines(path, entries)
        file = self.path / "reflex.json"
        state = json.loads(file.read_text())
        state["metrics"].update(forwarded_requests=5679, rejected_requests=81)
        state["workflows"][0].update(forwarded=319, rejected=81, retries=119, replays=119, conflicts=21)
        state["service"].update(forwarded=319, replays=119)
        file.write_text(json.dumps(state))
        result = summarize(self.path)
        a = result["arms"]["reflex"]["requests"]
        self.assertEqual((a["workflow_retry"]["blocked"], a["normal"]["blocked"]), (1, 1))
        self.assertEqual(a["denied"]["blocked"], 80)
        self.assertEqual(result["paired"]["wait_minus_reflex"]["requests"]["normal"]
                         ["only_before_blocked"], 1)

    def test_failed_reviews_and_unmetered_calls_exclude_comparison(self):
        file = self.path / "wait.json"
        state = json.loads(file.read_text())
        model = state["cerebral"]
        model["attempts"][-1].update(action=None, failure=["plan", "timeout"])
        model["failed"] = 1
        model["api_usage"]["metered"] -= 1
        file.write_text(json.dumps(state))
        data = summarize(self.path)
        self.assertFalse(data["valid_for_comparison"])
        self.assertIsNone(data["historical"])
        self.assertEqual(data["arms"]["wait"]["model"]["workflow"]["failed"], 1)
        self.assertEqual(data["comparison_exclusions"], ["wait_failed", "wait_api_usage"])
