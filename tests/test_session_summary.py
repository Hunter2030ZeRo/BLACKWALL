"""Offline consistency checks for the paired low-rate measurement."""
from collections import Counter
import unittest

from session_soak import schedule, SECONDS
from session_summary import cohort, resource_summary, summarize_requests


class SessionSummary(unittest.TestCase):
    def test_input_pairing_and_truth(self):
        plan = sorted(schedule())
        self.assertEqual(len(plan), 5360)
        self.assertEqual(len(set(row[0] for row in plan)), len(plan))
        self.assertTrue(0 <= plan[0][0] < plan[-1][0] < SECONDS)
        totals = Counter()
        sessions = {}
        for _, session, label, target in plan:
            group = cohort(label)
            self.assertEqual(group == "denied", target.startswith("denied-"))
            totals[group] += 1
            sessions.setdefault(session, set()).add(group)
        self.assertEqual(totals, dict(denied=900, mixed_normal=860, control=3600))
        self.assertEqual(sum(groups == {"denied", "mixed_normal"} for groups in sessions.values()), 60)

    def test_errors_are_not_blocks_or_passes(self):
        out = summarize_requests([[403, 10, 1], [200, 7, 8], [0, 20, 1]])
        self.assertEqual(out["blocked_pct"], 50)
        self.assertEqual(out["errors"], 1)
        self.assertEqual((out["p99_us"], out["passed_p99_us"], out["scheduled_p99_us"]),
                         (10, 7, 15))

    def test_peak_of_sum_and_missing_gpu_samples(self):
        def proc(ticks, mib, gpu):
            return dict(ticks=ticks, rss_kib=1024 * mib, vram_mib=gpu)
        rows = [dict(at_s=0, a=proc(3, 5, 0), b=proc(100, 8, 64)),
                dict(at_s=5, a=proc(53, 7, None), b=proc(800, 6, None))]
        out = resource_summary(rows, ["a", "b"], 100)
        self.assertEqual(out["cpu_one_core_pct"], 150)
        self.assertEqual(out["rss_max_mib"], 13)
        self.assertEqual(out["vram_samples"], 1)
        self.assertEqual(out["vram_mean_mib"], 64)
