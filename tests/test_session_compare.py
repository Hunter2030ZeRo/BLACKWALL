import unittest

from session_compare import changes, compare, compare_requests
from session_summary import summarize_requests


class SessionComparison(unittest.TestCase):
    def test_rate_change_uses_counts_and_empty_passes_stay_unknown(self):
        a = summarize_requests([[403, 1, 0], [200, 3, 0], [200, 5, 0]])
        b = summarize_requests([[403, 1, 0], [403, 2, 0], [200, 4, 0]])
        delta = compare_requests(a, b)
        self.assertEqual(delta["blocked_pct"]["delta_pp"], 33.3333)
        self.assertEqual(delta["p99_us"]["delta"], -1)
        blocked = summarize_requests([[403, 1, 0]] * 3)
        self.assertIsNone(compare_requests(a, blocked)["passed_p99_us"]["delta"])

    def test_mismatched_inputs_are_rejected(self):
        meta = dict(schedule_sha256="same", seconds=1800, model="local")
        for key in meta:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                compare({"meta": meta}, {"meta": {**meta, key: "different"}})

    def test_missing_gpu_sample_is_not_zero(self):
        data = changes({"vram_mean_mib": None}, {"vram_mean_mib": 30}, ["vram_mean_mib"])
        self.assertIsNone(data["vram_mean_mib"]["delta"])
