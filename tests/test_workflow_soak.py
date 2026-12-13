"""Offline replay and recorder checks. No network, GPU, credentials or timed waits."""
import asyncio
from collections import Counter
import contextlib
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import workflow_fixture as orders
import workflow_soak as soak


class WorkflowSoak(unittest.TestCase):
    def test_service_replay_has_the_same_side_effects_with_and_without_local_rejection(self):
        plan = list(orders.schedule())
        self.assertEqual(Counter(e[2] for e in plan), dict(normal=180, retry=120, duplicate=40,
                                                          out_of_order=20, conflict=20, unknown=20))
        self.assertEqual(plan, sorted(plan))
        self.assertTrue(all(a[0] < b[0] for a, b in zip(plan, plan[1:])))
        for enforce in (False, True):
            ledger = orders.Ledger()
            for _, session, label, path, record, key, value in plan:
                if enforce and label in ("duplicate", "out_of_order", "conflict"):
                    continue
                before = ledger.counts["mutations"]
                self.assertEqual(ledger.apply(session, path, record, key, value),
                                 label in ("normal", "retry"))
                self.assertEqual(ledger.counts["mutations"] - before, int(label == "normal"))
            self.assertEqual(ledger.counts, dict(forwarded=320 if enforce else 400,
                                                 denied=20 if enforce else 100, commits=60,
                                                 mutations=180, replays=120))

    def test_untrusted_worker_cannot_use_the_openai_key_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "config.json"
            planner = dict(endpoint="https://api.openai.com/v1/responses",
                           api_key_env="BLACKWALL_INFERENCE_KEY")
            config.write_text(json.dumps(dict(access_routes=routes(), cerebral=dict(
                planner=planner, workers=dict(integrity=dict(planner, endpoint="https://unused.example"))))))
            with self.assertRaisesRegex(ValueError, "OpenAI Responses"):
                asyncio.run(soak.run(root / "unused", config, 90, key_file=root / "missing"))

    def test_recording_preserves_p0_schedule_and_keeps_only_public_fields(self):
        configs, shifts = [], []

        @contextlib.contextmanager
        def service(mode, *, cerebral, started, access_routes, handler, daemon_env):
            self.assertEqual(mode, "enforce")
            self.assertEqual(access_routes, routes())
            self.assertIsNone(daemon_env)
            configs.append(cerebral)
            index = len(configs)
            started(SimpleNamespace(pid=index), None)
            yield index, index, None

        async def inline(func, *args):
            if func is orders.call:
                shifts.append(args[0])
            return func(*args)

        def snapshot(sock):
            attempt = dict(trigger=4, started_ms=100, elapsed_ms=20, action="inspect", basis=None,
                           failure=None, route=1, episode=1, outcome=None, summary="private")
            cfg = configs[sock - 1]
            model = None if cfg is None else dict(
                **cfg, started=2, failed=0, pending=0, running=False, skipped=0, reflex_only=0,
                coalesced=0, dropped=0, expired=0, active_guard_skips=0,
                attempts=[attempt, dict(attempt, workflow=True)])
            return dict(metrics={}, sequences=[{}], cerebral=model, uptime_ms=100,
                        workflows=[dict(rejected=4, detail="private")],
                        workflow_limits=[dict(peak=1, label="private")])

        with tempfile.TemporaryDirectory() as temp:
            config, output = Path(temp) / "config.json", Path(temp) / "output"
            config.write_text(json.dumps(dict(access_routes=routes(), cerebral=dict(
                planner=dict(endpoint="http://127.0.0.1:1234", model="private"),
                interval_ms=1000, timeout_ms=10000))))
            with (
                patch.multiple(soak, service=service, snapshot=snapshot, BLACKWALL=config,
                               wait_until=AsyncMock()),
                patch.multiple(soak.p0, measure=AsyncMock(), process_sample=lambda pid: None,
                               wait_until=AsyncMock(), call=lambda port, entry, start: [200, port, 1]),
                patch.object(orders, "call", lambda port, entry, start: [200, port, 1, True]),
                patch.object(asyncio, "to_thread", inline),
            ):
                asyncio.run(soak.run(output, config, 90))
            self.assertIsNone(configs[0])
            self.assertTrue(configs[1]["review_only"])
            self.assertEqual(configs[2], dict(configs[1], review_only=False))
            self.assertEqual(shifts[:9], [1, 2, 3, 2, 3, 1, 3, 1, 2])
            meta = json.loads((output / "meta.json").read_text())
            first_period = sorted(e for e in soak.schedule() if e[0] < 90)
            self.assertEqual(meta["schedule_sha256"], hashlib.sha256(json.dumps(first_period).encode()).hexdigest())
            self.assertEqual((meta["expected_per_arm"], meta["workflow_expected_per_arm"]), (268, 20))
            self.assertEqual(len((output / "requests.jsonl").read_text().splitlines()), 268)
            rows = (output / "workflow.jsonl").read_text().splitlines()
            self.assertEqual(len(rows), 20)
            self.assertEqual(json.loads(rows[1]), [1, [200, 1, 1, True], [200, 2, 1, True], [200, 3, 1, True]])
            state = json.loads((output / "wait.json").read_text())
            self.assertEqual([r["workflow"] for r in state["cerebral"]["attempts"]], [False, True])
            self.assertEqual(state["workflows"], [dict(rejected=4)])
            for file in output.iterdir():
                self.assertNotIn("private", file.read_text())


def routes():
    return [dict(method="POST", path=p) for p in ("/records", *orders.STEPS)]
