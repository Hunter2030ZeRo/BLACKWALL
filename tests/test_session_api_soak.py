"""Exercise the three-arm recorder without a daemon, GPU or provider calls."""
import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import session_api_soak as soak


class SessionApiSoak(unittest.TestCase):
    def test_vram_unknown_distinct_from_empty_and_multi_device(self):
        for text, code, expected in ((b"", 1, None), (b"", 0, {}),
                                     (b"1, [N/A]", 0, None), (b"1, 3\n2, 4\n1, 5", 0, {1: 8, 2: 4})):
            proc = SimpleNamespace(returncode=code, communicate=AsyncMock(return_value=(text, None)))
            with self.subTest(text=text, code=code), patch.object(
                    asyncio, "create_subprocess_exec", return_value=proc):
                self.assertEqual(asyncio.run(soak.allocations()), expected)
        with patch.object(asyncio, "create_subprocess_exec", side_effect=FileNotFoundError):
            self.assertIsNone(asyncio.run(soak.allocations()))

    def test_public_attempt_keeps_only_typed_decision_and_effect(self):
        attempt = dict(trigger=1, started_ms=2, elapsed_ms=3, route=0, episode=1,
                       action="guard_session", basis=None, failure=None, summary="private",
                       outcome=dict(result="session_guarded", until_ms=20, text="private"),
                       impact=dict(installed_ms=5, effect=dict(blocked=1, raw="private")))
        saved = soak.public_attempt(attempt)
        self.assertNotIn("private", json.dumps(saved))
        self.assertEqual(saved["outcome"], dict(result="session_guarded", until_ms=20))
        self.assertEqual(saved["impact"]["effect"], dict(blocked=1))

    def test_openai_key_file_is_never_opened_for_a_custom_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            planner = dict(endpoint="https://api.openai.com/v1/responses",
                           api_key_env="BLACKWALL_INFERENCE_KEY")
            worker = dict(planner, endpoint="https://unused.example/v1/responses")
            config = base / "config.json"
            config.write_text(json.dumps(dict(cerebral=dict(planner=planner, workers=dict(integrity=worker)))))
            with self.assertRaisesRegex(ValueError, "OpenAI Responses endpoint"):
                asyncio.run(soak.run(base / "output", config, 90, key_file=base / "missing"))
            self.assertFalse((base / "output").exists())

    def test_short_recording_is_paired_and_omits_private_config_and_reviews(self):
        configs = []
        order = []

        async def inline(func, *args):
            if func is soak.call:
                order.append(args[0])
            return func(*args)

        @contextlib.contextmanager
        def fixture(*, cfg, started, p0, daemon_env):
            self.assertIsNone(daemon_env)
            self.assertTrue(p0)
            configs.append(cfg)
            index = len(configs)
            started(SimpleNamespace(pid=index), None)
            yield index, index, None

        def snapshot(sock):
            cfg = configs[sock - 1]
            c = None if cfg is None else dict(
                **cfg, review="private prose", attempts=[], running=False, started=0, failed=0,
                pending=0, skipped=0, reflex_only=0, coalesced=0, dropped=0, expired=0,
                active_guard_skips=0, api_usage=dict(input_tokens=123, detail="private"))
            return dict(cerebral=c, uptime_ms=100, metrics={}, sequences=[{}])

        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.json"
            output = Path(temp) / "results"
            planner = dict(endpoint="https://private.example", token_file="/private",
                           model="private-deployment")
            config.write_text(json.dumps(dict(upstream="private", cerebral=dict(
                planner=planner, timeout_ms=7000, interval_ms=1000, allow_rate_limit=True))))
            with (
                patch.multiple(soak, fixture=fixture, snapshot=snapshot, BLACKWALL=config,
                               process_sample=lambda pid: dict(ticks=pid),
                               call=lambda port, entry, start: [200, port, 0],
                               allocations=AsyncMock(return_value=None), wait_until=AsyncMock()),
                patch.object(asyncio, "to_thread", inline),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                asyncio.run(soak.run(output, config, 90, "public"))
            self.assertEqual(order[:9], [1, 2, 3, 2, 3, 1, 3, 1, 2])
            self.assertIsNone(configs[0])
            self.assertTrue(configs[1]["review_only"])
            self.assertEqual(configs[2], dict(configs[1], review_only=False))
            self.assertTrue(configs[2]["allow_session_guard"])
            self.assertFalse(configs[2]["allow_rate_limit"])
            self.assertEqual(configs[2]["planner"], planner)
            for file in output.iterdir():
                self.assertNotIn("private", file.read_text())
            model = json.loads((output / "cerebral.json").read_text())["cerebral"]
            self.assertEqual(model["api_usage"], dict(input_tokens=123))
            meta = json.loads((output / "meta.json").read_text())
            self.assertEqual((meta["model"], meta["source"]), ("public", "remote_api"))
            self.assertEqual(meta["expected_per_arm"], 268)
            requests = (output / "requests.jsonl").read_text().splitlines()
            self.assertEqual(len(requests), 268)
            for i, row in enumerate(requests):
                self.assertEqual(json.loads(row), [i, [200, 1, 0], [200, 2, 0], [200, 3, 0]])
            resources = (output / "resources.jsonl").read_text().splitlines()
            self.assertEqual(len(resources), 19)
            self.assertEqual(json.loads(resources[-1])["wait"], dict(ticks=2, vram_mib=None))
            history = (output / "history.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(r)["second"] for r in history], [0, 30, 60, 90])
