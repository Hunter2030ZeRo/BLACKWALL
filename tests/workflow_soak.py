"""Run the unchanged P0 record schedule and a separate P1 order stream on each daemon."""
import argparse
import asyncio
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time

import session_api_soak as p0
import workflow_fixture as orders
from semantic_fixture import snapshot
from session_soak import SECONDS, schedule, wait_until
from test_loopback import BLACKWALL, service


async def workflow_traffic(plan, ports, start, raw):
    for i, entry in enumerate(plan):
        await wait_until(start + entry[0])
        shift = i % len(p0.ARMS)
        order = p0.ARMS[shift:] + p0.ARMS[:shift]
        jobs = (asyncio.to_thread(orders.call, ports[k], entry, start) for k in order)
        results = dict(zip(order, await asyncio.gather(*jobs), strict=True))
        print(json.dumps([i, *(results[k] for k in p0.ARMS)]), file=raw)


def public_state(state, ledger):
    data = p0.public_state(state)
    if data["cerebral"]:
        for row, original in zip(data["cerebral"]["attempts"], state["cerebral"]["attempts"], strict=True):
            row["workflow"] = original.get("workflow") is True
    data["workflows"] = list(map(p0.numbers, state["workflows"]))
    if "workflow_limits" in state:
        data["workflow_limits"] = list(map(p0.numbers, state["workflow_limits"]))
    data["service"] = ledger.counts.copy()
    return data


def digest(rows):
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


async def run(path, config, seconds=SECONDS, model_label="unspecified", key_file=None):
    if not 90 <= seconds <= SECONDS or seconds % 90:
        raise ValueError(f"seconds must be a multiple of 90 from 90 to {SECONDS}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", model_label):
        raise ValueError("use a short public model alias without paths or URLs")
    settings = json.loads(config.read_text())
    cfg, routes = settings["cerebral"], settings["access_routes"]
    if [(r["method"], r["path"]) for r in routes] != [
            ("POST", name) for name in ("/records", *orders.STEPS)]:
        raise ValueError("expected the P0 record route followed by the three order routes")
    profiles = [cfg["planner"], *cfg.get("workers", {}).values()]
    source = "loopback_api" if all(map(p0.loopback, profiles)) else "remote_api"
    daemon_env = None
    if key_file is not None:
        if any(p["endpoint"] != "https://api.openai.com/v1/responses"
               or p.get("api_key_env") != "BLACKWALL_INFERENCE_KEY" for p in profiles):
            raise ValueError("key file requires the OpenAI Responses endpoint and BLACKWALL_INFERENCE_KEY")
        daemon_env = dict(os.environ, BLACKWALL_INFERENCE_KEY=key_file.read_text().strip())
    plan = sorted(e for e in schedule() if e[0] < seconds)
    workflow = sorted(e for e in orders.schedule() if e[0] < seconds)
    meta = dict(seconds=seconds, ticks_per_second=os.sysconf("SC_CLK_TCK"),
                expected_per_arm=len(plan), schedule_sha256=digest(plan),
                workflow_expected_per_arm=len(workflow), workflow_schedule_sha256=digest(workflow),
                arms=p0.ARMS, roles=p0.ROLES, source=source, model=model_label,
                timeout_ms=cfg["timeout_ms"], interval_ms=cfg["interval_ms"],
                max_api_calls=cfg.get("max_api_calls"),
                binary_sha256=hashlib.sha256(BLACKWALL.read_bytes()).hexdigest())
    path.mkdir(exist_ok=False)
    with contextlib.ExitStack() as stack:
        pids, ports, socks, ledgers = {}, {}, {}, {}
        for name in p0.ARMS:
            def record(proc, _config, name=name):
                pids[name] = proc.pid
            ledgers[name] = orders.Ledger()
            ports[name], socks[name], _ = stack.enter_context(service(
                "enforce", cerebral=p0.arm_config(cfg, name), started=record,
                access_routes=routes, handler=ledgers[name].handler(),
                daemon_env=daemon_env if name != "reflex" else None))
            p0.process_sample(pids[name])
        raw, changes, measures, history = [
            stack.enter_context((path / (name + ".jsonl")).open("x", buffering=1))
            for name in ("requests", "workflow", "resources", "history")]
        start, wall = time.monotonic() + 1, time.time() + 1
        meta["start_utc"] = datetime.fromtimestamp(wall, timezone.utc).isoformat()
        metadata = path / "meta.json"
        metadata.write_text(json.dumps(meta, indent=2) + "\n")
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(p0.measure(pids, socks, start, seconds, measures, history))
            tasks.create_task(p0.traffic(plan, ports, start, seconds, raw))
            tasks.create_task(workflow_traffic(workflow, ports, start, changes))
        meta.update(monotonic_seconds=round(time.monotonic() - start, 6),
                    wall_seconds=round(time.time() - wall, 6))
        for name, sock in socks.items():
            data = public_state(snapshot(sock), ledgers[name])
            (path / (name + ".json")).write_text(json.dumps(data, indent=2) + "\n")
    metadata.write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--config", type=Path, required=True, help="workflow routes and cerebral section")
    parser.add_argument("--seconds", type=int, default=SECONDS)
    parser.add_argument("--model-label", default="unspecified", help="public alias saved in results")
    parser.add_argument("--openai-key-file", type=Path, help="read a key for the two OpenAI clients only")
    args = parser.parse_args()
    asyncio.run(run(args.output, args.config, args.seconds, args.model_label, args.openai_key_file))
