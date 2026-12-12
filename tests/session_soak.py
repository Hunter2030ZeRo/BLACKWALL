"""Paired 30-minute session experiment. Only the in-process synthetic service is reachable."""
import argparse
import asyncio
import contextlib
import hashlib
import http.client
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from semantic_fixture import CONFIG, fixture, send, snapshot
from soak import gpu_memory, process_sample
from test_loopback import BLACKWALL

SECONDS = 1800
ARMS = ("reflex", "cerebral")


def schedule():
    # Each period has two overlapping investigations and a fully interleaved
    # session. Labels describe the synthetic service's expected decision.
    for period in range(SECONDS // 90):
        start = period * 90
        for lane, offset in enumerate((0, 8)):
            name = f"mixed-{period}-{lane}"
            t = start + offset
            yield t + .1, name, "returning", "account-1"
            for i in range(15):
                yield t + 1 + 5 * i, name, "denied_cluster", f"denied-{i}"
            for i in range(12):
                target = ("account-1", f"report-{i}", "summary", "account-1")[i % 4]
                group = ("returning", "new_similar", "alternate_format", "returning")[i % 4]
                yield t + 12.25 + 5 * i, name, group, target
            yield t + 76.25, name, "after_expiry", "account-1"
        for i in range(15):
            name = f"interleaved-{period}"
            yield start + 2.5 + 5 * i, name, "denied_alternating", f"denied-{i}"
            yield start + 4.5 + 5 * i, name, "alternating_normal", f"item-{i}"
        for i in range(180):
            yield start + .375 + i / 2, f"normal-{i % 8}", "control", f"record-{i}"


def call(port, entry, start):
    at, session, group, target = entry
    begin = time.monotonic()
    try:
        status, headers, data = send(port, target, session)
        end = time.monotonic()
        if status == 200:
            doc = json.loads(data)
            if ("X-Fixture" not in headers or doc["record"] != target or
                    doc["granted"] != (not group.startswith("denied_"))):
                status = -1
        elif status != 403 or "X-Fixture" in headers:
            status = -status
    except (OSError, ValueError, KeyError, EOFError, http.client.HTTPException):
        end = time.monotonic()
        status = 0
    return [status, round((end - begin) * 1e6), round((begin - start - at) * 1e6)]


async def wait_until(when):
    await asyncio.sleep(max(0, when - time.monotonic()))


async def run(path, model_pid):
    if (Path("/proc") / str(model_pid) / "comm").read_text().strip() != "llama-server":
        raise ValueError("Expected a local llama-server process")
    if not (await gpu_memory()).get(model_pid):
        raise ValueError("Expected CUDA allocation on GPU 0")
    cfg = CONFIG["cerebral"]
    if cfg["planner"]["endpoint"] != "http://127.0.0.1:18976/v1/chat/completions" or cfg.get("workers"):
        raise ValueError("Only the local model fixture is supported")
    plan = sorted(schedule())
    path.mkdir(exist_ok=False)
    with contextlib.ExitStack() as stack:
        pids = {"llm": model_pid}
        servers = {}
        for name in ARMS:
            def record(proc, _config, name=name):
                pids[name] = proc.pid
            port, sock, _ = stack.enter_context(fixture(
                cfg=cfg if name == "cerebral" else None, started=record))
            servers[name] = (port, sock)
        for pid in pids.values():
            process_sample(pid)
        raw = stack.enter_context((path / "requests.jsonl").open("x", buffering=1))
        measures = stack.enter_context((path / "resources.jsonl").open("x", buffering=1))
        history = stack.enter_context((path / "history.jsonl").open("x", buffering=1))
        meta = dict(seconds=SECONDS, ticks_per_second=os.sysconf("SC_CLK_TCK"),
                    expected_per_arm=len(plan), model=cfg["planner"]["model"],
                    binary_sha256=hashlib.sha256(BLACKWALL.read_bytes()).hexdigest(),
                    schedule_sha256=hashlib.sha256(json.dumps(plan).encode()).hexdigest())
        start = time.monotonic() + 1
        meta["start_utc"] = datetime.fromtimestamp(time.time() + 1, timezone.utc).isoformat()
        (path / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")

        async def measure():
            for second in range(0, SECONDS + 1, 5):
                await wait_until(start + second)
                sample = {"at_s": round(time.monotonic()-start, 6)}
                for name, pid in pids.items():
                    sample[name] = process_sample(pid)
                alloc = await gpu_memory()
                for name, pid in pids.items():
                    sample[name]["vram_mib"] = alloc.get(pid, 0) if model_pid in alloc else None
                print(json.dumps(sample), file=measures)
                if second % 30 == 0:
                    status = await asyncio.to_thread(snapshot, servers["cerebral"][1])
                    c = status["cerebral"]
                    brief = dict(second=second, requests=status["metrics"], sequence=status["sequences"][0],
                                 started=c["started"], failed=c["failed"], pending=c["pending"], running=c["running"])
                    print(json.dumps(brief), file=history)
                    print(second, "s", brief["started"], "reviews", brief["failed"], "failures", flush=True)

        async def traffic():
            for i, entry in enumerate(plan):
                await wait_until(start + entry[0])
                order = ARMS if i % 2 == 0 else ARMS[::-1]
                pair = await asyncio.gather(*(asyncio.to_thread(call, servers[k][0], entry, start) for k in order))
                if i % 2:
                    pair.reverse()
                print(json.dumps([i, *pair]), file=raw)
            await wait_until(start + SECONDS)

        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(measure())
            tasks.create_task(traffic())
        for name, (_, sock) in servers.items():
            state = snapshot(sock)
            data = {k: state[k] for k in ("uptime_ms", "metrics", "sequences", "route_security", "cerebral")}
            (path / (name + ".json")).write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--cuda-pid", type=int, required=True)
    args = parser.parse_args()
    asyncio.run(run(args.output, args.cuda_pid))
