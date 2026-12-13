"""Three BLACKWALL processes, one loopback workload, two independent API clients."""
import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from semantic_fixture import fixture, snapshot
from session_soak import SECONDS, call, schedule, wait_until
from soak import process_sample
from test_loopback import BLACKWALL

ARMS = ("reflex", "wait", "cerebral")
ROLES = dict(reflex="initial_only", wait="review_only", cerebral="policy_extension")
COUNTERS = ("started", "failed", "pending", "running")


def loopback(profile):
    host = urlsplit(profile["endpoint"]).hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def arm_config(cfg, name):
    if name == "reflex":
        return None
    return dict(cfg, allow_rate_limit=False, allow_containment=False, review_pressure=False,
                allow_session_guard=True, review_only=name == "wait")


async def allocations():
    """Sum local compute allocations across GPUs. Unknown is distinct from zero."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "nvidia-smi", "--query-compute-apps=pid,used_gpu_memory", "--format=csv,noheader,nounits",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except OSError:
        return None
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), 3)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return None
    if proc.returncode:
        return None
    totals = {}
    for line in stdout.splitlines():
        match = re.fullmatch(rb"\s*(\d+),\s*(\d+)\s*", line)
        if not match:  # unsupported allocation accounting, e.g. [N/A]
            return None
        pid, mib = map(int, match.groups())
        totals[pid] = totals.get(pid, 0) + mib
    return totals


def numbers(fields):
    return {k: v for k, v in fields.items() if v is None or isinstance(v, int)}


def public_attempt(attempt):
    # Action, basis, failure and execution result are closed Rust enums. Exclude
    # reviewer text, provider information and any future free-form fields.
    data = {k: attempt[k] for k in ("trigger", "started_ms", "elapsed_ms", "route", "episode",
                                    "action", "basis", "failure")}
    outcome = attempt["outcome"]
    data["outcome"] = dict(numbers(outcome), result=outcome["result"]) if outcome else None
    if impact := attempt.get("impact"):
        data["impact"] = dict(numbers(impact), effect=numbers(impact["effect"]))
    return data


def public_state(state):
    c = state["cerebral"]
    model = None
    if c is not None:
        model = {key: c[key] for key in (*COUNTERS, "allow_session_guard", "review_only",
                                         "skipped", "reflex_only", "coalesced", "dropped",
                                         "expired", "active_guard_skips")}
        model["attempts"] = [public_attempt(a) for a in c["attempts"]]
        if c.get("api_usage") is not None:
            model["api_usage"] = {k: v for k, v in c["api_usage"].items() if type(v) is int}
    return dict(uptime_ms=state["uptime_ms"], metrics=numbers(state["metrics"]),
                sequences=list(map(numbers, state["sequences"])), cerebral=model)


def brief(sock):
    state = snapshot(sock)
    counters = {key: state["cerebral"][key] for key in COUNTERS}
    return dict(requests=numbers(state["metrics"]), sequence=numbers(state["sequences"][0]),
                **counters)


async def traffic(plan, ports, start, seconds, raw):
    for i, entry in enumerate(plan):
        await wait_until(start + entry[0])
        shift = i % len(ARMS)
        order = ARMS[shift:] + ARMS[:shift]
        result = await asyncio.gather(*(asyncio.to_thread(call, ports[k], entry, start) for k in order))
        by_arm = dict(zip(order, result, strict=True))
        print(json.dumps([i, *(by_arm[k] for k in ARMS)]), file=raw)
    await wait_until(start + seconds)


async def measure(pids, socks, start, seconds, measures, history):
    for second in range(0, seconds + 1, 5):
        await wait_until(start + second)
        sample = {"at_s": round(time.monotonic() - start, 6)}
        for name, pid in pids.items():
            sample[name] = process_sample(pid)
        alloc = await allocations()
        for name, pid in pids.items():
            sample[name]["vram_mib"] = alloc.get(pid, 0) if alloc is not None else None
        print(json.dumps(sample), file=measures)
        if second % 30 == 0:
            wait, cerebral = await asyncio.gather(
                *(asyncio.to_thread(brief, socks[k]) for k in ARMS[1:]))
            print(json.dumps(dict(second=second, wait=wait, cerebral=cerebral)), file=history)
            print(second, "s, reviews started/failed", " ".join(
                f"{name} {data['started']}/{data['failed']}"
                for name, data in (("wait", wait), ("cerebral", cerebral))), flush=True)


async def run(path, config, seconds=SECONDS, model_label="unspecified", key_file=None):
    if not 30 <= seconds <= SECONDS or seconds % 30:
        raise ValueError(f"seconds must be a multiple of 30 from 30 to {SECONDS}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", model_label):
        raise ValueError("use a short public model alias without paths or URLs")
    cfg = json.loads(config.read_text())["cerebral"]
    profiles = [cfg["planner"], *cfg.get("workers", {}).values()]
    source = "loopback_api" if all(map(loopback, profiles)) else "remote_api"
    daemon_env = None
    if key_file is not None:
        if any(p["endpoint"] != "https://api.openai.com/v1/responses"
               or p.get("api_key_env") != "BLACKWALL_INFERENCE_KEY" for p in profiles):
            raise ValueError("key file requires the OpenAI Responses endpoint and BLACKWALL_INFERENCE_KEY")
        daemon_env = dict(os.environ, BLACKWALL_INFERENCE_KEY=key_file.read_text().strip())
    plan = sorted(entry for entry in schedule() if entry[0] < seconds)
    meta = dict(seconds=seconds, ticks_per_second=os.sysconf("SC_CLK_TCK"),
                expected_per_arm=len(plan), arms=ARMS, roles=ROLES, source=source,
                model=model_label, timeout_ms=cfg["timeout_ms"], interval_ms=cfg["interval_ms"],
                binary_sha256=hashlib.sha256(BLACKWALL.read_bytes()).hexdigest(),
                schedule_sha256=hashlib.sha256(json.dumps(plan).encode()).hexdigest())
    path.mkdir(exist_ok=False)
    with contextlib.ExitStack() as stack:
        pids, ports, socks = {}, {}, {}
        for name in ARMS:
            def record(proc, _config, name=name):
                pids[name] = proc.pid
            ports[name], socks[name], _ = stack.enter_context(
                fixture(cfg=arm_config(cfg, name), started=record, p0=True,
                        daemon_env=daemon_env if name != "reflex" else None))
            process_sample(pids[name])
        raw, measures, history = [
            stack.enter_context((path / filename).open("x", buffering=1))
            for filename in ("requests.jsonl", "resources.jsonl", "history.jsonl")]
        start, wall = time.monotonic() + 1, time.time() + 1
        meta["start_utc"] = datetime.fromtimestamp(wall, timezone.utc).isoformat()
        metadata = path / "meta.json"
        metadata.write_text(json.dumps(meta, indent=2) + "\n")
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(measure(pids, socks, start, seconds, measures, history))
            tasks.create_task(traffic(plan, ports, start, seconds, raw))
        meta.update(monotonic_seconds=round(time.monotonic() - start, 6),
                    wall_seconds=round(time.time() - wall, 6))
        for name, sock in socks.items():
            data = public_state(snapshot(sock))
            (path / (name + ".json")).write_text(json.dumps(data, indent=2) + "\n")
    metadata.write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--config", type=Path, required=True, help="only the cerebral section is used")
    parser.add_argument("--seconds", type=int, default=SECONDS)
    parser.add_argument("--model-label", default="unspecified", help="public alias saved in results")
    parser.add_argument("--openai-key-file", type=Path, help="read a key for the two OpenAI clients only")
    args = parser.parse_args()
    asyncio.run(run(args.output, args.config, args.seconds, args.model_label, args.openai_key_file))
