"""Linux loopback-only mixed HTTP soak. No external target or proxy is accepted."""
import argparse
import asyncio
import contextlib
import json
import math
import os
import platform
import re
import statistics
import tempfile
import time
from array import array
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "target/release"
LOCAL = "127.0.0.1"
# Ground truth is fixed by client stream, including two simulated shared NATs.
STREAMS = (
    [("normal", i, 4) for i in range(2, 10)]
    + [("normal", i, 16) for i in range(10, 14)]
    + [("excess", i, 60) for i in range(20, 28)]
    + [("normal_shared", i, 4) for i in (30, 31)]
    + [("excess_shared", i, 60) for i in (30, 31)]
)
POLICY = {
    "mode": "enforce",
    "per_peer": {"per_second": 20, "burst": 30},
    "overflow": {"per_second": 500, "burst": 1000},
    "agent_limit": {"budget": {"per_second": 5, "burst": 5}, "duration_ms": 8000},
}
TICKS = os.sysconf("SC_CLK_TCK")
CLOCK = time.monotonic


def percentile(values, fraction):
    if not values:
        return None
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


class Samples:
    def __init__(self):
        self.latency = array("I")
        self.scheduled_latency = array("I")
        self.blocked = 0
        self.errors = 0
        self.skipped = 0
        self.extra_reject = 0
        self.extra_allow = 0

    def summarize(self):
        return {
            "responses": len(self.latency),
            "http_429": self.blocked,
            "errors": self.errors,
            "skipped": self.skipped,
            "model_extra_reject": self.extra_reject,
            "model_extra_allow": self.extra_allow,
            "p99_us": percentile(self.latency, .99),
            "scheduled_p99_us": percentile(self.scheduled_latency, .99),
        }


def aggregate(samples, groups):
    result = Samples()
    for group in groups:
        for sample in samples[group]:
            result.latency.extend(sample.latency)
            result.scheduled_latency.extend(sample.scheduled_latency)
            result.blocked += sample.blocked
            result.errors += sample.errors
            result.skipped += sample.skipped
            result.extra_reject += sample.extra_reject
            result.extra_allow += sample.extra_allow
    return result.summarize()


def process_sample(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return {
        "ticks": int(fields[11]) + int(fields[12]),
        "rss_kib": int(status["VmRSS"].split()[0]),
        "high_water_kib": int(status["VmHWM"].split()[0]),
        "threads": int(status["Threads"]),
    }


async def gpu_memory():
    """Per-PID compute allocations, independent of desktop graphics usage."""
    proc = await asyncio.create_subprocess_exec(
        "nvidia-smi", "-i", "0", "--query-compute-apps=pid,used_gpu_memory",
        "--format=csv,noheader,nounits", stdout=asyncio.subprocess.PIPE)
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), 3)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return {}
    return {int(pid): int(mib) for pid, mib in re.findall(rb"(?m)^(\d+),\s*(\d+)", stdout)}


async def monitor_model(pid, arms, start, minutes, rows):
    for second in range(0, 60 * minutes + 1, 5):
        await asyncio.sleep(max(0, start + second - CLOCK()))
        row = process_sample(pid)
        row["elapsed_s"] = round(CLOCK() - start, 6)
        allocation = await gpu_memory()
        row["vram_mib"] = allocation.get(pid)
        for arm in arms:
            row[arm.name + "_vram_mib"] = allocation.get(arm.pid, 0) if pid in allocation else None
        rows.append(row)


async def upstream(reader, writer, counts):
    try:
        while True:
            headers = await reader.readuntil(b"\r\n\r\n")
            peer = re.search(rb"(?im)^x-forwarded-for: (127\.0\.0\.\d+)\r$", headers)
            counts[peer[1].decode() if peer else "unknown"] += 1
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def workload(port, stream, offset, start, seconds, samples):
    group, suffix, rate = stream
    source = "127.0.0." + str(suffix)
    request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    reader, writer = await asyncio.open_connection(LOCAL, port, local_addr=(source, 0))
    try:
        for index in range(seconds * rate):
            due = start + (index + offset) / rate
            sample = samples[group][index // (rate * 60)]
            remaining = due - CLOCK()
            if remaining > 0:
                await asyncio.sleep(remaining)
            if CLOCK() - due >= 1 / rate:
                sample.skipped += 1
                continue
            try:
                sent = CLOCK()
                async with asyncio.timeout(2):
                    if writer is None:
                        reader, writer = await asyncio.open_connection(LOCAL, port, local_addr=(source, 0))
                    writer.write(request)
                    await writer.drain()
                    head = await reader.readuntil(b"\r\n\r\n")
                    length = re.search(rb"(?im)^content-length: (\d+)\r$", head)
                    if not length:
                        raise ValueError("unexpected response framing")
                    body = await reader.readexactly(int(length[1]))
                    end = CLOCK()
                    status = int(head.split(b" ", 2)[1])
                    if status == 429:
                        sample.blocked += 1
                        if b"x-bw-soak: extra-reject" in head:
                            sample.extra_reject += 1
                    elif status != 200 or body != b"OK":
                        raise ValueError("unexpected HTTP response")
                    elif b"x-bw-soak: extra-allow" in head:
                        sample.extra_allow += 1
                    sample.latency.append(round((end - sent) * 1e6))
                    sample.scheduled_latency.append(round((end - due) * 1e6))
            except (OSError, asyncio.IncompleteReadError, ValueError):
                sample.errors += 1
                if writer is not None:
                    writer.close()
                    writer = None
    finally:
        if writer is not None:
            writer.close()


async def snapshot(sock):
    async with asyncio.timeout(5):
        reader, writer = await asyncio.open_unix_connection(str(sock))
        try:
            writer.write(b'{"command":"status"}\n')
            await writer.drain()
            return json.loads(await reader.read())
        finally:
            writer.close()


async def docker(*args, env=None):
    proc = await asyncio.create_subprocess_exec(
        "docker", *args, cwd=ROOT, env=env, stdout=asyncio.subprocess.PIPE)
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
    except (TimeoutError, asyncio.CancelledError):
        proc.kill()
        await proc.wait()
        raise
    if proc.returncode:
        raise RuntimeError(f"docker {args[0]} failed ({proc.returncode})")
    return stdout.strip()


class Arm:
    def __init__(self, name, base, minutes, compose=False):
        self.compose = compose
        self.name = name
        self.sock = base / (name + ".sock")
        self.forwarded = Counter()
        self.samples = {group: [Samples() for _ in range(minutes)] for group, _, _ in STREAMS}
        self.resources = []
        self.audit = Counter()
        self.last_id = 0
        self.limited_peers = set()
        self.reviews = []
        self.model_events = {}
        self.minutes = minutes

    async def launch(self, stack):
        async def handle(reader, writer):
            await upstream(reader, writer, self.forwarded)

        server = await asyncio.start_server(handle, LOCAL, 0)
        await stack.enter_async_context(server)
        config = json.loads((ROOT / "examples/observe.json").read_text())
        config.update(listener=LOCAL + ":0", upstream=f"{LOCAL}:{server.sockets[0].getsockname()[1]}", policy=POLICY)
        if self.name == "cerebral":
            model = json.loads((ROOT / "examples/cerebral.json").read_text())["cerebral"]
            if model["planner"]["endpoint"] != "http://127.0.0.1:18976/v1/chat/completions" or model.get("workers"):
                raise ValueError("CUDA test requires the local model example")
            self.model = config["cerebral"] = dict(model, allow_rate_limit=True, review_pressure=True)
        path = self.sock.with_suffix(".json")
        path.write_text(json.dumps(config))
        if self.compose:
            # Separate projects retain the real host-network listener and private
            # control socket. The generator still binds all original source IPs.
            path.chmod(0o644)
            env = dict(os.environ, BLACKWALL_CONFIG=str(path))
            project = self.sock.parent.name.lower() + "-" + self.name
            prefix = ["compose", "-p", project, "-f", "compose.yaml", "-f", "tests/compose.soak.yaml"]
            stack.push_async_callback(docker, *prefix, "down", "--timeout", "10", env=env)
            await docker(*prefix, "up", "-d", "--no-build", "--wait", "--wait-timeout", "30", env=env)
            self.container = (await docker(*prefix, "ps", "-q", "blackwall", env=env)).decode()
            info = json.loads(await docker("inspect", self.container))[0]
            self.pid = info["State"]["Pid"]
            self.image = info["Image"]
            # BLACKWALL writes its startup message on stderr. Compose combines both streams.
            logs = await docker(*prefix, "logs", "--no-color", "blackwall", env=env)
            startup = re.search(rb"BLACKWALL listening on 127\.0\.0\.1:(\d+) \(Enforce\)", logs)
            if not startup or not (await self.status()).get("soak_attribution"):
                raise RuntimeError("expected loopback BLACKWALL with soak-attribution")
            self.port = int(startup[1])
            return
        command = [RELEASE / "examples/reflex_only"] if self.name == "reflex" else [RELEASE / "blackwall", "serve"]
        self.process = await asyncio.create_subprocess_exec(*command, path, self.sock, stderr=asyncio.subprocess.PIPE)
        self.pid = self.process.pid
        stack.push_async_callback(self.shutdown)
        line = await asyncio.wait_for(self.process.stderr.readline(), timeout=5)
        startup = re.fullmatch(rb"BLACKWALL listening on 127\.0\.0\.1:(\d+) \(Enforce\)\n", line)
        if not startup:
            raise RuntimeError(line)
        self.port = int(startup[1])

    async def status(self):
        if self.compose:
            return json.loads(await docker("exec", self.container, "blackwall", "status",
                                           "/run/blackwall/control.sock"))
        return await snapshot(self.sock)

    async def shutdown(self):
        if self.compose:
            # The exit stack tears down both projects even on measurement failure.
            return
        if self.process.returncode is None:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 6)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        if self.process.returncode:
            raise RuntimeError(f"{self.name} exited with {self.process.returncode}")

    def sample(self, start):
        row = process_sample(self.pid)
        row["elapsed_s"] = round(CLOCK() - start, 6)
        self.resources.append(row)

    async def collect_events(self):
        data = await self.status()
        records = data["event_graph"]
        by_id = {event["id"]: event for event in records}
        for event in records:
            if event["id"] <= self.last_id:
                continue
            if event["id"] != self.last_id + 1:
                raise RuntimeError("event gap between snapshots")
            self.last_id = event["id"]
            if event["type"] == "execution":
                self.audit[event["outcome"]["result"]] += 1
                review = self.model_events.get(event["caused_by"])
                if review is not None:
                    review["execution"] = event["outcome"]["result"]
                    if "revalidated_ms" in event["outcome"]:
                        review["pressure_age_ms"] = event["at_ms"] - event["outcome"]["revalidated_ms"]
                        review["lease_start_ms"] = event["at_ms"]
                        review["lease_end_ms"] = event["outcome"]["until_ms"]
            if event["type"] == "recommendation":
                self.audit["proposed_" + event["decision"]] += 1
                rec = event["recommendation"]
                if rec["peer"] and rec["action"] == "rate_limit":
                    self.limited_peers.add(rec["peer"])
                if rec["reason"] == "model_review":
                    trigger = by_id.get(event["caused_by"])
                    review = {
                        "event": event["id"], "trigger": event["caused_by"],
                        "peer": rec["peer"],
                        "peer_window": trigger["signal"].get("traffic") if trigger else None,
                        "elapsed_ms": event["at_ms"] - trigger["at_ms"] if trigger else None,
                        "action": rec["action"], "decision": event["decision"],
                    }
                    self.reviews.append(review)
                    self.model_events[event["id"]] = review
        return data

    async def monitor(self, start):
        for second in range(0, 60 * self.minutes + 1, 5):
            await asyncio.sleep(max(0, start + second - CLOCK()))
            self.sample(start)
            if second and second % 30 == 0:
                data = await self.collect_events()
                print(self.name, second, data["metrics"], dict(self.audit), self.resources[-1], flush=True)
                if model := data.get("cerebral"):
                    print("LLM", second, model["started"], len(self.reviews), model["failed"],
                          model["running"], self.reviews[-1:] or None, flush=True)

    def report(self, data):
        summary = {group: aggregate(self.samples, [group]) for group in self.samples}
        summary["all_normal"] = aggregate(self.samples, ["normal", "normal_shared"])
        summary["all_excess"] = aggregate(self.samples, ["excess", "excess_shared"])
        summary["all"] = aggregate(self.samples, self.samples)
        total = summary["all"]
        metrics = data["metrics"]
        if (total["responses"] - total["http_429"] != sum(self.forwarded.values())
                or metrics["forwarded_requests"] != sum(self.forwarded.values())
                or metrics["rejected_requests"] != total["http_429"]
                or set(self.forwarded) != {f"127.0.0.{ip}" for _, ip, _ in STREAMS}):
            raise RuntimeError("client, peer, proxy or backend count mismatch")
        first, last = self.resources[0], self.resources[-1]
        elapsed = last["elapsed_s"] - first["elapsed_s"]
        cpu = (last["ticks"] - first["ticks"]) / TICKS
        result = {
            "summary": summary, "metrics": metrics, "upstream_by_ip": self.forwarded,
            "audit": self.audit, "proposal_peers": sorted(self.limited_peers),
            "agents": data["agents"], "event_count": self.last_id, "events_evicted": data["events_evicted"],
            "cpu_seconds": cpu, "one_core_percent": round(cpu / elapsed * 100, 4),
            "median_rss_kib": statistics.median(row["rss_kib"] for row in self.resources),
            "high_water_kib": last["high_water_kib"], "resources": self.resources,
            "per_minute": [{group: rows[i].summarize() for group, rows in self.samples.items()}
                           for i in range(self.minutes)],
        }
        if self.compose:
            result["image"] = self.image
        if self.name == "cerebral":
            result.update(model_config=self.model, model_status=data["cerebral"], reviews=self.reviews,
                          soak_attribution=data.get("soak_attribution", False))
        return result


async def run(minutes, cuda_pid=None, compose=False):
    with tempfile.TemporaryDirectory(prefix="bw-soak-") as directory:
        async with contextlib.AsyncExitStack() as stack:
            if cuda_pid is not None:
                if (Path("/proc") / str(cuda_pid) / "comm").read_text().strip() != "llama-server":
                    raise ValueError("expected a llama-server PID")
                if not (await gpu_memory()).get(cuda_pid):
                    raise RuntimeError("no CUDA allocation for llama-server on GPU 0")
            names = ("rules", "cerebral") if cuda_pid else ("reflex", "parallel")
            arms = [Arm(name, Path(directory), minutes, compose) for name in names]
            model_samples = []
            for arm in arms:
                await arm.launch(stack)
            start = CLOCK() + 1
            started = datetime.now(timezone.utc).isoformat()
            async with asyncio.TaskGroup() as tasks:
                if cuda_pid:
                    tasks.create_task(monitor_model(cuda_pid, arms, start, minutes, model_samples))
                for arm in arms:
                    tasks.create_task(arm.monitor(start))
                for i, stream in enumerate(STREAMS):
                    for arm in arms:
                        tasks.create_task(workload(arm.port, stream, (i + .5) / len(STREAMS),
                                                   start, 60 * minutes, arm.samples))
            elapsed = CLOCK() - start
            await asyncio.sleep(.3)
            final = {arm.name: await arm.collect_events() for arm in arms}
            for arm in arms:
                await arm.shutdown()
            return {
                "launch_utc": started, "minutes": minutes, "elapsed_s": round(elapsed, 4),
                "kernel": platform.release(), "python": platform.python_version(), "clock_ticks_s": TICKS,
                "policy": POLICY, "streams": STREAMS,
                **({"model_resources": model_samples} if cuda_pid else {}),
                **{arm.name: arm.report(final[arm.name]) for arm in arms},
            }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--minutes", type=int, choices=range(1, 61), default=30)
    parser.add_argument("--cuda-pid", type=int, help="compare current Reflex and Reflex + Cerebral using local llama-server on GPU 0")
    parser.add_argument("--compose", action="store_true", help="run both BLACKWALL arms in test containers with --cuda-pid")
    args = parser.parse_args()
    if args.compose and not args.cuda_pid:
        parser.error("--compose requires --cuda-pid for the local GPU 0 model")
    if args.output.exists():
        parser.error("choose a new output path")
    report = asyncio.run(run(args.minutes, args.cuda_pid, args.compose))
    with args.output.open("x") as destination:
        json.dump(report, destination, separators=(",", ":"))
        destination.write("\n")
    for name in (("rules", "cerebral") if args.cuda_pid else ("reflex", "parallel")):
        print(name, report[name]["summary"])
