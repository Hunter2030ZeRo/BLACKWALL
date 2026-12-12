"""Opt-in Linux Compose deployment checks. All traffic stays on loopback."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time

from test_cerebral import models, verdict
from test_loopback import ROOT, Upstream, request


def deploy(args, stack, directory, port):
    local = args.local or args.cuda or args.cuda_direct
    mode = "local" if local else "api"
    project = "bw-smoke-" + secrets.token_hex(6)
    prefix = ["docker", "compose", "-p", project, "-f", "compose.yaml", "-f", f"compose.{mode}.yaml"]
    if args.cuda or args.cuda_direct:
        prefix.extend(["-f", "compose.cuda.yaml"])
        if args.cuda_direct:
            prefix.extend(["-f", "compose.cuda.direct.yaml"])
    env = os.environ.copy()
    config = directory / "config.json"
    example = "cerebral.json" if local else "external-api.json"
    fixture = json.loads((ROOT / "examples" / example).read_text())
    fixture.update(listener="127.0.0.1:0", upstream=f"127.0.0.1:{port}")
    fixture["policy"].update(mode="enforce", per_peer={"per_second": 1, "burst": 1})
    if local:
        env["BLACKWALL_CONFIG"] = str(config)
    else:
        env["BLACKWALL_API_CONFIG"] = str(config)
        planner = fixture["cerebral"]["planner"]
        if args.live_api_port:
            endpoint = f"http://127.0.0.1:{args.live_api_port}/v1/chat/completions"
            planner.update(endpoint=endpoint, model="blackwall-local")
        else:
            token = secrets.token_hex(32)
            provider = stack.enter_context(models(verdict, bearer=token))
            key = directory / "key"
            key.write_text(token + "\n")
            # Only the containing 0700 directory and this container can reach it.
            key.chmod(0o444)
            env["BLACKWALL_API_KEY_FILE"] = str(key)
            planner.update(endpoint=provider["planner"]["endpoint"], model="fixture")
    config.write_text(json.dumps(fixture))
    config.chmod(0o644)

    def compose(*command):
        return subprocess.run([*prefix, *command], cwd=ROOT, env=env, check=True, text=True,
                              stdout=subprocess.PIPE, timeout=320).stdout.strip()

    def control(command, *values):
        return compose("exec", "-T", "blackwall", "blackwall", command,
                       "/run/blackwall/control.sock", *values)

    expected = {"blackwall", "llm"} if local else {"blackwall"}
    assert set(compose("config", "--services").splitlines()) == expected
    stack.callback(compose, "down", "--timeout", "10")
    compose("up", "--detach", "--no-build", "--wait", "--wait-timeout", "300")
    assert set(compose("ps", "--services", "--status", "running").splitlines()) == expected
    if args.cuda or args.cuda_direct:
        # A healthy HTTP server alone does not prove GPU offloading.
        pid = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.State.Pid}}", compose("ps", "-q", "llm")],
            text=True, timeout=10).strip()
        gpu = "0" if args.cuda_direct else os.environ.get("BLACKWALL_GPU_ID") or "0"
        allocations = subprocess.check_output(
            ["nvidia-smi", "-i", gpu, "--query-compute-apps=pid,used_gpu_memory",
             "--format=csv,noheader,nounits"], text=True, timeout=10)
        if not re.search(rf"(?m)^{re.escape(pid)},\s*[1-9]\d*$", allocations):
            raise RuntimeError(f"no CUDA allocation for the inference server on GPU {gpu}")
        print(f"Verified CUDA allocation on GPU {gpu} for llama-server PID {pid}", flush=True)
    ready = re.search(r"BLACKWALL listening on 127\.0\.0\.1:(\d+)", compose("logs", "blackwall"))
    if not ready:
        raise RuntimeError("missing BLACKWALL listener")
    control("integrity", "2", "degraded")
    start = time.monotonic()
    while time.monotonic() - start < 250:
        data = json.loads(control("status"))
        status = data["cerebral"]
        if status["started"] and not status["running"]:
            break
        time.sleep(1)
    else:
        raise TimeoutError("model review timed out")
    if status["failed"] or not status["review"]:
        raise RuntimeError(f"review failed: {status['error']}")
    roles = [report["role"] for report in status["review"]["findings"]]
    assert len(set(roles)) >= 2
    assert any(event.get("recommendation", {}).get("reason") == "model_review"
               and event["caused_by"] == status["trigger"] for event in data["event_graph"])
    print(f"{mode}: {sorted(expected)}, {roles}, {status['review']['action']}, "
          f"{time.monotonic() - start:.1f}s", flush=True)
    if local:
        compose("stop", "llm")
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", int(ready[1]), timeout=3)) as app:
        results = [request(app)[0] for _ in range(2)]
        assert results == [200, 429], results
    print("Verified upstream 200 and independent Reflex 429")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--local", action="store_true", help="load the configured GGUF with Compose")
    choice.add_argument("--cuda", action="store_true", help="load the GGUF with NVIDIA GPU reservation")
    choice.add_argument("--cuda-direct", action="store_true", help="use the Linux GPU 0 direct mapping")
    choice.add_argument("--live-api-port", type=int, help="independent loopback provider using BLACKWALL_API_KEY_FILE")
    args = parser.parse_args()
    with contextlib.ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        upstream = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream))
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        stack.callback(upstream.shutdown)
        deploy(args, stack, directory, upstream.server_port)
