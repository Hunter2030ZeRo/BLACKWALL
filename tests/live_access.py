"""Optional closed loopback exercise against the local example model only."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import http.client
import json
import time

from test_loopback import ROOT, ctrl, request, service


def main():
    cfg = json.loads((ROOT / "examples/cerebral.json").read_text())["cerebral"]
    if cfg["planner"]["endpoint"] != "http://127.0.0.1:18976/v1/chat/completions" or cfg.get("workers"):
        raise ValueError("Use the dedicated local model example")
    cfg.update(allow_rate_limit=True, interval_ms=300000, timeout_ms=120000)
    routes = [{"method": "GET", "path": "/denied"}]
    with service("enforce", agent=True, cerebral=cfg, access_routes=routes) as (port, sock, _):
        with contextlib.ExitStack() as resources:
            clients = [
                resources.enter_context(contextlib.closing(http.client.HTTPConnection(
                    "127.0.0.1", port, source_address=(f"127.0.0.{n}", 0), timeout=3)))
                for n in range(2, 11)
            ]
            pool = resources.enter_context(ThreadPoolExecutor(max_workers=len(clients)))
            replies = Counter()
            start = time.monotonic()
            for step in range(505):
                # Fixed, benign fixture. Only the test upstream returns 401.
                statuses = list(pool.map(lambda c: request(c, "/denied")[0], clients[:-1]))
                assert set(statuses) <= {401, 429}, statuses
                replies.update(statuses)
                assert request(clients[-1])[0] == 200
                if step % 4 == 3:
                    snapshot = json.loads(ctrl("status", sock).stdout)
                    status = snapshot["cerebral"]
                    if status["started"] and not status["running"]:
                        # Continue through lease expiry and an equal post-lease interval.
                        for _ in range(20):
                            replies.update(pool.map(lambda c: request(c, "/denied")[0], clients[:-1]))
                            assert request(clients[-1])[0] == 200
                            time.sleep(.25)
                        snapshot = json.loads(ctrl("status", sock).stdout)
                        print(json.dumps(dict(elapsed_s=round(time.monotonic() - start, 3),
                            normal_200=step + 21, responses=replies,
                            guards=snapshot["access_guards"], cerebral=snapshot["cerebral"],
                            metrics=snapshot["metrics"]), indent=2))
                        if status["error"]:
                            raise RuntimeError(status["error"])
                        return
                time.sleep(max(0, start + .25 * (step + 1) - time.monotonic()))
            raise TimeoutError("No completed access review")


if __name__ == "__main__":
    main()
