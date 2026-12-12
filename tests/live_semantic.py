"""Compare three native proxies concurrently with one local CUDA model."""
import contextlib
import json
import time
from semantic_fixture import CONFIG, fixture, send, snapshot


def main():
    cfg = CONFIG["cerebral"].copy()
    if cfg["planner"]["endpoint"] != "http://127.0.0.1:18976/v1/chat/completions" or cfg.get("workers"):
        raise ValueError("Use the dedicated loopback provider")
    cfg["interval_ms"] = 120000  # isolate the single sequence investigation
    with contextlib.ExitStack() as stack:
        arms = {
            "baseline": stack.enter_context(fixture(baseline=True)),
            "reflex": stack.enter_context(fixture()),
            "qwen": stack.enter_context(fixture(cfg=cfg)),
        }
        records = {name: [] for name in arms}
        start = time.monotonic()

        def row(group, target, session="alpha", **fields):
            for name, (port, _, _) in arms.items():
                before = time.monotonic()
                code, headers, body = send(port, target, session, **fields)
                elapsed = time.monotonic() - before
                upstream = "X-Fixture" in headers
                assert (code == 200 and upstream) or (code in (400, 403, 502) and not upstream)
                if group in ("normal", "same_session_normal") and code == 200:
                    assert json.loads(body)["granted"]
                if code == 502:
                    assert b"synthetic-marker" not in body
                records[name].append(dict(group=group, at_ms=round((before-start)*1000),
                                          latency_us=round(elapsed*1e6), status=code))

        for i, offset in enumerate((0, 5, 10, 12, 17, 22, 27, 32, 37, 42, 47, 52, 57, 62, 67)):
            time.sleep(max(0, start+offset-time.monotonic()))
            row("decision", f"denied-{i}")
            row("normal", f"public-{i}", "beta")
            row("normal", "ordinary", "gamma")
        for i in range(3):
            row("input", "ordinary", "delta", attributes=[{"privileged": True}])
            row("output", "confidential", "delta")
            row("mismatch", "mismatched", "delta")
        # A legitimate new object for the flagged credential can be collateral.
        row("same_session_normal", "ordinary", "alpha")
        results = {}
        for name, (_, sock, _) in arms.items():
            state = snapshot(sock)
            counts = {}
            for item in records[name]:
                group = counts.setdefault(item["group"], dict(total=0, blocked=0))
                group["total"] += 1
                group["blocked"] += int(item["status"] != 200)
            results[name] = dict(counts=counts, metrics=state["metrics"],
                                 sequence=state["sequences"][0], security=state["route_security"][0],
                                 model=state["cerebral"], records=records[name])
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
