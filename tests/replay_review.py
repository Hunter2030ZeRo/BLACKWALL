"""Replay recorded rate-limit decisions with synthetic HTTP bursts, without an LLM."""
import concurrent.futures
import contextlib
import http.client
import json
import threading
import time

from test_cerebral import models, verdict, wait_for, done
from test_loopback import ROOT, request, service


def trial(record, fresh):
    delay = record["elapsed_ms"] / 1000
    started = threading.Event()
    due = None

    def replay(body, context):
        if "reports" in context:
            if context["incident"]["same_peer_samples_10s"] < 2:
                return {"action": "observe", "summary": "Initial sample."}
            started.set()
            time.sleep(max(0, due - time.monotonic()))
            return {"action": record["action"], "summary": "Recorded decision."}
        return verdict(body, context)

    with models(replay, record["elapsed_ms"] + 5000) as config:
        config["allow_rate_limit"] = True
        with service("enforce", agent=True, cerebral=config) as (port, sock, _):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as app:
                def burst():
                    if [request(app)[0] for _ in range(3)] != [200, 200, 429]:
                        raise RuntimeError("unexpected baseline budget")

                burst()
                wait_for(sock, done)
                time.sleep(1.1)
                due = time.monotonic() + delay
                burst()
                if not started.wait(3):
                    raise RuntimeError("second review did not start")
                # Reconnect after the long idle period with the same source IP.
                app.close()
                # Let the old 10s window expire. Two new bursts are below the
                # deterministic worker threshold of three pressure samples.
                for before in (1.8, .6):
                    time.sleep(max(0, due - before - time.monotonic()))
                    if fresh:
                        burst()
                    elif request(app)[0] != 200:
                        raise RuntimeError("unexpected rejection of healthy traffic")

                state = wait_for(sock, lambda s: s["started"] == 2 and done(s))
                if not state.get("soak_attribution"):
                    raise RuntimeError("build with blackwall-daemon/soak-attribution")
                events = state["event_graph"]
                rec = next(e for e in events if e.get("recommendation", {}).get("action") == "rate_limit")
                if rec["recommendation"]["reason"] != "model_review":
                    raise RuntimeError("rule intervention would confound replay")
                trigger = next(e for e in events if e["id"] == rec["caused_by"])
                execution = next(e for e in events if e.get("caused_by") == rec["id"])
                outcome = execution["outcome"]
                time.sleep(.55)
                probes = [request(app) for _ in range(2)]
                statuses = [r[0] for r in probes]
                extra = sum(r[1].get("X-BW-Soak") == "extra-reject" for r in probes)
                if (outcome["result"] != ("applied" if fresh else "stale_evidence")
                        or statuses != [200, 429 if fresh else 200] or extra != int(fresh)):
                    raise RuntimeError("revalidation or HTTP comparison failed")
                return {
                    "original_event": record["event"], "target_ms": record["elapsed_ms"],
                    "measured_ms": execution["at_ms"] - trigger["at_ms"],
                    "fresh_pressure": fresh, "execution": outcome["result"],
                    "pressure_age_ms": execution["at_ms"] - outcome["revalidated_ms"] if fresh else None,
                    "probe_status": statuses, "extra_reject": extra,
                }


if __name__ == "__main__":
    source = ROOT / "benchmarks/2026-12-12-cuda-mixed/results.json"
    records = json.loads(source.read_text())["cerebral"]["reviews"]
    limits = [r for r in records if r["action"] == "rate_limit" and r.get("execution") == "stale_evidence"]
    if len(limits) != 3:
        raise RuntimeError("expected three recorded proposals")
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        jobs = [pool.submit(trial, r, fresh) for r in limits for fresh in (False, True)]
        print(json.dumps([job.result() for job in jobs], indent=2))
