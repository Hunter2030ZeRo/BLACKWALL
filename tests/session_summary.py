"""Verify a complete session_soak run, then emit reproducible paired metrics."""
import argparse
from collections import Counter
import hashlib
import json
from math import ceil
from pathlib import Path
from statistics import mean

from session_soak import ARMS, SECONDS, schedule


def require(check, message):
    if not check:
        raise ValueError(message)


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def p99(values):
    return sorted(values)[ceil(len(values) * .99) - 1] if values else None


def summarize_requests(records):
    codes = Counter(r[0] for r in records)
    valid = [r for r in records if r[0] in (200, 403)]
    return dict(n=len(records), blocked=codes[403], passed=codes[200],
                errors=len(records)-len(valid),
                blocked_pct=round(100*codes[403]/len(valid), 4) if valid else None,
                p99_us=p99([r[1] for r in valid]),
                passed_p99_us=p99([r[1] for r in valid if r[0] == 200]),
                scheduled_p99_us=p99([r[1]+r[2] for r in valid]))


def cohort(label):
    if label.startswith("denied_"):
        return "denied"
    if label == "control":
        return "control"
    return "mixed_normal"


def resource_summary(samples, names, hz):
    elapsed = samples[-1]["at_s"] - samples[0]["at_s"]
    ticks = [sum(row[k]["ticks"] for k in names) for row in samples]
    require(all(a <= b for a, b in zip(ticks, ticks[1:])), "CPU counter reset")
    seconds = (ticks[-1] - ticks[0]) / hz
    rss = [sum(row[k]["rss_kib"] for k in names) / 1024 for row in samples]
    gpu = [sum(row[k]["vram_mib"] for k in names) for row in samples
           if all(row[k]["vram_mib"] is not None for k in names)]
    return dict(cpu_seconds=seconds, cpu_one_core_pct=round(100*seconds/elapsed, 5),
                rss_mean_mib=round(mean(rss), 3), rss_max_mib=round(max(rss), 3),
                vram_samples=len(gpu), vram_mean_mib=round(mean(gpu), 3) if gpu else None,
                vram_max_mib=max(gpu, default=None))


def summarize(path):
    meta = json.loads((path / "meta.json").read_text())
    requests = rows(path / "requests.jsonl")
    resource = rows(path / "resources.jsonl")
    history = rows(path / "history.jsonl")
    plan = sorted(schedule())
    require(meta["schedule_sha256"] == hashlib.sha256(json.dumps(plan).encode()).hexdigest(),
            "schedule mismatch")
    require(meta["seconds"] == SECONDS and len(requests) == len(plan) == meta["expected_per_arm"],
            "incomplete workload")
    require([r[0] for r in requests] == list(range(len(plan))), "request ordering mismatch")
    require(len(resource) == 1 + SECONDS//5 and all(abs(r["at_s"]-5*i)<5
            for i, r in enumerate(resource)), "missing or delayed resource samples")
    require([r["second"] for r in history] == list(range(0, SECONDS+1, 30)), "missing snapshots")
    groups = {label: [] for label in ("all", "denied", "normal", "mixed_normal", "control")}
    for i, (_, _, label, _) in enumerate(plan):
        groups["all"].append(i)
        if label != "control":
            groups.setdefault(label, []).append(i)
        category = cohort(label)
        groups[category].append(i)
        if category != "denied":
            groups["normal"].append(i)

    result = dict(meta=meta, elapsed_s=round(resource[-1]["at_s"]-resource[0]["at_s"], 3),
                  samples=len(resource), arms={}, paired={})
    for idx, name in enumerate(ARMS, 1):
        state = json.loads((path / (name + ".json")).read_text())
        points = {g: summarize_requests([requests[i][idx] for i in keys]) for g, keys in groups.items()}
        total = points["all"]
        checks = state["metrics"]
        require(not total["errors"], f"{name} unexpected HTTP responses or transport errors")
        require((total["passed"], total["blocked"]) ==
                (checks["forwarded_requests"], checks["rejected_requests"]), f"{name} proxy totals")
        seq = state["sequences"][0]
        require(sum(seq[k] for k in ("initial_rejected", "review_rejected", "policy_rejected"))
                == total["blocked"], f"{name} non-session blocks")
        result["arms"][name] = dict(requests=points, sequence=seq, metrics=checks)
    for label, keys in groups.items():
        pairs = Counter((requests[i][1][0], requests[i][2][0]) for i in keys)
        result["paired"][label] = dict(both_blocked=pairs[403,403], both_passed=pairs[200,200],
                                       only_reflex_blocked=pairs[403,200], only_cerebral_blocked=pairs[200,403])
    result["resources"] = {name: resource_summary(resource, names, meta["ticks_per_second"])
                           for name, names in (("reflex", ["reflex"]), ("cerebral", ["cerebral"]),
                                               ("llm", ["llm"]), ("cerebral_plus_llm", ["cerebral","llm"]))}
    model = json.loads((path / "cerebral.json").read_text())["cerebral"]
    attempts = model["attempts"]
    require(model["started"] == len(attempts) + int(model["running"]), "attempt history truncated")
    require(len(attempts) > 0, "no completed model investigations")
    result["model"] = {k: model[k] for k in ("started","failed","pending","running","dropped","expired")}
    result["model"].update(outcomes=Counter((a["outcome"] or {}).get("result") or a["action"] or "failed"
                                           for a in attempts),
                           elapsed_p99_ms=p99([a["elapsed_ms"] for a in attempts]),
                           elapsed_mean_ms=round(mean(a["elapsed_ms"] for a in attempts), 2))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    print(json.dumps(summarize(parser.parse_args().directory), indent=2))
