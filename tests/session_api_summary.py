"""Validate the three-arm session soak offline. All deltas are after minus before."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from statistics import mean

from session_api_soak import ARMS, COUNTERS, ROLES, SECONDS, schedule
from session_compare import changes, compare_requests, verify_impacts
from session_summary import cohort, p99, require, resource_summary, rows, summarize_requests

BASELINE = Path(__file__).resolve().parents[1] / "benchmarks/2026-12-12-session-feedback/results.json"
STAGES = ("initial_rejected", "review_rejected", "policy_rejected")


def validate_run(meta, requests, samples, history):
    seconds = meta["seconds"]
    require(0 < seconds <= SECONDS and seconds % 30 == 0, "invalid duration")
    require(tuple(meta["arms"]) == ARMS and meta["roles"] == ROLES, "arm order or roles mismatch")
    require(meta["ticks_per_second"] > 0, "invalid CPU frequency")
    require(abs(meta["monotonic_seconds"] - seconds) < 5 and
            abs(meta["wall_seconds"] - meta["monotonic_seconds"]) < 5, "clock drift")
    require(len(samples) == 1 + seconds // 5 and
            all(abs(r["at_s"] - i * 5) < 2.5 for i, r in enumerate(samples)),
            "missing or delayed resource samples")
    fields = {"requests", "sequence", *COUNTERS}
    require([h["second"] for h in history] == list(range(0, seconds + 1, 30)) and
            all(fields.issubset(h.get(name, {})) for h in history for name in ARMS[1:]),
            "missing snapshots")
    plan = sorted(entry for entry in schedule() if entry[0] < seconds)
    require(meta["schedule_sha256"] == hashlib.sha256(json.dumps(plan).encode()).hexdigest(),
            "schedule mismatch")
    require(len(requests) == len(plan) == meta["expected_per_arm"], "incomplete workload")
    groups = {name: [] for name in ("all", "denied", "normal", "control", "mixed_normal")}
    for i, (_, _, label, _) in enumerate(plan):
        row = requests[i]
        require(len(row) == 1 + len(ARMS) and row[0] == i, "request ordering or arm count")
        for status, us, delay in row[1:]:
            require(status in (200, 403), "HTTP or transport error")
            require(us >= 0 and -1000 <= delay < 5_000_000, "invalid request timing")
        category = cohort(label)
        groups["all"].append(i)
        groups[category].append(i)
        if category != "denied":
            groups["normal"].append(i)
        if label != category:
            groups.setdefault(label, []).append(i)
    return groups


def failure_label(failure):
    phase, reason = failure
    if isinstance(phase, dict):  # Rust Phase::Worker(Role)
        phase = "worker/" + phase["worker"]
    return phase + "/" + reason


def model_summary(name, state):
    model, seq = state["cerebral"], state["sequences"][0]
    if name != "cerebral":
        require(seq["extensions"] == seq["policy_rejected"] == 0, f"{name} policy extension")
    if name == "reflex":
        require(model is None and seq["review_rejected"] == 0, "unexpected Reflex review")
        return None
    require(model["allow_session_guard"] and model["review_only"] == (name == "wait"),
            f"{name} review mode")
    attempts = model["attempts"]
    require(model["started"] == len(attempts) + int(model["running"]), "attempt history truncated")
    require(model["failed"] == sum(a["failure"] is not None for a in attempts), "failure count")
    require(all((a["failure"] is None) == (a["action"] is not None) and a["elapsed_ms"] >= 0
                for a in attempts), "invalid review result")
    # A short run can end before the final reviews drain. Never attribute the
    # whole route's counters to an incomplete set of completed episodes.
    complete = len(attempts) == seq["episodes"] > 0
    if complete:
        require(verify_impacts(state) is not None, "missing feedback ledger")
    queued, elapsed = [], []
    for attempt in attempts:
        impact = attempt.get("impact")
        require(impact and impact["episode"] == attempt["episode"] and attempt["route"] == 0,
                "unmatched episode")
        require(impact["review_ms"] is not None and impact["review_ms"] <= attempt["started_ms"],
                "invalid queue time")
        require(name != "wait" or impact["installed_ms"] is None, "wait policy installation")
        queued.append(attempt["started_ms"] - impact["review_ms"])
        elapsed.append(attempt["elapsed_ms"])
    result = {k: model[k] for k in ("started", "failed", "pending", "running", "dropped", "expired",
                                    "skipped", "reflex_only", "coalesced", "active_guard_skips")}
    if model.get("api_usage") is not None:
        result["api_usage"] = {k: v for k, v in model["api_usage"].items()
                               if type(v) is int and v >= 0}
    result.update(completed=len(attempts), succeeded=len(attempts) - model["failed"],
                  ledger_complete=complete,
                  actions=Counter(a["action"] for a in attempts if a["action"]),
                  outcomes=Counter((a["outcome"] or {}).get("result") or a["action"] or "failed"
                                   for a in attempts),
                  failures=Counter(failure_label(a["failure"]) for a in attempts if a["failure"]))
    for key, times in (("queue", queued), ("elapsed", elapsed),
                       ("queue_plus_elapsed", [q + e for q, e in zip(queued, elapsed)])):
        result[key + "_mean_ms"] = round(mean(times), 2) if times else None
        result[key + "_p99_ms"] = p99(times)
    return result


def compare_arms(before, after, left, right):
    a, b = before["arms"][left]["requests"], after["arms"][right]["requests"]
    previous = before["resources"][left]
    return dict(requests={group: compare_requests(a[group], b[group]) for group in a},
                resources=changes(previous, after["resources"][right], previous))


def summarize(path):
    meta = json.loads((path / "meta.json").read_text())
    requests = rows(path / "requests.jsonl")
    samples = rows(path / "resources.jsonl")
    history = rows(path / "history.jsonl")
    groups = validate_run(meta, requests, samples, history)
    result = dict(meta=meta, elapsed_s=round(samples[-1]["at_s"] - samples[0]["at_s"], 3),
                  samples=len(samples), arms={}, resources={}, paired={}, historical=None)
    exclusions = [] if meta["seconds"] == SECONDS else ["short_run"]
    for index, name in enumerate(ARMS, 1):
        state = json.loads((path / (name + ".json")).read_text())
        metrics, seq = state["metrics"], state["sequences"][0]
        points = {g: summarize_requests([requests[i][index] for i in keys])
                  for g, keys in groups.items()}
        total = points["all"]
        require(metrics["dropped_messages"] == 0 and
                (total["passed"], total["blocked"]) ==
                (metrics["forwarded_requests"], metrics["rejected_requests"]), f"{name} proxy totals")
        require(sum(seq[k] for k in STAGES) == total["blocked"], f"{name} stage totals")
        require(seq["denied_decisions"] == points["denied"]["passed"], f"{name} service decisions")
        model = model_summary(name, state)
        if model:
            if not model["ledger_complete"] or not model["succeeded"]:
                exclusions.append(f"{name}_incomplete_reviews")
            exclusions.extend(f"{name}_{k}" for k in ("failed", "pending", "running", "dropped", "expired")
                              if model[k])
        result["arms"][name] = dict(requests=points, metrics=metrics, sequence=seq, model=model)
        result["resources"][name] = resource_summary(samples, [name], meta["ticks_per_second"])

    for i, (left, right) in enumerate(zip(ARMS, ARMS[1:]), 1):
        comparison = compare_arms(result, result, left, right)
        for group, indices in groups.items():
            pairs = Counter((requests[j][i][0], requests[j][i + 1][0]) for j in indices)
            comparison["requests"][group].update(
                both_blocked=pairs[403, 403], both_passed=pairs[200, 200],
                only_before_blocked=pairs[403, 200], only_after_blocked=pairs[200, 403])
        result["paired"][right + "_minus_" + left] = comparison

    result["valid_for_comparison"] = not exclusions
    result["comparison_exclusions"] = exclusions
    if not exclusions:
        old = json.loads(BASELINE.read_text())
        for key in ("seconds", "schedule_sha256"):
            require(meta[key] == old["meta"][key], f"baseline {key} mismatch")
        # The previous experiment had two arms. Only daemon PIDs are comparable.
        result["historical"] = dict(meta=old["meta"], arms={
            k: compare_arms(old, result, k, k) for k in ("reflex", "cerebral")})
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(summarize(parser.parse_args().directory), indent=2, allow_nan=False))
