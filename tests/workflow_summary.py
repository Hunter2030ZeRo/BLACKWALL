"""Offline validation for the mixed P1 trial. Only the read cohort has a P0 baseline."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from statistics import mean

from session_api_soak import ARMS, SECONDS
from session_api_summary import STAGES, compare_arms, failure_label, validate_run
from session_compare import changes, compare_requests, verify_impacts
from session_summary import p99, require, resource_summary, rows, summarize_requests
from workflow_fixture import schedule

BASELINE = Path(__file__).resolve().parents[1] / "benchmarks/2026-12-13-p0-api/results.json"
ALLOWED = {"normal", "retry"}
KNOWN_DENIALS = {"duplicate", "conflict", "out_of_order"}


def workload(meta, reads, writes, read_groups):
    plan = sorted(entry for entry in schedule() if entry[0] < meta["seconds"])
    require(meta["workflow_schedule_sha256"] == hashlib.sha256(json.dumps(plan).encode()).hexdigest(),
            "workflow schedule mismatch")
    require(len(writes) == len(plan) == meta["workflow_expected_per_arm"], "incomplete workflow")
    groups = defaultdict(list, {"read_" + k: v for k, v in read_groups.items()})
    for group in ("all", "normal", "denied"):
        groups[group] = read_groups[group].copy()
    # P0 summaries use 403 for a local block. Only count a workflow 409 after
    # verifying that no application decision was attached to it.
    requests = reads.copy()
    for i, (_, _, label, *_) in enumerate(plan):
        row = writes[i]
        require(label in ALLOWED | KNOWN_DENIALS | {"unknown"}, "unknown workflow label")
        require(len(row) == len(ARMS) + 1 and row[0] == i, "workflow request order or arms")
        normal = label in ALLOWED
        category = "normal" if normal else "denied"
        for key in ("all", category, "workflow_all", "workflow_" + category,
                    "workflow_" + ("change" if label == "normal" else label)):
            groups[key].append(len(requests))
        if label in KNOWN_DENIALS:
            groups["workflow_known_denied"].append(len(requests))
        normalized = [i]
        for status, us, delay, granted in row[1:]:
            require((status == 409 and granted is None) or (status == 200 and granted is normal),
                    "unexpected workflow status or application decision")
            require(us >= 0 and -1000 <= delay < 5_000_000, "invalid workflow timing")
            normalized.append([403 if status == 409 else 200, us, delay])
        requests.append(normalized)
    return plan, requests, groups


def verify_service(state, points, writes, plan, index):
    service, flow = state["service"], state["workflows"][0]
    committed = sum(row[index][3] is True and op[2] == "normal" and op[3] == "/commit"
                    for row, op in zip(writes, plan, strict=True))
    expected = dict(forwarded=points["workflow_all"]["passed"],
                    mutations=points["workflow_change"]["passed"], commits=committed,
                    replays=points["workflow_retry"]["passed"], denied=points["workflow_denied"]["passed"])
    require(all(service[k] == v for k, v in expected.items()), "service mutation or replay mismatch")
    require(flow["rejected"] == points["workflow_all"]["blocked"] and
            flow["forwarded"] == service["forwarded"], "workflow admission counters")
    if not any(flow[k] for k in ("untracked", "unconfirmed", "invalidated")):
        require(flow["completed"] == service["mutations"] and flow["denied"] == service["denied"] and
                flow["retries"] == flow["replays"] == service["replays"], "workflow service decisions")
    require(flow["duplicates"] + flow["conflicts"] + flow["out_of_order"] == flow["rejected"],
            "workflow block attribution")


def reviews(name, state, exclusions, limit):
    seq, flow, model = state["sequences"][0], state["workflows"][0], state["cerebral"]
    if name != "cerebral":
        require(seq["extensions"] == seq["policy_rejected"] == 0, "unexpected policy extension")
    if name == "reflex":
        require(model is None and seq["review_rejected"] == 0, "unexpected Reflex review")
        return None
    require(model["allow_session_guard"] and model["review_only"] == (name == "wait"), "review mode")
    attempts = model["attempts"]
    require(model["started"] == len(attempts) + int(model["running"]), "attempt history truncated")
    require(model["failed"] == sum(a["failure"] is not None for a in attempts) and
            all((a["failure"] is None) == (a["action"] is not None) and a["elapsed_ms"] >= 0
                for a in attempts), "inconsistent review outcomes")
    reads = [a for a in attempts if a["workflow"] is False]
    workflows = [a for a in attempts if a["workflow"] is True]
    require(len(reads) + len(workflows) == len(attempts), "unclassified attempt")
    require(len({a["episode"] for a in workflows}) == len(workflows) and
            all(a["route"] in (1, 2, 3) and a["episode"] > 0 and not a.get("impact") and
                a["action"] in (None, "observe", "inspect") and not a["outcome"] for a in workflows),
            "unexpected workflow action or attribution")
    if len(reads) == seq["episodes"] > 0:
        ledger = dict(state, cerebral=dict(model, attempts=reads))
        require(verify_impacts(ledger) is not None, "missing read impact ledger")
    else:
        exclusions.append(name + "_incomplete_read_reviews")
    if len(workflows) != flow["episodes"]:
        exclusions.append(name + "_incomplete_workflow_reviews")
    for key in ("failed", "pending", "running", "dropped", "expired"):
        if model[key]:
            exclusions.append(name + "_" + key)
    usage = model["api_usage"]
    if (usage["calls"] != usage["metered"] or usage["exhausted"] or
            (limit is not None and usage["calls"] > limit) or
            not (usage["input_tokens"] >= usage["cached_tokens"] >= 0 and
                 usage["output_tokens"] >= usage["reasoning_tokens"] >= 0) or
            not 4 * (len(attempts) - model["failed"]) <= usage["calls"] <= 5 * model["started"]):
        exclusions.append(name + "_api_usage")
    result = {k: v for k, v in model.items() if k != "attempts"}
    result["failures"] = Counter(failure_label(a["failure"]) for a in attempts if a["failure"])
    result["completed"] = len(attempts)
    for kind, subset in (("read", reads), ("workflow", workflows)):
        elapsed = [a["elapsed_ms"] for a in subset]
        result[kind] = dict(completed=len(subset), failed=sum(a["failure"] is not None for a in subset),
                            actions=Counter(a["action"] for a in subset if a["action"]),
                            elapsed_mean_ms=round(mean(elapsed), 2) if elapsed else None,
                            elapsed_p99_ms=p99(elapsed))
    result["read"]["queue_p99_ms"] = p99([a["started_ms"] - a["impact"]["review_ms"] for a in reads])
    return result


def summarize(path):
    meta = json.loads((path / "meta.json").read_text())
    reads, writes = rows(path / "requests.jsonl"), rows(path / "workflow.jsonl")
    samples, history = rows(path / "resources.jsonl"), rows(path / "history.jsonl")
    read_groups = validate_run(meta, reads, samples, history)
    plan, requests, groups = workload(meta, reads, writes, read_groups)
    exclusions = [] if meta["seconds"] == SECONDS else ["short_run"]
    result = dict(meta=meta, samples=len(samples), total_per_arm=len(requests),
                  elapsed_s=round(samples[-1]["at_s"] - samples[0]["at_s"], 3),
                  arms={}, resources={}, paired={}, historical=None)
    for index, name in enumerate(ARMS, 1):
        state = json.loads((path / (name + ".json")).read_text())
        metrics, seq, flow = state["metrics"], state["sequences"][0], state["workflows"][0]
        points = {k: summarize_requests([requests[i][index] for i in keys]) for k, keys in groups.items()}
        require((points["all"]["passed"], points["all"]["blocked"]) ==
                (metrics["forwarded_requests"], metrics["rejected_requests"]), f"{name} proxy totals")
        require(sum(seq[k] for k in STAGES) == points["read_all"]["blocked"] and
                seq["denied_decisions"] == points["read_denied"]["passed"], "read stage totals")
        verify_service(state, points, writes, plan, index)
        if metrics["dropped_messages"] or seq["untracked"] or any(
                flow[k] for k in ("untracked", "unconfirmed", "invalidated", "review_untracked")):
            exclusions.append(name + "_missing_evidence")
        periods = meta["seconds"] // 90
        if seq["episodes"] != 3 * periods or flow["episodes"] != periods:
            exclusions.append(name + "_missing_episodes")
        model = reviews(name, state, exclusions, meta.get("max_api_calls"))
        result["arms"][name] = dict(requests=points, service=state["service"], workflow=flow,
                                     sequence=seq, model=model, metrics=metrics)
        if limits := state.get("workflow_limits"):
            require(not any(row["in_flight"] or row["rejected"] for row in limits),
                    "incomplete workflow or route capacity rejection")
            result["arms"][name]["workflow_limits"] = limits
        result["resources"][name] = resource_summary(samples, [name], meta["ticks_per_second"])

    for i, (left, right) in enumerate(zip(ARMS, ARMS[1:]), 1):
        diff = compare_arms(result, result, left, right)
        for group, indices in groups.items():
            pairs = Counter((requests[j][i][0], requests[j][i + 1][0]) for j in indices)
            diff["requests"][group].update(both_blocked=pairs[403, 403], both_passed=pairs[200, 200],
                                           only_before_blocked=pairs[403, 200], only_after_blocked=pairs[200, 403])
        result["paired"][right + "_minus_" + left] = diff

    result["comparison_exclusions"] = exclusions
    result["valid_for_comparison"] = not exclusions
    if not exclusions:
        old = json.loads(BASELINE.read_text())
        for key in ("seconds", "schedule_sha256", "model", "source", "timeout_ms", "interval_ms"):
            require(meta[key] == old["meta"][key], f"P0 baseline {key} mismatch")
        baseline = dict(meta=old["meta"], arms={})
        for name in ARMS:
            # Only identical read cohorts have a historical request delta.
            # Resources are PID-level measurements over the entire mixed run.
            prior, current = old["arms"][name]["requests"], result["arms"][name]["requests"]
            cpu = old["resources"][name]
            baseline["arms"][name] = dict(
                read_requests={k: compare_requests(v, current["read_" + k]) for k, v in prior.items()},
                process_resources=changes(cpu, result["resources"][name], cpu))
        result["historical"] = baseline
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(summarize(parser.parse_args().directory), indent=2, allow_nan=False))
