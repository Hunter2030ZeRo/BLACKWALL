"""Recompute two session soaks from raw records. Deltas are after minus before."""
import argparse
import json
from collections import Counter
from pathlib import Path
from statistics import mean

from session_summary import p99, require, summarize


def changes(before, after, keys):
    result = {}
    for key in keys:
        a, b = before[key], after[key]
        delta = round(b - a, 6) if a is not None and b is not None else None
        result[key] = dict(before=a, after=b, delta=delta)
    return result


def compare_requests(before, after):
    n = before["n"]
    require(n == after["n"] and n > 0, "different or empty request cohorts")
    result = changes(before, after, ("blocked", "p99_us", "passed_p99_us", "scheduled_p99_us"))
    # Both complete soaks passed the zero-error check. Round only after differencing.
    result["blocked_pct"] = dict(before=before["blocked_pct"], after=after["blocked_pct"],
                                 delta_pp=round(100 * result["blocked"]["delta"] / n, 4))
    return dict(n=n, **result)


def compare(before, after):
    for key in ("schedule_sha256", "seconds", "model"):
        require(before["meta"][key] == after["meta"][key], f"{key} mismatch")
    arms = {}
    for name, arm in before["arms"].items():
        current = after["arms"][name]["requests"]
        arms[name] = {group: compare_requests(rows, current[group])
                      for group, rows in arm["requests"].items()}
    resources = {name: changes(values, after["resources"][name], values)
                 for name, values in before["resources"].items()}
    return dict(before=before["meta"], after=after["meta"], arms=arms, resources=resources)


def verify_impacts(state):
    """Reconcile the feedback ledger on a completed single-route session soak."""
    seq = state["sequences"][0]
    if "effect_reviews" not in seq:  # pre-feedback baseline
        return None
    attempts = state["cerebral"]["attempts"]
    require(len(attempts) == seq["episodes"] > 0, "incomplete episode ledger")
    stages = ("initial_rejected", "review_rejected", "policy_rejected")
    totals, outcomes, queue_ms, seen = Counter(), Counter(), [], set()
    for attempt in attempts:
        row = attempt.get("impact")
        require(row and row["episode"] == attempt["episode"] and attempt["route"] == 0,
                "unmatched episode")
        require(row["episode"] not in seen, "duplicate episode")
        seen.add(row["episode"])
        effect = row["effect"]
        require(sum(row[k] for k in stages) == effect["blocked"], "episode block mismatch")
        queued, start = row["review_ms"], attempt["started_ms"]
        require(queued is not None and row["opened_ms"] <= queued <= start, "review ordering")
        queue_ms.append(start - queued)
        require(row["until_ms"] <= row["opened_ms"] + 60000, "episode lifetime")
        result = (attempt["outcome"] or {}).get("result") or attempt["action"] or "failed"
        installed = row["installed_ms"]
        require((installed is not None) == (result == "session_guarded"), "install mismatch")
        if installed is not None:
            require(start + attempt["elapsed_ms"] <= installed <= row["until_ms"], "install ordering")
        narrowed = row["narrowed_ms"]
        require(effect["narrowed"] == (narrowed is not None), "adjustment mismatch")
        if narrowed is not None:
            require(queued <= narrowed <= row["until_ms"] and effect["other_grants"] > 0
                    and effect["blocked"] > 0, "narrowed without live evidence")
        totals.update({k: row[k] for k in stages})
        totals.update(extensions=int(installed is not None), narrowed=int(effect["narrowed"]),
                      scoped_episodes=int(row["scoped"]), scope_revoked=int(row["scope_revoked_ms"] is not None))
        outcomes[result] += 1
    require(all(seq[k] == count for k, count in totals.items()), "route ledger mismatch")
    return dict(episodes=len(seen), totals=totals, outcomes=outcomes,
                queue_mean_ms=round(mean(queue_ms), 2), queue_p99_ms=p99(queue_ms))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    comparison = compare(summarize(args.before), summarize(args.after))
    impact = verify_impacts(json.loads((args.after / "cerebral.json").read_text()))
    if impact is not None:
        comparison["impact"] = impact
    print(json.dumps(comparison, indent=2))
