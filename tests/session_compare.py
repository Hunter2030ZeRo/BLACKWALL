"""Recompute two session soaks from raw records. Deltas are after minus before."""
import argparse
import json
from pathlib import Path

from session_summary import require, summarize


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(summarize(args.before), summarize(args.after)), indent=2))
