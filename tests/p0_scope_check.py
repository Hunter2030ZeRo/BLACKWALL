"""Independent read-contract examples. No remote inference or real service."""
import json
import time

from session_summary import require
from test_p0_contract import records


def check():
    results = {}
    with records() as (post, _, seen, replies):
        def sample(target, session="mixed"):
            before = len(seen)
            status, headers, body = post("/read", dict(record=target), session)
            sent = len(seen) == before + 1
            require(status in (200, 403) and sent == (status == 200) == ("X-Fixture" in headers),
                    "ambiguous proxy or service result")
            return dict(status=status, forwarded=sent,
                        granted=json.loads(body)["granted"] if sent else None)

        for target in ("order-1", "order-2", "order-3", "archive-1"):
            replies["/read", target] = 200, dict(record=target, granted=False)

        results["other_credential"] = {
            "same_group_normal": sample("order-4", "control"),
            "other_group_denied": sample("archive-1", "control"),
            "normal_after_denial": sample("archive-2", "control"),
        }
        for i in range(1, 4):
            require(sample(f"order-{i}")["granted"] is False, "missing trigger decision")
        results["same_group_normal"] = sample("order-4")
        time.sleep(1.1)  # separate new-object pacing from group backoff
        results["other_group_denied"] = sample("archive-1")
        time.sleep(1.1)
        results["normal_after_denial"] = sample("archive-2")
        del replies["/read", "order-1"]
        results["trigger_recovered"] = sample("order-1")
        results["normal_after_recovery"] = sample("archive-2")
    require(results["other_credential"]["normal_after_denial"]["granted"] is True,
            "normal label unconfirmed")
    require(results["other_credential"]["same_group_normal"]["granted"] is True
            and results["other_credential"]["other_group_denied"]["granted"] is False,
            "control mismatch")
    require(results["same_group_normal"]["granted"] is True and
            results["other_group_denied"]["granted"] is False and
            results["normal_after_denial"]["granted"] is True, "read scope transferred to another group")
    require(results["trigger_recovered"]["granted"] and results["normal_after_recovery"]["granted"],
            "missing recovery")
    return results


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
