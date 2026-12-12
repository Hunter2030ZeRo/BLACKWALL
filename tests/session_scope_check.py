"""Separate counterexamples for the loopback simulator. Never merged with the soak."""
import json

from semantic_fixture import CONFIG, fixture, send, snapshot
from session_summary import require
from test_cerebral import done, wait_for


def check():
    cfg = CONFIG["cerebral"]
    require(cfg["planner"]["endpoint"] == "http://127.0.0.1:18976/v1/chat/completions"
            and not cfg.get("workers"), "expected local model")
    with fixture(cfg=cfg) as (port, sock, _):
        def sample(obj, session="mixed", **fields):
            status, headers, data = send(port, obj, session, **fields)
            require(status in (200, 403) and ("X-Fixture" in headers) == (status == 200),
                    "unexpected service reply")
            return dict(status=status, upstream_granted=json.loads(data)["granted"] if status == 200 else None)

        # A second credential checks the simulator's labels independently.
        result = dict(same_family_control=sample("denied-4", "control", recover=True),
                      outside_family_control=sample("denied-archive-5", "control"))
        require(result["same_family_control"]["upstream_granted"] is True
                and result["outside_family_control"]["upstream_granted"] is False, "control mismatch")
        require(sample("order-7")["upstream_granted"] is True, "missing prior grant")
        for i in range(3):
            require(sample(f"denied-{i}")["upstream_granted"] is False, "expected denial")
        wait_for(sock, lambda state: state["running"])
        require(sample("order-7")["upstream_granted"] is True, "missing recheck")
        require(sample("denied-3")["status"] == 403, "no initial guard")
        require(snapshot(sock)["sequences"][0]["narrowed"] == 1, "scope unchanged")
        result["same_family_normal"] = sample("denied-4", recover=True)
        result["outside_family_denied"] = sample("denied-archive-5")
        final = wait_for(sock, done, seconds=60)
        result["sequence"] = final["sequences"][0]
        result["attempt"] = final["cerebral"]["attempts"][-1]
        return result


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
