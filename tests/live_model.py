"""Opt-in smoke test against an operator-supplied model endpoint."""
import json
import pathlib
import sys
import time

from test_loopback import ctrl, service


def main(path):
    config = json.loads(pathlib.Path(path).read_text())["cerebral"]
    with service("observe", cerebral=config) as (_, sock, _):
        start = time.monotonic()
        ctrl("integrity", sock, "2", "degraded")
        while time.monotonic() - start < config["timeout_ms"] / 1000 + 5:
            data = json.loads(ctrl("status", sock).stdout)
            status = data["cerebral"]
            if status["started"] and not status["running"]:
                print(json.dumps(status, ensure_ascii=False, indent=2))
                if status["error"] or len(status["review"]["findings"]) < 2:
                    raise RuntimeError("incomplete model review")
                if not any(e.get("recommendation", {}).get("reason") == "model_review"
                           and e["caused_by"] == status["trigger"] for e in data["event_graph"]):
                    raise RuntimeError("missing model recommendation in graph")
                return
            time.sleep(.25)
        raise TimeoutError("no model result")


if __name__ == "__main__":
    main(sys.argv[1])
