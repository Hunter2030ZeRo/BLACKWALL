"""Local read decisions and mock providers only. Never invokes an external model."""
import json
import time
import unittest

from semantic_fixture import Records, send, snapshot
from test_cerebral import models, wait_for, done
from test_loopback import ROOT, ctrl, service
from test_security import review


def watched(cfg):
    routes = json.loads((ROOT / "examples/semantic-p0.json").read_text())["access_routes"]
    routes[0]["continuous_read"] = True
    return service("enforce", cerebral=cfg, access_routes=routes, handler=Records)


class ContinuousRead(unittest.TestCase):
    def test_inspect_reopens_on_fresh_observations_and_degradation_revokes(self):
        contexts = []

        def provider(body, context):
            incident = context["incident"]
            contexts.append(incident)
            if "reports" not in context:
                return review(body, context)
            if "sequence" not in incident:
                return dict(action="inspect", summary="Check service health.")
            first = incident["sequence"]["watch"]["round"] == 0
            return dict(action="inspect" if first else "guard_session",
                        forecast="continued_denials", summary="Check observed decisions.")

        with models(provider) as cfg:
            cfg.update(allow_session_guard=True, max_api_calls=12)
            with watched(cfg) as (port, sock, _):
                for target in ("invoice-9", "denied-1", "denied-2", "denied-3"):
                    self.assertEqual(send(port, target)[0], 200)
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["review"]["action"], "inspect")
                self.assertEqual(data["service_impact"]["unverified_critical"], [2])
                time.sleep(5.05)  # let the fixed initial protection expire
                for target in ("denied-4", "denied-4", "invoice-9"):
                    self.assertEqual(send(port, target)[0], 200)
                self.assertEqual(snapshot(sock)["cerebral"]["started"], 1)
                self.assertEqual(send(port, "denied-5")[0], 200)
                self.assertEqual(send(port, "denied-6")[0], 403)
                self.assertEqual(send(port, "invoice-9")[0], 200)
                self.assertEqual(send(port, "denied-6", "beta")[0], 200)
                data = wait_for(sock, lambda c: c["started"] == 2 and done(c))
                model = data["cerebral"]
                self.assertEqual(model["corroborated_follow_ups"], 1)
                self.assertEqual([a["read_round"] for a in model["attempts"]], [0, 1])
                self.assertNotIn("impact", model["attempts"][0])
                self.assertEqual(model["attempts"][1]["impact"]["follow_up_rejected"], 1)
                self.assertEqual(model["attempts"][-1]["outcome"]["result"], "session_guarded")
                signals = [e for e in data["event_graph"] if e.get("signal", {}).get("kind") == "sequence"]
                self.assertEqual(signals[1]["caused_by"], signals[0]["id"])
                self.assertEqual(data["sequences"][0]["follow_up_rejected"], 1)
                follow = contexts[-1]
                self.assertEqual(follow["previous_read"]["forecast"], "continued_denials")
                self.assertFalse(follow["previous_read"]["installed"])
                self.assertEqual(follow["sequence"]["watch"]["intervening_grants"], 1)
                self.assertEqual(follow["session_guard_ms"], 15000)
                ctrl("integrity", sock, "2", "degraded")
                self.assertEqual(send(port, "denied-7")[0], 200)
                data = wait_for(sock, lambda c: c["started"] == 3 and done(c))
                impact = contexts[-1]["service_impact"]
                self.assertEqual(impact["failures"][0]["path"], [1, 2])
                self.assertEqual(impact["affected_sample"], [1])
                self.assertEqual(data["cerebral"]["failed"], 0)
                for private in ("alpha", "denied-", "invoice-", "database", "/records", "127.0.0.1"):
                    self.assertNotIn(private, json.dumps(contexts))

    def test_invalid_forecast_cannot_authorize_extension(self):
        def invalid(body, context):
            if "reports" in context:
                return dict(action="guard_session", forecast="unrecognised", summary="Invalid.")
            return review(body, context)

        with models(invalid) as cfg:
            cfg.update(allow_session_guard=True)
            with watched(cfg) as (port, sock, _):
                for i in range(3):
                    send(port, f"denied-{i}")
                data = wait_for(sock, done)
                self.assertEqual(data["cerebral"]["error"], "invalid_output")
                self.assertEqual(data["sequences"][0]["extensions"], 0)
