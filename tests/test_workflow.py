"""P1 integration checks. All services, including the model, are local stubs."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from semantic_fixture import snapshot
from test_cerebral import done, models, wait_for
from test_loopback import BLACKWALL, DASHBOARD_TOKEN, ROOT, Upstream, request, service
from test_security import review
from workflow_fixture import Ledger


def settings():
    cfg = json.loads((ROOT / "examples/workflow.json").read_text())
    del cfg["cerebral"]
    return cfg


def post(port, path, key, *, target="private-order", value=31, reverse=False, user="p1-customer"):
    data = dict(record=target, key=key, value=value)
    if reverse:
        data = dict(reversed(list(data.items())))
    headers = {"Content-Type": "application/json", "Authorization": "Fixture " + user}
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        status, _, body = request(client, path, body=json.dumps(data).encode(), headers=headers)
        return status, json.loads(body)["granted"] if status == 200 else None


class Workflow(unittest.TestCase):
    def test_key_payload_retries_order_and_restart(self):
        ledger = Ledger()
        args = dict(handler=ledger.handler(), access_routes=settings()["access_routes"])
        with service("enforce", **args) as (port, sock, _):
            self.assertEqual(post(port, "/draft", "a"), (200, True))
            self.assertEqual(post(port, "/draft", "a", reverse=True), (200, True))
            self.assertEqual(post(port, "/draft", "b")[0], 409)
            self.assertEqual(post(port, "/draft", "a", value=32)[0], 409)
            self.assertEqual(post(port, "/approve", "a")[0], 409)
            self.assertEqual(post(port, "/commit", "c")[0], 409)
            self.assertEqual(post(port, "/approve", "b"), (200, True))
            self.assertEqual(post(port, "/commit", "c"), (200, True))
            self.assertEqual(post(port, "/draft", "a"), (200, True))
            self.assertEqual(post(port, "/commit", "new", user="other"), (200, False))
            flow = snapshot(sock)["workflows"][0]
            self.assertEqual((flow["duplicates"], flow["conflicts"], flow["out_of_order"]), (1, 2, 1))
            self.assertEqual((flow["completed"], flow["replays"], flow["rejected"]), (3, 2, 4))
        # Restart the proxy, keeping the authoritative service's ledger.
        with service("enforce", **args) as (port, _, _):
            self.assertEqual(post(port, "/commit", "c"), (200, True))
            self.assertEqual(post(port, "/approve", "b"), (200, True))
        self.assertEqual(ledger.counts, dict(forwarded=8, mutations=3, commits=1, replays=4, denied=1))

    def test_observe_reports_conflicts_but_preserves_service_decisions(self):
        ledger = Ledger()
        with service("observe", handler=ledger.handler(),
                     access_routes=settings()["access_routes"]) as (port, sock, _):
            self.assertEqual(post(port, "/draft", "a"), (200, True))
            self.assertEqual(post(port, "/commit", "c"), (200, False))
            self.assertEqual(post(port, "/draft", "x"), (200, False))
            flow = snapshot(sock)["workflows"][0]
            self.assertEqual((flow["rejected"], flow["out_of_order"], flow["duplicates"]), (0, 1, 1))
            self.assertEqual(ledger.counts["mutations"], 1)

    def test_busy_route_late_response_and_invalid_receipt(self):
        entered, release = threading.Event(), threading.Event()
        ledger = Ledger()

        class Delayed(Upstream):
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                decision = ledger.apply(self.headers["Authorization"], self.path, **data)
                if self.path == "/approve":
                    entered.set()
                    release.wait(4)
                key = "wrong" if data["key"] == "unpaired" else data["key"]
                body = json.dumps(dict(record=data["record"], key=key, granted=decision)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        routes = settings()["access_routes"]
        routes[2]["semantic"]["workflow"]["max_in_flight"] = 1
        with service("enforce", handler=Delayed, access_routes=routes) as (port, sock, _):
            self.assertEqual(post(port, "/draft", "a"), (200, True))
            with ThreadPoolExecutor(max_workers=1) as pool:
                approval = pool.submit(post, port, "/approve", "b")
                try:
                    self.assertTrue(entered.wait(2))
                    self.assertEqual(post(port, "/approve", "b")[0], 429)
                    # The service has changed state. The proxy has no approval
                    # receipt yet and must not infer a skipped step.
                    self.assertEqual(post(port, "/commit", "c"), (200, True))
                finally:
                    release.set()
                self.assertEqual(approval.result(), (200, True))
            self.assertEqual(post(port, "/approve", "b"), (200, True))
            self.assertEqual(post(port, "/commit", "d")[0], 409)
            self.assertEqual(post(port, "/draft", "unpaired", target="another")[0], 502)
            self.assertEqual(post(port, "/commit", "d", target="another"), (200, False))
            state = snapshot(sock)
            limits = state["workflow_limits"][2]
            self.assertEqual((limits["in_flight"], limits["peak"], limits["rejected"]), (0, 1, 1))
            self.assertEqual(state["workflows"][0]["unconfirmed"], 1)
            self.assertEqual(ledger.counts["commits"], 1)

    def test_redacted_advisory_workflow_review_and_dashboard(self):
        calls = []

        def respond(body, context):
            calls.append(context)
            if "reports" in context:
                return dict(action="inspect", summary="Verify workflow history.")
            return review(body, context)

        with models(respond) as cfg, service(
            "enforce", handler=Ledger().handler(), dashboard=True,
            access_routes=settings()["access_routes"], cerebral=dict(cfg, allow_session_guard=True)
        ) as (port, sock, dashboard):
            for path, key, value, expected in [("/draft", "private-key", 31, 200),
                    ("/draft", "extra", 31, 409), ("/commit", "last", 31, 409),
                    ("/draft", "private-key", 31, 200), ("/draft", "private-key", 32, 409)]:
                self.assertEqual(post(port, path, key, value=value)[0], expected)
            attempt = wait_for(sock, done)["cerebral"]["attempts"][0]
            self.assertTrue(attempt["workflow"])
            self.assertNotIn("impact", attempt)
            self.assertEqual((attempt["action"], attempt["outcome"]), ("inspect", None))
            self.assertEqual(len(calls), 4)
            for payload in calls:
                incident = payload["incident"]
                self.assertNotIn("session_guard_ms", incident)
                self.assertEqual(incident["trigger"], "workflow")
                self.assertEqual([incident["workflow"][key] for key in
                                  ("duplicates", "out_of_order", "conflicts", "retries")], [1] * 4)
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", dashboard, timeout=4)) as client:
                status, _, body = request(client, "/api/status",
                                          headers={"Authorization": "Bearer " + DASHBOARD_TOKEN})
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["workflows"][0]["rejected"], 3)
                for private in ("private-key", "private-order", "p1-customer", "/draft"):
                    self.assertNotIn(private, body.decode() + json.dumps(calls))

    def test_invalid_workflow_contracts_fail_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.json"
            for change in (dict(step=2), dict(step=9), dict(flow=2), dict(key_field="record"),
                           dict(key_field="missing"), dict(max_in_flight=0)):
                cfg = settings()
                cfg["access_routes"][1]["semantic"]["workflow"].update(change)
                path.write_text(json.dumps(cfg))
                result = subprocess.run([BLACKWALL, "validate", path], capture_output=True)
                self.assertNotEqual(result.returncode, 0, change)
