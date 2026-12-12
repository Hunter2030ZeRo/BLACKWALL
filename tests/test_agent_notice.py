"""Verify notices without a model, external traffic, or any real attacker."""
import contextlib
import http.client
import json
import select
import time
import unittest

from test_loopback import ctrl, request, service


class Notices(unittest.TestCase):
    def audit(self, process):
        self.assertTrue(select.select([process.stderr], [], [], 2)[0])
        entry = json.loads(process.stderr.readline())
        self.assertEqual(entry["event"], "blackwall.agent_notice")
        self.assertIn("Unauthorized access is prohibited", entry["message"])
        self.assertEqual(entry["peer"], "127.0.0.1")
        return entry

    def client(self, port):
        return contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3))

    def test_declared_product_warns_on_rejection_and_cannot_confirm_or_inject(self):
        handles = []
        hints = {"User-Agent": "ArTeX/1.0 secret-ua", "X-Forwarded-For": "192.0.2.1",
                 "Authorization": "secret-credential", "Blackwall-Notice": "forged"}
        with service("enforce", started=lambda p, _: handles.append(p),
                     agent_notice={"confirmed_agent_peers": ["192.0.2.1"]}) as (port, sock, _):
            with self.client(port) as app:
                for _ in range(2):
                    code, headers, _ = request(app, headers=hints)
                    self.assertEqual(code, 200)
                    self.assertIsNone(headers.get("Blackwall-Notice"))
                self.assertEqual(json.loads(ctrl("status", sock).stdout)["agent_notice"]["queued"], 0)
                for _ in range(2):
                    code, headers, body = request(app, "/secret-path", headers=hints)
                    self.assertEqual(code, 429)
                    self.assertEqual(headers["Retry-After"], "1")
                    self.assertEqual(headers["Cache-Control"], "no-store")
                    self.assertIn(b"Explicit authorization", body)
                    self.assertEqual(body.decode(), headers["Blackwall-Notice"])
                entry = self.audit(handles[0])
                self.assertEqual((entry["confidence"], entry["evidence"], entry["outcome"]),
                                 ("suspected", "declared_product", "reflex_denied"))
                self.assertNotIn("secret-", json.dumps(entry))
                self.assertNotIn("forged", json.dumps(entry))
                summary = json.loads(ctrl("status", sock).stdout)["agent_notice"]
                self.assertEqual((summary["queued"], summary["suppressed"], summary["dropped"]), (1, 1, 0))

    def test_sustained_pressure_does_not_label_another_connection_on_the_same_ip(self):
        handles = []
        with service("enforce", started=lambda p, _: handles.append(p)) as (port, _, _):
            with self.client(port) as fast, self.client(port) as other:
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    code, headers, _ = request(fast)
                    if headers.get("Blackwall-Notice"):
                        self.assertEqual(code, 429)
                        break
                    time.sleep(.025)
                else:
                    self.fail("no notice on sustained fast overages")
                entry = self.audit(handles[0])
                self.assertEqual((entry["confidence"], entry["evidence"]),
                                 ("suspected", "repeated_fast_pressure"))
                for _ in range(3):
                    status, headers, _ = request(other)
                    self.assertIsNone(headers.get("Blackwall-Notice"))
                    if status == 429:
                        break
                self.assertEqual(status, 429)

    def test_confirmed_by_operator_is_audited_without_changing_success(self):
        handles = []
        with service("enforce", started=lambda p, _: handles.append(p),
                     agent_notice={"confirmed_agent_peers": ["::ffff:127.0.0.1"]}) as (port, sock, _):
            with self.client(port) as app:
                code, headers, _ = request(app)
                self.assertEqual(code, 200)
                self.assertIsNone(headers.get("Blackwall-Notice"))
                entry = self.audit(handles[0])
                self.assertEqual((entry["confidence"], entry["outcome"]), ("confirmed", "observed"))
                request(app)
                code, headers, _ = request(app)
                self.assertEqual(code, 429)
                self.assertIn("authorization", headers["Blackwall-Notice"])
                self.assertEqual(self.audit(handles[0])["outcome"], "reflex_denied")

    def test_upstream_challenge_is_preserved_and_only_enforce_warns(self):
        for mode, enabled in [("observe", True), ("enforce", True), ("enforce", False)]:
            with self.subTest(mode=mode, enabled=enabled), service(mode, agent_notice={
                    "enabled": enabled, "agent_products": ["TestAgent"]}) as (port, sock, _):
                with self.client(port) as app:
                    for product in ("TestAgentX", "TestAgent"):
                        code, headers, body = request(app, "/denied", headers={"User-Agent": product})
                        self.assertEqual((code, body), (401, b"upstream denial"))
                        self.assertEqual(headers["WWW-Authenticate"], 'Basic realm="demo"')
                        notice = headers.get("Blackwall-Notice")
                        if enabled and mode == "enforce" and product == "TestAgent":
                            self.assertIn("authorization", notice)
                        else:
                            self.assertIsNone(notice)
                    stats = json.loads(ctrl("status", sock).stdout)["agent_notice"]
                    self.assertEqual(stats["queued"], int(enabled))
                    self.assertEqual(stats["enabled"], enabled)
