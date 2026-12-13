"""BLACKWALL end-to-end checks. Requires local TCP and Unix sockets."""
import contextlib
import http.client
import http.server
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
BLACKWALL = pathlib.Path(os.environ.get("BLACKWALL_BIN", ROOT / "target/release/blackwall"))
DASHBOARD_TOKEN = "ab" * 32


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().setup()

    def do_GET(self):
        self.do_POST()

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        content = self.rfile.read(size)
        body = json.dumps(
            dict(
                path=self.path,
                payload=content.decode(),
                peer=self.headers.get("X-Forwarded-For"),
                host=self.headers.get("Host"),
                hop=self.headers.get("X-Hop"),
            )
        ).encode()
        if self.path.startswith("/private"):
            self.send_response(200)
            self.send_header("Content-Type", "Application/JSON; charset=utf-8")
            self.send_header("X-Private", "private-marker")
            if self.path == "/private/chunked":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"3\r\nabc\r\n0\r\n\r\n")
                return
        elif self.path == "/denied":
            body = b"upstream denial"
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="demo"')
            self.send_header("Blackwall-Notice", "forged")
        else:
            self.send_response(200)
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@contextlib.contextmanager
def service(mode, agent=False, unavailable=False, dashboard=False, cerebral=None, started=None, agent_notice=None, access_routes=None, handler=Upstream, daemon_env=None):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as upstream:
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            with (
                tempfile.TemporaryDirectory(prefix="blackwall-") as temp,
                socket.socket() as unused,
            ):
                base = pathlib.Path(temp)
                config = base / "config.json"
                sock = base / "control.sock"
                data = json.loads((ROOT / "examples/observe.json").read_text())
                destination = upstream.server_port
                if unavailable:
                    unused.bind(("127.0.0.1", 0))
                    destination = unused.getsockname()[1]
                host = f"127.0.0.1:{destination}"
                data.update(listener="127.0.0.1:0", upstream=host, upstream_host="managed.example")
                if agent_notice is not None:
                    data["agent_notice"] = agent_notice
                if cerebral is not None:
                    data["cerebral"] = cerebral
                if dashboard:
                    token_path = base / "token"
                    token_path.write_text(DASHBOARD_TOKEN + "\n")
                    token_path.chmod(0o600)
                    data["dashboard"] = {"listen": "127.0.0.1:0", "token_file": token_path.name}
                data["policy"].update(mode=mode, per_peer={"per_second": 4, "burst": 2})
                if access_routes is not None:
                    data["access_routes"] = access_routes
                    data["policy"]["per_peer"] = {"per_second": 500, "burst": 200}
                if agent:
                    data["policy"]["agent_limit"] = {
                        "budget": {"per_second": 1, "burst": 1},
                        "duration_ms": 2000,
                    }
                config.write_text(json.dumps(data))
                with subprocess.Popen(
                    [BLACKWALL, "serve", config, sock], stderr=subprocess.PIPE, text=True, env=daemon_env
                ) as process:
                    try:
                        line = process.stderr.readline()
                        match = re.fullmatch(r"BLACKWALL listening on 127\.0\.0\.1:(\d+) \(\w+\)\n", line)
                        if not match:
                            raise RuntimeError(f"unexpected startup output: {line!r}")
                        dashboard_port = None
                        if dashboard:
                            address = process.stderr.readline()
                            dashboard_match = re.fullmatch(r"BLACKWALL dashboard on http://127\.0\.0\.1:(\d+)/\n", address)
                            if not dashboard_match:
                                raise RuntimeError(f"unexpected dashboard output: {address!r}")
                            dashboard_port = int(dashboard_match.group(1))
                        if started:
                            started(process, config)
                        yield int(match.group(1)), sock, dashboard_port
                    finally:
                        process.terminate()
                        try:
                            code = process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                            raise
                        if code != 0:
                            raise RuntimeError(process.stderr.read())
                    if sock.exists():
                        raise RuntimeError("graceful shutdown left the control socket behind")
        finally:
            upstream.shutdown()
            thread.join()


def ctrl(command, sock, *args, check=True):
    return subprocess.run([BLACKWALL, command, sock, *args], capture_output=True, check=check, timeout=5)


def request(client, path="/", *, body=None, headers=None):
    client.request("POST" if body else "GET", path, body, headers or {})
    response = client.getresponse()
    return response.status, response.headers, response.read()


class Loopback(unittest.TestCase):
    def test_observe_preserves_traffic_and_exposes_graphs(self):
        with service("observe") as (port, sock, _dashboard):
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            with contextlib.closing(client):
                status, _, body = request(
                    client,
                    "/path?q=one",
                    body=b"payload",
                    headers={"X-Forwarded-For": "192.0.2.1", "Connection": "X-Hop", "X-Hop": "drop"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    json.loads(body),
                    dict(path="/path?q=one", payload="payload", peer="127.0.0.1", host="managed.example", hop=None),
                )
                payload = b"x" * (96 * 1024)
                status, _, response = request(client, "/large", body=payload)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(response)["payload"].encode(), payload)
                self.assertEqual([request(client)[0] for _ in range(4)], [200] * 4)
                ctrl("integrity", sock, "2", "degraded")
                self.assertNotEqual(ctrl("integrity", sock, "1", "damaged", check=False).returncode, 0)
                status = json.loads(ctrl("status", sock).stdout)
                self.assertEqual(status["asset_graph"]["dependencies"], [{"source": 1, "target": 2}])
                self.assertEqual(status["states"][1]["status"]["integrity"], "degraded")
                self.assertEqual(status["metrics"]["rejected_requests"], 0)
                self.assertTrue(
                    any(entry.get("signal", {}).get("kind") == "pressure" for entry in status["event_graph"])
                )

    def test_enforcement_runs_before_agent_and_temporary_lease_is_audited(self):
        with service("enforce", agent=True) as (port, sock, _dashboard):
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            with contextlib.closing(client):
                for cycle in range(3):
                    if cycle:
                        time.sleep(1.05)
                    self.assertEqual(request(client)[0], 200)
                    self.assertEqual(request(client)[0], 200)
                    status, headers, _ = request(client)
                    self.assertEqual(status, 429)
                    self.assertEqual(headers["Retry-After"], "1")
                    self.assertEqual(headers["Cache-Control"], "no-store")
                deadline = time.monotonic() + 1.5
                applied = None
                while time.monotonic() < deadline:
                    status = json.loads(ctrl("status", sock).stdout)
                    for entry in status["event_graph"]:
                        if entry.get("outcome", {}).get("result") == "applied":
                            applied = entry
                            break
                    if applied:
                        break
                    time.sleep(0.025)
                self.assertIsNotNone(applied)
                by_id = {entry["id"]: entry for entry in status["event_graph"]}
                recommendation = by_id[applied["caused_by"]]
                self.assertEqual(recommendation["recommendation"]["action"], "rate_limit")
                self.assertEqual(by_id[recommendation["caused_by"]]["signal"]["kind"], "pressure")
                time.sleep(0.55)
                self.assertEqual([request(client)[0] for _ in range(2)], [200, 429])
                time.sleep(1.55)
                self.assertEqual([request(client)[0] for _ in range(2)], [200, 200])

    def test_upstream_connection_failure_has_a_graph_anchor(self):
        with service("observe", unavailable=True) as (port, sock, _dashboard):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                self.assertEqual(request(client)[0], 502)
            status = json.loads(ctrl("status", sock).stdout)
            self.assertEqual(status["states"][0]["status"]["integrity"], "degraded")
            event_id = status["states"][0]["integrity_event"]
            event = next(event for event in status["event_graph"] if event["id"] == event_id)
            self.assertEqual(event["signal"]["source"], "upstream")

    def test_dashboard_authorizes_reads_and_reports_real_worker_findings(self):
        with service("observe", dashboard=True) as (port, sock, dashboard_port):
            with (
                contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as app,
                contextlib.closing(http.client.HTTPConnection("127.0.0.1", dashboard_port, timeout=5)) as web,
            ):
                auth = {"Authorization": "Bearer " + DASHBOARD_TOKEN}
                status, headers, body = request(web)
                self.assertEqual(status, 200)
                self.assertIn(b"Defense overview", body)
                self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                self.assertEqual(request(web, "/api/status")[0], 401)
                self.assertEqual(request(web, "/api/status", headers={"Authorization": "Bearer " + "bb" * 32})[0], 401)
                self.assertEqual(request(web, "/api/status", headers={**auth, "Host": "other.invalid"})[0], 403)
                self.assertEqual(request(web, "/api/status", headers={**auth, "Origin": "http://other.invalid"})[0], 403)
                self.assertEqual(request(web, "/api/status", body=b"write", headers=auth)[0], 405)

                for _ in range(4):
                    self.assertEqual(request(app)[0], 200)
                ctrl("integrity", sock, "2", "degraded")
                status, headers, body = request(web, "/api/status", headers=auth)
                self.assertEqual(status, 200)
                self.assertEqual(headers["Cache-Control"], "no-store")
                data = json.loads(body)
                self.assertEqual(data["metrics"]["forwarded_requests"], 4)
                agents = {worker["role"]: worker for worker in data["agents"]}
                self.assertEqual(agents["traffic_pressure"]["finding"]["kind"], "pressure")
                self.assertEqual(agents["service_integrity"]["finding"]["integrity"], "nominal")
                self.assertEqual(agents["dependency_impact"]["finding"], {"kind": "impaired_dependency", "asset": 2})
                inspect = data["event_graph"][-1]
                self.assertEqual(inspect["recommendation"]["action"], "inspect")
                self.assertEqual(inspect["decision"], "allow")
                self.assertIsNotNone(inspect["caused_by"])

                deadline = time.monotonic() + 6
                while not data["activity"] and time.monotonic() < deadline:
                    time.sleep(.2)
                    _, _, body = request(web, "/api/status", headers=auth)
                    data = json.loads(body)
                self.assertEqual(data["activity"][0]["forwarded"], 4)


if __name__ == "__main__":
    unittest.main()
