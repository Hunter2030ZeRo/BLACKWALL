"""Inert record simulator. All upstream replies are HTTP 200."""
import http.client
import json
from test_loopback import ROOT, Upstream, ctrl, request, service


class Records(Upstream):
    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        data = json.loads(raw)
        target = data["record"]
        result = dict(record=target, granted=not target.startswith("denied-") or data.get("recover", False))
        if target == "mismatched":
            result["record"] = "different"
        if target == "confidential":
            result["items"] = [{"private_note": "synthetic-marker"}]
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Fixture", "upstream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


CONFIG = json.loads((ROOT / "examples/semantic.json").read_text())


def fixture(mode="enforce", cfg=None, baseline=False, p0=False, **kwargs):
    routes = [dict(method="POST", path="/records")] if baseline else CONFIG["access_routes"]
    if p0:
        routes = json.loads((ROOT / "examples/semantic-p0.json").read_text())["access_routes"]
    return service(mode, cerebral=cfg, access_routes=routes, handler=Records, **kwargs)


def send(port, target, session="alpha", *, raw=None, **fields):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        body = raw or json.dumps(dict(record=target, **fields)).encode()
        headers = {"Content-Type": "application/json"}
        if session:
            headers["Authorization"] = "Fixture " + session
        return request(client, "/records", body=body, headers=headers)
    finally:
        client.close()


def snapshot(sock):
    return json.loads(ctrl("status", sock).stdout)
