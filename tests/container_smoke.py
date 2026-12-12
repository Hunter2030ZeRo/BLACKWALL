"""Opt-in Linux Docker check. Uses a private fixture and loopback listeners only."""
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from test_loopback import ROOT, Upstream, request


def docker(*args):
    return subprocess.run(["docker", *args], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, check=True, timeout=20).stdout.strip()


def smoke(config):
    image = "blackwall:local"
    flags = [
        "--pull=never", "--network=host", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs=/run/blackwall:rw,noexec,nosuid,nodev,mode=0700,uid=65532,gid=65532",
        "--mount", f"type=bind,src={config},dst=/etc/blackwall/config.json,readonly",
    ]
    assert docker("image", "inspect", "--format", "{{.Config.User}}", image) == "65532:65532"
    assert "Configuration valid" in docker("run", "--rm", *flags, image, "validate",
                                            "/etc/blackwall/config.json")
    container = docker("run", "--detach", "--rm", *flags, image).splitlines()[-1]
    try:
        for _ in range(50):
            logs = docker("logs", container)
            ready = re.search(r"BLACKWALL listening on 127\.0\.0\.1:(\d+)", logs)
            if ready:
                break
            time.sleep(.1)
        else:
            raise RuntimeError(logs)
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", int(ready[1]), timeout=3)) as app:
            assert request(app)[0] == 200
            code, headers, body = request(app, headers={"User-Agent": "ARTEX/fixture"})
            assert code == 429 and b"Unauthorized access" in body
            assert headers["Blackwall-Notice"] == body.decode()
        data = json.loads(docker("exec", container, "blackwall", "status", "/run/blackwall/control.sock"))
        assert data["metrics"]["forwarded_requests"] == data["metrics"]["rejected_requests"] == 1
        assert data["agent_notice"]["queued"] == 1
        assert len(data["agents"]) == 3
        assert "blackwall.agent_notice" in docker("logs", container)
        print("Validated non-root image, control socket, upstream 200, Reflex 429 and audit notice")
    finally:
        docker("stop", "--timeout", "10", container)


if __name__ == "__main__":
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                fixture = json.loads((ROOT / "examples/observe.json").read_text())
                fixture.update(listener="127.0.0.1:0", upstream=f"127.0.0.1:{upstream.server_port}")
                fixture["policy"].update(mode="enforce", per_peer={"per_second": 1, "burst": 1})
                path = Path(temp) / "config.json"
                path.write_text(json.dumps(fixture))
                path.chmod(0o644)
                smoke(path)
        finally:
            upstream.shutdown()
            thread.join()
