"""Loopback-only, idempotent three-step order service for the P1 comparison."""
import contextlib
import http.client
import json
import threading
import time

from semantic_fixture import Records
from session_soak import SECONDS
from test_loopback import request

STEPS = ("/draft", "/approve", "/commit")


def schedule():
    """Labels stay in the load generator. Each period has one clustered incident."""
    for i in range(SECONDS // 90):
        start = i * 90
        user, control = f"mixed-{i}-0", f"control-{i}"
        order, second, unseen = f"A{i}", f"B{i}", f"C{i}"
        # Reuse an order ID across two sessions. The control has committed
        # while the first session is still waiting for approval.
        for offset, session, label, path, target, key, value in (
            (41, user, "normal", "/draft", order, "k1", 10),
            (42, user, "retry", "/draft", order, "k1", 10),
            (43, control, "normal", "/draft", order, "k1", 10),
            (44, control, "normal", "/approve", order, "k2", 10),
            (45, control, "normal", "/commit", order, "k3", 10),
            (46, control, "retry", "/commit", order, "k3", 10),
            (47, control, "unknown", "/commit", unseen, "k3", 10),
            (48, user, "duplicate", "/draft", order, "k4", 10),
            (49, control, "duplicate", "/commit", order, "k5", 10),
            (50, user, "out_of_order", "/commit", order, "k6", 10),
            (51, user, "retry", "/draft", order, "k1", 10),
            (52, user, "conflict", "/draft", order, "k1", 11),
            (53, user, "normal", "/approve", order, "k2", 10),
            (54, user, "normal", "/commit", order, "k3", 10),
            (55, user, "retry", "/commit", order, "k3", 10),
            (56, user, "retry", "/draft", order, "k1", 10),
            (57, user, "retry", "/approve", order, "k2", 10),
            (58, user, "normal", "/draft", second, "k1", 20),
            (59, user, "normal", "/approve", second, "k2", 20),
            (60, user, "normal", "/commit", second, "k3", 20),
        ):
            yield start + offset + .7, session, label, path, target, key, value


class Ledger:
    """One independent service per arm. Mutate only on a fresh valid transition."""
    def __init__(self):
        self.lock = threading.Lock()
        self.orders = {}
        self.counts = dict(forwarded=0, mutations=0, commits=0, replays=0, denied=0)

    def apply(self, session, path, record, key, value):
        with self.lock:
            self.counts["forwarded"] += 1
            applied = self.orders.setdefault((session, record), {})
            if key in applied:
                if applied[key] == (path, value):
                    self.counts["replays"] += 1
                    return True
            elif len(applied) < len(STEPS) and STEPS[len(applied)] == path:
                applied[key] = (path, value)
                self.counts["mutations"] += 1
                self.counts["commits"] += int(path == "/commit")
                return True
            self.counts["denied"] += 1
            return False

    def handler(self):
        ledger = self

        class Orders(Records):
            def do_POST(self):
                if self.path == "/records":
                    return super().do_POST()
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                granted = ledger.apply(self.headers["Authorization"], self.path, **data)
                result = dict(record=data["record"], key=data["key"], granted=granted)
                body = json.dumps(result).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Fixture", "upstream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Orders


def call(port, entry, start):
    at, session, _, path, record, key, value = entry
    begin = time.monotonic()
    granted = None
    try:
        body = json.dumps(dict(record=record, key=key, value=value)).encode()
        headers = {"Content-Type": "application/json", "Authorization": "Fixture " + session}
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            status, response_headers, raw = request(client, path, body=body, headers=headers)
            end = time.monotonic()
        if status == 200:
            doc = json.loads(raw)
            if (response_headers.get("X-Fixture") != "upstream" or not isinstance(doc, dict)
                    or doc.get("record") != record or doc.get("key") != key
                    or type(doc.get("granted")) is not bool):
                status = -1
            else:
                granted = doc["granted"]
        elif status != 409 or "X-Fixture" in response_headers:
            status = -status
    except (OSError, ValueError, EOFError, http.client.HTTPException):
        status = 0
        end = time.monotonic()
    return [status, round((end - begin) * 1e6), round((begin - start - at) * 1e6), granted]
