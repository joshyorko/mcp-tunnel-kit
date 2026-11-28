"""Exercise the bridge process against a disposable typed daemon fixture."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import URLError
from urllib.request import HTTPError, ProxyHandler, Request, build_opener


BRIDGE = Path(__file__).resolve().parents[1] / "scripts/codex_memoryd_mcp.py"
INPUT_KEYS = {"lifecycle": "l" * 40, "apply": "a" * 40}
BACKEND_KEYS = {"lifecycle": "b" * 40, "apply": "g" * 40}
PROPOSAL = {"proposal_id": "synthetic-proposal", "proposal_digest": "d" * 64}
SCOPE = {"profile": "personal", "workspace": "dakota-codex-only"}


class DaemonFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/healthz":
            self.server.calls.append((self.path, None, self.headers.get("Authorization")))
        self.reply(200, {"ok": self.path == "/healthz"})

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        auth = self.headers.get("Authorization")
        self.server.calls.append((self.path, payload, auth))
        if any(payload.get(key) != value for key, value in SCOPE.items()):
            self.reply(403, {"ok": False})
            return
        if self.path == "/v1/lifecycle/dream/apply":
            if (auth != "Bearer " + BACKEND_KEYS["apply"] or not self.server.approved
                    or payload != {**SCOPE, **PROPOSAL}):
                self.reply(403, {"ok": False, "error": "fixture-only private rejection"})
                return
            if self.server.receipt is None:
                self.server.applied += 1
                self.server.receipt = {**PROPOSAL, "result": {"record_ids": ["synthetic-dream"]}}
            data = self.server.receipt
        elif auth != "Bearer " + BACKEND_KEYS["lifecycle"]:
            self.reply(403, {"ok": False})
            return
        elif self.path == "/v1/lifecycle/write":
            operation = payload["operation"]
            data = {"operation_id": payload["operation_id"], "kind": operation["kind"],
                    "result": {"synthetic_id": "synthetic-" + operation["kind"]}}
        elif self.path == "/v1/lifecycle/dream/status":
            data = {"pending": 1}
        elif self.path in {"/v1/lifecycle/dream/get", "/v1/lifecycle/dream/preview"}:
            data = {**PROPOSAL, "actions": [], "expires_at": "2099-01-01T00:00:00Z"}
        else:
            self.reply(404, {"ok": False})
            return
        if self.server.redirect:
            self.send_response(303)
            self.send_header("Location", "/unexpected")
            self.end_headers()
            return
        self.reply(200, {"ok": True, "data": data})


@contextmanager
def daemon():
    with ThreadingHTTPServer(("127.0.0.1", 0), DaemonFixture) as server:
        server.calls = []
        server.applied = 0
        server.approved = False
        server.redirect = False
        server.receipt = None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


def credentials(directory):
    files = {}
    for surface, token in INPUT_KEYS.items():
        name = {"lifecycle": "LIFECYCLE", "apply": "APPLY"}[surface]
        for role, value in (("", token), ("DAEMON_", BACKEND_KEYS[surface])):
            file = directory / (role + name)
            file.write_text(value + "\n")
            file.chmod(0o400)
            files[f"CODEX_MEMORYD_MCP_{role}{name}_TOKEN_FILE"] = str(file)
    return files


@contextmanager
def bridge(backend, secrets=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    env = {
        **{key: value for key, value in os.environ.items() if not key.startswith("CODEX_MEMORYD_")},
        "CODEX_MEMORYD_URL": f"http://127.0.0.1:{backend.server_port}",
        "CODEX_MEMORYD_MCP_BIND": f"127.0.0.1:{port}",
        "http_proxy": "http://127.0.0.1:1",
        "no_proxy": "",
        **(secrets or {}),
    }
    with subprocess.Popen([sys.executable, str(BRIDGE)], env=env, stderr=subprocess.PIPE) as process:
        try:
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    with build_opener(ProxyHandler({})).open(origin + "/healthz", timeout=0.4):
                        break
                except URLError:
                    time.sleep(0.05)
            else:
                raise AssertionError("bridge startup failed")
            yield origin
        finally:
            if process.poll() is None:
                process.terminate()
            _, log = process.communicate(timeout=5)
            if log:
                raise AssertionError("bridge emitted unexpected diagnostics")


def rpc(origin, path, method, params=None, *, token=None):
    message = {"jsonrpc": "2.0", "id": 7, "method": method}
    if params is not None:
        message["params"] = params
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token is not None:
        headers["X-API-Key"] = token
    request = Request(origin + path, data=json.dumps(message).encode(), headers=headers)
    try:
        with build_opener(ProxyHandler({})).open(request, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        with error:
            return error.code, None


def call(origin, name, arguments, *, apply=False, token=None):
    path = "/mcp/lifecycle/apply" if apply else "/mcp/lifecycle"
    return rpc(origin, path, "tools/call", {"name": name, "arguments": arguments}, token=token)


class LifecycleBridgeTests(unittest.TestCase):
    def test_default_catalog_and_disabled_routes(self):
        with daemon() as backend, bridge(backend) as origin:
            status, response = rpc(origin, "/mcp", "tools/list")
            self.assertEqual(status, 200)
            self.assertEqual(
                [item["name"] for item in response["result"]["tools"]],
                ["memory_status", "memory_recall", "memory_search"],
            )
            for path in ("/mcp/write", "/mcp/lifecycle", "/mcp/lifecycle/apply"):
                self.assertEqual(rpc(origin, path, "initialize")[0], 503)
            self.assertEqual(backend.calls, [])

    def test_typed_operations_and_approval_boundary(self):
        with tempfile.TemporaryDirectory(prefix="bridge-credentials-") as directory, daemon() as backend:
            with bridge(backend, credentials(Path(directory))) as origin:
                lifecycle = INPUT_KEYS["lifecycle"]
                reviewer = INPUT_KEYS["apply"]
                self.assertEqual(rpc(origin, "/mcp/lifecycle", "tools/list")[0], 401)
                _, listing = rpc(origin, "/mcp/lifecycle", "tools/list", token=lifecycle)
                self.assertEqual(
                    {item["name"] for item in listing["result"]["tools"]},
                    {"memory_create", "memory_conclude", "memory_checkpoint",
                     "dream_status", "dream_preview", "dream_get"},
                )
                _, listing = rpc(origin, "/mcp/lifecycle/apply", "tools/list", token=reviewer)
                self.assertEqual([item["name"] for item in listing["result"]["tools"]], ["dream_apply"])
                self.assertEqual(call(origin, "dream_apply", PROPOSAL, apply=True, token=lifecycle)[0], 401)
                self.assertTrue(call(origin, "dream_apply", PROPOSAL, token=lifecycle)[1]["result"]["isError"])
                self.assertTrue(call(origin, "memory_create", {"operation_id": "x", "content": "synthetic",
                                "workspace": "another"}, token=lifecycle)[1]["result"]["isError"])
                self.assertEqual(backend.calls, [])

                for kind, inputs in (
                    ("create", {"content": "Synthetic workspace memory"}),
                    ("conclude", {"conclusions": ["Synthetic conclusion"]}),
                    ("checkpoint", {"summary": "Synthetic checkpoint", "tests_run": ["fixture"]}),
                ):
                    status, response = call(origin, "memory_" + kind, {
                        "operation_id": kind + "-1", **inputs,
                    }, token=lifecycle)
                    self.assertEqual(status, 200)
                    self.assertFalse(response["result"]["isError"])
                    self.assertEqual(backend.calls[-1], ("/v1/lifecycle/write", {
                        **SCOPE, "operation_id": kind + "-1", "operation": {"kind": kind, **inputs},
                    }, "Bearer " + BACKEND_KEYS["lifecycle"]))
                for name, args in (("status", {}), ("preview", {}), ("get", {"proposal_id": PROPOSAL["proposal_id"]})):
                    _, response = call(origin, "dream_" + name, args, token=lifecycle)
                    self.assertFalse(response["result"]["isError"])
                    self.assertEqual(backend.calls[-1][0], "/v1/lifecycle/dream/" + name)

                _, denied = call(origin, "dream_apply", PROPOSAL, apply=True, token=reviewer)
                self.assertTrue(denied["result"]["isError"])
                self.assertNotIn("fixture-only private rejection", json.dumps(denied))
                self.assertEqual(backend.applied, 0)
                backend.approved = True
                wrong = {**PROPOSAL, "proposal_digest": "e" * 64}
                self.assertTrue(call(origin, "dream_apply", wrong, apply=True, token=reviewer)[1]["result"]["isError"])
                self.assertEqual(backend.applied, 0)
                _, accepted = call(origin, "dream_apply", PROPOSAL, apply=True, token=reviewer)
                _, replayed = call(origin, "dream_apply", PROPOSAL, apply=True, token=reviewer)
                self.assertFalse(accepted["result"]["isError"])
                self.assertEqual(accepted, replayed)
                self.assertEqual(backend.applied, 1)
                backend.approved = False
                self.assertTrue(call(origin, "dream_apply", PROPOSAL, apply=True, token=reviewer)[1]["result"]["isError"])

    def test_authenticated_daemon_redirect_is_never_followed(self):
        with tempfile.TemporaryDirectory(prefix="bridge-credentials-") as directory, daemon() as backend:
            with bridge(backend, credentials(Path(directory))) as origin:
                backend.redirect = True
                _, response = call(origin, "dream_status", {}, token=INPUT_KEYS["lifecycle"])
                self.assertTrue(response["result"]["isError"])
                self.assertEqual([path for path, _, _ in backend.calls], ["/v1/lifecycle/dream/status"])


if __name__ == "__main__":
    unittest.main()
