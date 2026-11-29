"""Executor-namespace loopback bridge to the fixed Pi Unix socket command."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from threading import Thread

from job_app_executor import APP_CONTRACTS, loopback_catalog
from job_app_unix_forward import EASY_CALL_COMMAND_SECONDS, LIMIT, METHODS, SHORT_COMMAND_SECONDS, long_easy_call

SSH_CONFIG = Path("/run/job-peer/ssh_config")
PI_ALIAS = "pi5-02-job-peer"
PORTS = {spec["port"]: app for app, spec in APP_CONTRACTS.items()}
COMMAND = {"tracker": "tracker-mcp", "easy_apply": "easy-apply-mcp"}
REFUSED_HEADERS = {"authorization", "cookie", "origin", "forwarded",
                   "x-real-ip", "transfer-encoding", "mcp-session-id"}


def exchange(app, message, *, protocol=None, run=subprocess.run):
    command = COMMAND[app]
    timeout = EASY_CALL_COMMAND_SECONDS + 15 if long_easy_call(command, message) else SHORT_COMMAND_SECONDS
    result = run(
        ["/usr/bin/ssh", "-F", str(SSH_CONFIG), "-T", "-o", "BatchMode=yes",
         "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes",
         "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
         "-o", "ConnectTimeout=5", PI_ALIAS, command],
        input=json.dumps({"message": message, "protocol": protocol}, separators=(",", ":")).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=timeout,
    )
    if len(result.stdout) > 3 * LIMIT:
        raise ValueError("oversized job peer receipt")
    receipt = json.loads(result.stdout)
    if (not isinstance(receipt, dict)
            or set(receipt) != {"status", "media_type", "payload"}
            or receipt["status"] not in {200, 202}):
        raise ValueError("invalid job peer receipt")
    body = base64.b64decode(receipt["payload"], validate=True)
    if len(body) > LIMIT:
        raise ValueError("oversized MCP response")
    if receipt["status"] == 202:
        if body or receipt["media_type"] != "" or "id" in message:
            raise ValueError("invalid notification receipt")
    else:
        if receipt["media_type"] != "application/json":
            raise ValueError("expected stateless JSON MCP response")
        parsed = json.loads(body)
        if not isinstance(parsed, dict) or parsed.get("jsonrpc") != "2.0" or parsed.get("id") != message.get("id"):
            raise ValueError("MCP response differs from request")
        if message["method"] == "tools/list":
            tools = parsed["result"]["tools"]
            if not isinstance(tools, list):
                raise ValueError("invalid MCP catalog")
            names = [entry["name"] for entry in tools]
            if len(names) != len(set(names)) or set(names) != set(loopback_catalog(app)):
                raise ValueError("MCP catalog differs from reviewed source")
    return receipt["status"], body


class Bridge(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_error(405)

    def do_POST(self):
        port = self.server.server_port
        if self.path != "/mcp":
            self.send_error(404)
            return
        header_names = {name.lower() for name in self.headers}
        if (self.client_address[0] != "127.0.0.1"
                or self.headers.get_all("Host") != [f"127.0.0.1:{port}"]
                or header_names & REFUSED_HEADERS
                or any(name.startswith("x-forwarded-") for name in header_names)):
            self.send_error(403)
            return
        sizes = self.headers.get_all("Content-Length", [])
        if (len(sizes) != 1 or len(sizes[0]) > 7
                or not sizes[0].isascii() or not sizes[0].isdecimal()):
            self.send_error(400)
            return
        size = int(sizes[0])
        if not 0 < size <= LIMIT:
            self.send_error(413)
            return
        app = PORTS[port]
        try:
            message = json.loads(self.rfile.read(size))
            if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                    or message.get("method") not in METHODS):
                raise ValueError
            if message["method"] == "tools/call" and message.get("params", {}).get("name") not in loopback_catalog(app):
                self.send_error(403)
                return
        except (AttributeError, OSError, TypeError, ValueError):
            self.send_error(400)
            return
        protocols = self.headers.get_all("MCP-Protocol-Version", [])
        if len(protocols) > 1:
            self.send_error(400)
            return
        try:
            status, body = exchange(app, message, protocol=protocols[0] if protocols else None)
        except (OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError):
            self.send_error(502)
            return
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main():
    from contextlib import ExitStack

    if not SSH_CONFIG.is_file():
        raise ValueError("private job peer configuration missing")
    with ExitStack() as stack:
        first, second = [
            stack.enter_context(ThreadingHTTPServer(("127.0.0.1", port), Bridge))
            for port in PORTS
        ]
        worker = Thread(target=first.serve_forever, daemon=True)
        worker.start()
        try:
            second.serve_forever()
        finally:
            first.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
