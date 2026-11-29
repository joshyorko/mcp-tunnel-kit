"""Restricted SSH forced command for the two app-owned MCP sockets."""
import base64
import http.client
import json
import os
import re
import signal
import socket
import sys

SOCKETS = {
    "tracker-mcp": "/var/lib/mcp-job-socket-peer/tracker/mcp.sock",
    "easy-apply-mcp": "/var/lib/mcp-job-socket-peer/easy-apply/mcp.sock",
}
LIMIT = 2 * 1024 * 1024
METHODS = {"initialize", "notifications/initialized", "tools/list", "tools/call", "ping"}
CONNECT_SECONDS = 5
SHORT_BACKEND_SECONDS = 40
SHORT_COMMAND_SECONDS = 45
EASY_CALL_BACKEND_SECONDS = 600
EASY_CALL_COMMAND_SECONDS = 615


def long_easy_call(command, message):
    return (command == "easy-apply-mcp" and isinstance(message, dict)
            and message.get("jsonrpc") == "2.0" and message.get("method") == "tools/call")


class UnixHttp(http.client.HTTPConnection):
    def __init__(self, path, *, timeout):
        super().__init__("mcp.private", timeout=timeout)
        self.path = path

    def connect(self):
        with_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with_socket.settimeout(CONNECT_SECONDS)
            with_socket.connect(self.path)
            with_socket.settimeout(self.timeout)
        except OSError:
            with_socket.close()
            raise
        self.sock = with_socket


def forward(command, raw, *, protocol=None, connect=UnixHttp):
    path = SOCKETS.get(command)
    if path is None or not 0 < len(raw) <= LIMIT:
        raise ValueError("Job socket forward refused")
    body = json.loads(raw)
    if (not isinstance(body, dict) or body.get("jsonrpc") != "2.0"
            or not isinstance(body.get("method"), str) or body["method"] not in METHODS):
        raise ValueError("Job socket forward refused")
    headers = {
        "Host": "mcp.private",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Connection": "close",
    }
    if protocol is not None:
        if not isinstance(protocol, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", protocol):
            raise ValueError("Job socket forward refused")
        headers["MCP-Protocol-Version"] = protocol
    timeout = EASY_CALL_BACKEND_SECONDS if long_easy_call(command, body) else SHORT_BACKEND_SECONDS
    backend = connect(path, timeout=timeout)
    try:
        backend.request("POST", "/mcp", raw, headers)
        response = backend.getresponse()
        data = response.read(LIMIT + 1)
        media = response.getheader("Content-Type", "").split(";", 1)[0].lower()
        if (len(data) > LIMIT or response.getheader("Mcp-Session-Id")
                or response.status not in {200, 202}
                or (response.status == 200 and media not in {"application/json", "text/event-stream"})
                or (response.status == 202 and data)):
            raise ValueError("Job socket forward refused")
        return {"status": response.status, "media_type": media if data else "",
                "payload": base64.b64encode(data).decode("ascii")}
    finally:
        backend.close()


def main():
    def expired(_signum, _frame):
        raise TimeoutError

    signal.signal(signal.SIGALRM, expired)
    try:
        signal.alarm(SHORT_COMMAND_SECONDS)
        command = os.environ.get("SSH_ORIGINAL_COMMAND", "")
        if command not in SOCKETS or os.geteuid() == 0:
            raise ValueError
        raw = sys.stdin.buffer.read(LIMIT + 1025)
        if len(raw) > LIMIT + 1024:
            raise ValueError
        envelope = json.loads(raw)
        if not isinstance(envelope, dict) or set(envelope) != {"message", "protocol"}:
            raise ValueError
        message = json.dumps(envelope["message"], separators=(",", ":")).encode()
        if long_easy_call(command, envelope["message"]):
            signal.alarm(EASY_CALL_COMMAND_SECONDS)
        print(json.dumps(forward(command, message, protocol=envelope["protocol"])))
    except (ValueError, OSError, http.client.HTTPException):
        sys.exit("Job socket forward refused")
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
