import json
from unittest.mock import Mock

import pytest

from job_app_unix_forward import SOCKETS, forward

LIST = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()


@pytest.mark.parametrize("command", ("tracker-mcp", "easy-apply-mcp"))
def test_fixed_forward(command):
    backend = Mock()
    response = backend.getresponse.return_value
    response.status = 200
    response.read.return_value = b"{}"
    response.getheader.side_effect = lambda name, default=None: (
        "application/json" if name == "Content-Type" else default
    )
    connect = Mock(return_value=backend)
    assert forward(command, LIST, connect=connect)["status"] == 200
    connect.assert_called_once_with(SOCKETS[command], timeout=40)
    method, path, data, headers = backend.request.call_args.args
    assert (method, path, data) == ("POST", "/mcp", LIST)
    assert headers["Host"] == "mcp.private" and "Authorization" not in headers
    backend.close.assert_called_once()


@pytest.mark.parametrize("command,body", (
    ("tracker-mcp /arbitrary", LIST), ("sh", LIST),
    ("tracker-mcp", b'{"jsonrpc":"2.0","method":"other"}'),
))
def test_rejects_unapproved_destinations_and_methods(command, body):
    connect = Mock()
    with pytest.raises(ValueError):
        forward(command, body, connect=connect)
    connect.assert_not_called()


def test_vm_namespace_command_has_no_external_listener_or_runtime_privilege():
    from job_app_vm_runtime import socket_bridge_command

    command = socket_bridge_command(
        "a" * 64, "sha256:" + "b" * 64, "/approved/source", "/approved/identity",
        uid=1000, gid=1000,
    )
    assert command[command.index("--network") + 1] == "container:" + "a" * 64
    assert {"--privileged", "--publish", "-p", "--network=host"}.isdisjoint(command)
    assert command.count("--mount") == 2
    assert all(command[i + 1].endswith(",readonly") for i, value in enumerate(command) if value == "--mount")
    with pytest.raises(ValueError):
        socket_bridge_command("host", "sha256:" + "b" * 64, "/approved/source", "/approved/identity", uid=1000, gid=1000)


def test_ssh_bridge_checks_exact_catalog_for_the_selected_app():
    import base64
    from types import SimpleNamespace

    from job_app_executor import loopback_catalog
    from job_app_ssh_bridge import exchange

    message = json.loads(LIST)
    catalogue = {"jsonrpc": "2.0", "id": 1, "result": {
        "tools": [{"name": name} for name in loopback_catalog("tracker")],
    }}
    raw = json.dumps(catalogue).encode()
    reply = {"status": 200, "media_type": "application/json", "payload": base64.b64encode(raw).decode()}
    run = Mock(return_value=SimpleNamespace(stdout=json.dumps(reply).encode()))
    assert exchange("tracker", message, run=run) == (200, raw)
    assert run.call_args.args[0][-1] == "tracker-mcp"
    assert run.call_args.kwargs["timeout"] == 45
    with pytest.raises(ValueError, match="differs"):
        exchange("easy_apply", message, run=run)


@pytest.mark.parametrize("protocol", ("2025-11-25\r\nAuthorization: invalid", {}, False))
def test_protocol_header_cannot_add_untrusted_headers(protocol):
    connect = Mock()
    with pytest.raises(ValueError):
        forward("tracker-mcp", LIST, protocol=protocol, connect=connect)
    connect.assert_not_called()


@pytest.mark.parametrize(("app", "delay", "short_timeout"), (
    ("easy_apply", 46, None), ("tracker", 1.2, 1),
))
def test_tool_call_deadline_through_bridge_and_forced_command(app, delay, short_timeout):
    import os
    from pathlib import Path
    import socketserver
    import subprocess
    import sys
    import tempfile
    import threading
    import time
    from http.server import BaseHTTPRequestHandler

    from job_app_ssh_bridge import exchange

    if os.geteuid() == 0:
        pytest.skip("forced command requires non-root by design")
    calls = []

    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append(message["method"])
            time.sleep(delay)
            reply = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)
            except BrokenPipeError:
                pass

        def log_message(self, *_):
            pass

    scripts = Path(__file__).resolve().parents[1] / "scripts"
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory) / "mcp.sock")
        with socketserver.UnixStreamServer(path, Upstream) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def forced_command(argv, **kwargs):
                    if short_timeout is not None:
                        kwargs["timeout"] = 3
                    child = (
                        "import sys; import job_app_unix_forward as peer; "
                        "peer.SOCKETS[sys.argv[1]] = sys.argv[2]; "
                        "if_timeout = int(sys.argv[3]); "
                        "peer.SHORT_COMMAND_SECONDS = if_timeout or peer.SHORT_COMMAND_SECONDS; "
                        "peer.main()"
                    )
                    return subprocess.run(
                        [sys.executable, "-B", "-c", child, argv[-1], path, str(short_timeout or 0)],
                        cwd=scripts, env={**os.environ, "SSH_ORIGINAL_COMMAND": argv[-1]}, **kwargs,
                    )

                message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "synthetic_fixture", "arguments": {}}}
                if short_timeout is None:
                    assert exchange(app, message, run=forced_command)[0] == 200
                else:
                    with pytest.raises(subprocess.CalledProcessError):
                        exchange(app, message, run=forced_command)
                assert calls == ["tools/call"]
            finally:
                server.shutdown()
                thread.join()
