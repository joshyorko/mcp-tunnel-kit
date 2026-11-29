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
    connect.assert_called_once_with(SOCKETS[command])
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
    with pytest.raises(ValueError, match="differs"):
        exchange("easy_apply", message, run=run)


@pytest.mark.parametrize("protocol", ("2025-11-25\r\nAuthorization: invalid", {}, False))
def test_protocol_header_cannot_add_untrusted_headers(protocol):
    connect = Mock()
    with pytest.raises(ValueError):
        forward("tracker-mcp", LIST, protocol=protocol, connect=connect)
    connect.assert_not_called()
