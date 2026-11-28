"""Read-only MCP contract for the codex-memoryd bridge."""
import importlib.util
import json
from pathlib import Path
import tempfile
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "codex_memoryd_mcp", ROOT / "scripts/codex_memoryd_mcp.py"
)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
compose_spec = importlib.util.spec_from_file_location(
    "compose_control", ROOT / "scripts/compose_control.py"
)
compose_control = importlib.util.module_from_spec(compose_spec)
compose_spec.loader.exec_module(compose_control)


class Backend:
    def __init__(self):
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        if path == "/healthz":
            return {"ok": True}
        return {"ok": True, "data": {"authority": "recall_not_authority", "items": []}}


class WriteBackend:
    def __init__(self, *, reject=False):
        self.calls = []
        self.reject = reject

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload.copy() if payload else None))
        if self.reject and payload and payload.get("mode") == "preview":
            return {"ok": True, "data": {"mode": "preview", "proposed": 1, "rejected": 1}}
        if payload and payload.get("mode") == "preview":
            return {"ok": True, "data": {"mode": "preview", "proposed": 1, "rejected": 0}}
        if payload and payload.get("mode") == "apply":
            # The first call creates a record; an exact retry is reported as skipped.
            replay = sum(1 for _, _, p in self.calls if p and p.get("mode") == "apply") > 1
            return {"ok": True, "data": {"mode": "apply", "created": 0 if replay else 1,
                                                    "updated": 0, "skipped": 1 if replay else 0,
                                                    "rejected": 0}}
        return {"ok": True, "data": {}}


class McpContractTests(unittest.TestCase):
    def test_tool_catalog_contains_only_scoped_read_only_tools(self):
        response = bridge.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Backend()
        )
        tools = response["result"]["tools"]
        self.assertEqual(
            [tool["name"] for tool in tools],
            ["memory_status", "memory_recall", "memory_search"],
        )
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])
            self.assertNotIn("profile", tool["inputSchema"]["properties"])
            self.assertNotIn("workspace", tool["inputSchema"]["properties"])

    def test_search_always_uses_the_configured_profile_and_workspace(self):
        backend = Backend()
        response = bridge.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_search",
                    "arguments": {"query": "Dakota deployment", "limit": 5},
                },
            },
            backend,
        )
        self.assertEqual(
            backend.calls,
            [("POST", "/v1/search", {
                "profile": "personal",
                "workspace": "dakota-codex-only",
                "query": "Dakota deployment",
                "limit": 5,
                "include_archived": False,
            })],
        )
        self.assertFalse(response["result"]["isError"])
        self.assertIn("recall_not_authority", response["result"]["content"][0]["text"])

    def test_write_tool_and_scope_override_are_rejected_without_backend_access(self):
        for name, arguments in (
            ("memory_write", {"note": "must not be written"}),
            ("memory_conclude", {"content": "must not be written"}),
            ("memory_search", {"query": "x", "profile": "work"}),
            ("memory_recall", {"query": "x", "workspace": "other"}),
        ):
            backend = Backend()
            response = bridge.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                },
                backend,
            )
            self.assertTrue(response["result"]["isError"])
            self.assertEqual(backend.calls, [])

    def test_authenticated_write_catalog_is_isolated_to_single_tool(self):
        read_tools = bridge.tool_catalog()
        write_tools = bridge.tool_catalog(write_only=True)
        self.assertEqual([tool["name"] for tool in read_tools],
                         ["memory_status", "memory_recall", "memory_search"])
        self.assertEqual([tool["name"] for tool in write_tools], ["memory_write"])
        self.assertFalse(write_tools[0]["annotations"]["readOnlyHint"])
        self.assertNotIn("profile", write_tools[0]["inputSchema"]["properties"])
        self.assertNotIn("workspace", write_tools[0]["inputSchema"]["properties"])

    def test_write_previews_then_applies_same_note_in_fixed_scope_and_is_idempotent(self):
        note = "Josh prefers that Jarvis keep durable project context current in MemoryD."
        backend = WriteBackend()
        request = {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                   "params": {"name": "memory_write", "arguments": {"note": note}}}
        first = bridge.handle_message(request, backend, write_mode=True)
        second = bridge.handle_message(request, backend, write_mode=True)
        self.assertFalse(first["result"]["isError"])
        self.assertFalse(second["result"]["isError"])
        self.assertEqual(len(backend.calls), 4)
        preview = backend.calls[0][2]
        apply = backend.calls[1][2]
        self.assertEqual(backend.calls[0][:2], ("POST", "/v1/sync/local-codex-memory"))
        self.assertEqual(backend.calls[1][:2], ("POST", "/v1/sync/local-codex-memory"))
        self.assertEqual(preview["mode"], "preview")
        self.assertEqual(apply["mode"], "apply")
        self.assertEqual({k: v for k, v in preview.items() if k != "mode"},
                         {k: v for k, v in apply.items() if k != "mode"})
        self.assertEqual(preview["profile"], bridge.PROFILE)
        self.assertEqual(preview["workspace"], bridge.WORKSPACE)
        self.assertEqual(preview["source_root"], bridge.NOTE_SOURCE_ROOT)
        file = preview["files"][0]
        self.assertRegex(file["path"], r"^notes/jarvis/[a-f0-9]{64}\.md$")
        self.assertEqual(file["idempotency_key"], "jarvis-note:" + file["hash"])
        first_result = json.loads(first["result"]["content"][0]["text"])
        replay_result = json.loads(second["result"]["content"][0]["text"])
        self.assertEqual(first_result["created"], 1)
        self.assertEqual(replay_result["created"], 0)
        self.assertEqual(replay_result["skipped"], 1)
        self.assertNotIn(note, first["result"]["content"][0]["text"])

    def test_distinct_notes_get_distinct_paths_and_cannot_supersede_each_other(self):
        backend = WriteBackend()
        for index, note in enumerate(("first independent note", "second independent note"), 10):
            bridge.handle_message({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                   "params": {"name": "memory_write", "arguments": {"note": note}}},
                                  backend, write_mode=True)
        self.assertNotEqual(backend.calls[0][2]["files"][0]["path"],
                            backend.calls[2][2]["files"][0]["path"])

    def test_policy_rejection_stops_before_apply_without_echoing_note(self):
        note = "synthetic secret-like or prompt-injection test note"
        backend = WriteBackend(reject=True)
        response = bridge.handle_message({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                                          "params": {"name": "memory_write", "arguments": {"note": note}}},
                                         backend, write_mode=True)
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(len(backend.calls), 1)
        self.assertNotIn(note, response["result"]["content"][0]["text"])

    def test_writer_rejects_scope_override_and_unbounded_notes_without_backend_access(self):
        for arguments in ({"note": "valid note", "workspace": "other"},
                          {"note": "x" * (bridge.MAX_NOTE_CHARS + 1)}):
            backend = WriteBackend()
            response = bridge.handle_message({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
                                              "params": {"name": "memory_write", "arguments": arguments}},
                                             backend, write_mode=True)
            self.assertTrue(response["result"]["isError"])
            self.assertEqual(backend.calls, [])

    def test_write_http_route_requires_auth_for_initialize_and_listing(self):
        token = "t" * 48
        server = bridge.McpServer(("127.0.0.1", 0), Backend(), token)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}/mcp/write"
            for method, params in (("initialize", {"protocolVersion": "2025-11-25"}),
                                   ("tools/list", {}),
                                   ("tools/call", {"name": "memory_write", "arguments": {"note": "no auth"}})):
                request = Request(origin, data=json.dumps({"jsonrpc": "2.0", "id": 1,
                                   "method": method, "params": params}).encode(),
                                  headers={"Content-Type": "application/json",
                                           "Accept": "application/json, text/event-stream"})
                with self.assertRaises(HTTPError) as error:
                    urlopen(request, timeout=2)
                self.assertEqual(error.exception.code, 401)
            malformed = Request(
                origin,
                data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                 "params": {"name": "memory_write",
                                            "arguments": {"note": "invalid key"}}}).encode(),
                headers={"X-API-Key": "t" * 47 + "\xe9",
                         "Content-Type": "application/json",
                         "Accept": "application/json, text/event-stream"},
            )
            with self.assertRaises(HTTPError) as error:
                urlopen(malformed, timeout=2)
            self.assertEqual(error.exception.code, 401)
            self.assertEqual(server.backend.calls, [])
            request = Request(origin, data=json.dumps({"jsonrpc": "2.0", "id": 2,
                               "method": "tools/list", "params": {}}).encode(),
                              headers={"X-API-Key": token,
                                       "Content-Type": "application/json",
                                       "Accept": "application/json, text/event-stream"})
            with urlopen(request, timeout=2) as response:
                tools = json.loads(response.read())["result"]["tools"]
            self.assertEqual([tool["name"] for tool in tools], ["memory_write"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_writer_stays_disabled_without_a_valid_secret(self):
        self.assertIsNone(bridge._configured_write_token_from_file(None))
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing-token"
            with self.assertRaises(ValueError):
                bridge._configured_write_token_from_file(str(missing))
        token = "t" * 48
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "token"
            secret.write_text(token + "\n", encoding="ascii")
            secret.chmod(0o400)
            self.assertEqual(bridge._configured_write_token_from_file(str(secret)), token)
            secret.chmod(0o600)
            secret.write_text("short\n", encoding="ascii")
            secret.chmod(0o400)
            with self.assertRaises(ValueError):
                bridge._configured_write_token_from_file(str(secret))
            secret.chmod(0o600)
            secret.write_text(token, encoding="ascii")
            secret.chmod(0o444)
            with self.assertRaises(ValueError):
                bridge._configured_write_token_from_file(str(secret))
            secret.chmod(0o000)
            with self.assertRaises(ValueError):
                bridge._configured_write_token_from_file(str(secret))
            secret.chmod(0o400)
            link = Path(directory) / "linked-token"
            link.symlink_to(secret)
            with self.assertRaises(ValueError):
                bridge._configured_write_token_from_file(str(link))
        server = bridge.McpServer(("127.0.0.1", 0), Backend(), None)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            request = Request(f"http://127.0.0.1:{server.server_port}/mcp/write",
                              data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                              headers={"Content-Type": "application/json",
                                       "Accept": "application/json, text/event-stream"})
            with self.assertRaises(HTTPError) as error:
                urlopen(request, timeout=2)
            self.assertEqual(error.exception.code, 503)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_initialize_negotiates_a_supported_streamable_http_version(self):
        response = bridge.handle_message(
            {
                "jsonrpc": "2.0",
                "id": "init",
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
            },
            Backend(),
        )
        self.assertEqual(response["result"]["protocolVersion"], "2025-11-25")
        self.assertIn("tools", response["result"]["capabilities"])

    def test_existing_tunnel_kit_mcp_client_discovers_and_calls_the_http_bridge(self):
        backend = Backend()
        server = bridge.McpServer(("127.0.0.1", 0), backend)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            client = compose_control.Mcp(compose_control.Http(origin), "/mcp")
            tools = client.tools()
            self.assertEqual(
                [tool["name"] for tool in tools],
                ["memory_status", "memory_recall", "memory_search"],
            )
            result = client.call(
                "tools/call",
                {"name": "memory_search", "arguments": {"query": "runtime"}},
            )
            self.assertFalse(result["isError"])
            self.assertEqual(
                backend.calls[-1],
                ("POST", "/v1/search", {
                    "profile": "personal",
                    "workspace": "dakota-codex-only",
                    "query": "runtime",
                    "include_archived": False,
                }),
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_backend_and_listener_origins_cannot_be_public(self):
        with self.assertRaises(ValueError):
            bridge.MemorydBackend("http://memory.example:8787")
        with self.assertRaises(ValueError):
            bridge._private_bind_address("8.8.8.8:8090")
        self.assertEqual(bridge._private_bind_address("172.30.86.1:8090"), ("172.30.86.1", 8090))


if __name__ == "__main__":
    unittest.main()
