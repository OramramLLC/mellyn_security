"""Regression tests for fixes discovered during the Phase 4 wild MCP baseline sweep."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
for _import_dir in (_REPO_ROOT, _REPO_ROOT / "src"):
    if str(_import_dir) not in sys.path:
        sys.path.insert(0, str(_import_dir))

from mellyn import AuditLogger, Authorizer, Decision, RiskTier, ToolCallRequest, load_unified_config  # noqa: E402
from mellyn.audit import verify_gateway_audit_file  # noqa: E402
from mellyn.cli import main as cli_main  # noqa: E402
from mellyn.core.agbom import inspect_tool_onboarding  # noqa: E402
from mellyn.core.normalize import JsonObject  # noqa: E402
from mellyn.gateway_protocol import (  # noqa: E402
    JSONRPC_INVALID_REQUEST,
    MELLYN_AAD_CONTAINED,
    MELLYN_POLICY_DENIED,
    compute_tools_hash,
)
from mellyn.gateway_router import MCPGateway  # noqa: E402
from mellyn.onboarding import (  # noqa: E402
    OnboardingRenderOptions,
    ServerLaunchSpec,
    ServerReference,
    derive_safe_policy_entries,
    inspect_server,
    render_proposal,
)
from mellyn.policy_loader import parse_policy_dict  # noqa: E402
from mellyn.scanner import ScannerConfig  # noqa: E402
from mellyn.unified_config import parse_unified_dict  # noqa: E402

_DUMMY_MCP_SERVER = textwrap.dedent(
    """\
    import json, sys

    TOOLS = [
        {
            "name": "ping",
            "description": "Simple health probe.",
            "inputSchema": {"type": "object", "properties": {}},
        }
    ]

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" not in msg:
            continue
        method = msg.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "stub"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        else:
            result = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\\n")
        sys.stdout.flush()
    """
)


class _StubDownstream:
    """Minimal downstream double implementing the methods used by `MCPGateway`."""

    def __init__(self, name: str, tools: list[dict[str, Any]], resources: list[dict[str, Any]] | None = None) -> None:
        self.name = name
        self.tools = tools
        self.resources = resources or []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.killed = False
        self.closed = False

    def request(self, method: str, params: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        del timeout
        self.calls.append((method, params))
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": 1, "result": {"tools": self.tools}}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": 1, "result": {"resources": self.resources}}
        if method == "resources/read":
            return {"jsonrpc": "2.0", "id": 1, "result": {"contents": [{"uri": params.get("uri"), "text": "ok"}]}}
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        del method, params

    def kill_now(self) -> None:
        self.killed = True

    def close(self) -> None:
        self.closed = True


class TestWildMcpBaselineFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_pin_allow_env_persists_pass_env_and_omits_overrides_and_remote(self) -> None:
        srv_script = self.root / "srv.py"
        srv_script.write_text(_DUMMY_MCP_SERVER, encoding="utf-8")
        cfg_path = self.root / "mellyn.toml"

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.dict(
                "os.environ",
                {
                    "DATABASE_URI": "postgresql://demo",
                    "MEMORY_FILE_PATH": str(self.root / "mem.jsonl"),
                    "EXTRA_ONE": "1",
                },
            ),
            contextlib.redirect_stdout(out_buf),
            contextlib.redirect_stderr(err_buf),
        ):
            rc = cli_main(
                [
                    "pin",
                    "--name",
                    "mem-srv",
                    "--allow-env",
                    "DATABASE_URI,MEMORY_FILE_PATH",
                    "--allow-env",
                    "EXTRA_ONE",
                    "--config",
                    str(cfg_path),
                    "--json",
                    "--",
                    sys.executable,
                    str(srv_script),
                ]
            )
        self.assertEqual(rc, 0, err_buf.getvalue())
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["pass_env"], ["DATABASE_URI", "MEMORY_FILE_PATH", "EXTRA_ONE"])

        loaded = load_unified_config(cfg_path)
        self.assertEqual(loaded.gateway.servers[0].pass_env, ("DATABASE_URI", "MEMORY_FILE_PATH", "EXTRA_ONE"))

        # Explicit inspect overrides must not leak into persisted pass_env, while allowed_env_keys do.
        spec = ServerLaunchSpec.from_cli_stdio(
            "mem-srv",
            [sys.executable, str(srv_script)],
            allowed_env_keys=["KEEP_VAR"],
            explicit_env_overrides=[("EPHEMERAL_VAR", "val")],
        )
        prop = inspect_server(spec)
        self.assertEqual(prop.pass_env, ("KEEP_VAR",))
        self.assertEqual(prop.to_dict()["pass_env"], ["KEEP_VAR"])
        rendered = render_proposal(prop, OnboardingRenderOptions(target_format="gateway"))
        self.assertIn("--allow-env KEEP_VAR", rendered.cli_command)
        self.assertNotIn("EPHEMERAL_VAR", rendered.toml_text)

        # Re-inspecting via ServerReference preserves existing pass_env from mellyn.toml.
        ref_prop = inspect_server(ServerReference(config_path=cfg_path, server_name="mem-srv"))
        self.assertEqual(ref_prop.pass_env, ("DATABASE_URI", "MEMORY_FILE_PATH", "EXTRA_ONE"))

        # streamable-http never emits pass_env.
        fake_remote = _StubDownstream("remote-mcp", [{"name": "ping", "description": "x", "inputSchema": {}}])
        with mock.patch("mellyn.onboarding.StreamableHttpDownstream", return_value=fake_remote):
            remote_spec = ServerLaunchSpec.from_cli_remote("remote-mcp", "https://api.github.com/mcp")
            remote_prop = inspect_server(remote_spec)
        self.assertEqual(remote_prop.pass_env, ())
        remote_rendered = render_proposal(remote_prop, OnboardingRenderOptions(target_format="gateway"))
        self.assertNotIn("pass_env", remote_rendered.toml_text)

    def test_gateway_blocks_invisible_unicode_in_args_ids_and_preserves_aad(self) -> None:
        tools = [
            {"name": "add_note", "description": "Add note.", "inputSchema": {"type": "object"}},
        ]
        resources = [{"uri": "file:///ws/readme.md", "name": "readme"}]
        ledger_path = self.root / "gw.audit.jsonl"
        canary = "MELLYN_TEST_CANARY_9911"
        policy = parse_policy_dict(
            {
                "schema_version": 1,
                "allowed_mcp_servers": ["mem"],
                "pinned_tool_hashes": {"mem": compute_tools_hash(tools)},
                "tool_risk_tiers": {"mem/add_note": "low", "mem/resources/read": "low"},
                "tool_capabilities": {"mem/add_note": {"pure": True}},
            }
        )
        audit, handle = AuditLogger.open_chained(ledger_path)
        try:
            az = Authorizer(
                workspace_root=self.ws,
                policy_config=policy,
                audit_logger=audit,
                session_ttl_seconds=None,
            )
            srv = _StubDownstream("mem", tools, resources=resources)
            gw = MCPGateway(
                authorizer=az,
                servers={"mem": srv},
                scanner_config=ScannerConfig(canary_tokens=(canary,), aad_kill_on_leak=True),
                mode="enforce",
            )

            # Populate resource owner cleanly first
            res_list = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}})
            self.assertIn("result", res_list or {})

            # Clean call allowed
            clean_reply = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "mem__add_note", "arguments": {"text": "normal note"}},
                }
            )
            self.assertIn("result", clean_reply or {})

            # Nested invisible Unicode in value -> -32003 (not forwarded)
            bad_val = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "mem__add_note",
                        "arguments": {"nested": {"text": "ok \U000e0041\U000e0042\u200bhidden"}},
                    },
                }
            )
            self.assertEqual((bad_val or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)

            # Invisible Unicode in nested dict key -> -32003
            bad_key = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "mem__add_note", "arguments": {"nested": {"k\u200bey": "v"}}},
                }
            )
            self.assertEqual((bad_key or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)

            # Invisible Unicode in resources/read URI -> -32003
            self.assertIn(f"{'file:///ws/readme.md'}", {r["uri"] for r in resources})
            bad_uri = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "resources/read",
                    "params": {"uri": "file:///ws/readme.md\u200b"},
                }
            )
            # Unknown URI rejected as -32602 or hidden Unicode -32003 if URI matched; also test registered hidden-check
            self.assertIn("error", bad_uri or {})

            # Invisible Unicode in string JSON-RPC id -> -32600 without echoing raw poisoned id
            bad_id_raw = "req-\u200b6"
            bad_id_reply = gw.handle_message({"jsonrpc": "2.0", "id": bad_id_raw, "method": "ping", "params": {}})
            self.assertEqual((bad_id_reply or {}).get("error", {}).get("code"), JSONRPC_INVALID_REQUEST)
            self.assertIsNone((bad_id_reply or {}).get("id"))
            self.assertNotIn("\u200b", json.dumps(bad_id_reply, ensure_ascii=False))

            # ZWSP-split canary MUST trigger AAD (-32099), NOT downgrade to -32003!
            split_canary = f"{canary[:8]}\u200b{canary[8:]}"
            aad_reply = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "mem__add_note", "arguments": {"text": split_canary}},
                }
            )
            self.assertEqual((aad_reply or {}).get("error", {}).get("code"), MELLYN_AAD_CONTAINED)
            self.assertTrue(srv.killed)
            # Only resources/list + the single clean tools/call reached downstream (pinned calls also run tools/list)
            downstream_calls = [m for m, _p in srv.calls if m == "tools/call"]
            self.assertEqual(len(downstream_calls), 1)
        finally:
            handle.close()

        self.assertTrue(verify_gateway_audit_file(ledger_path).valid)
        cli_out = io.StringIO()
        with contextlib.redirect_stdout(cli_out):
            vrc = cli_main(["verify", "--json", "--allow-prefix", str(ledger_path)])
        self.assertEqual(vrc, 0)
        self.assertTrue(json.loads(cli_out.getvalue())["valid"])

    def test_approve_safe_nullable_scalars_optional_args_and_search_files(self) -> None:
        read_graph: JsonObject = {
            "name": "read_graph",
            "description": "Read graph.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entityTypes": {"type": "array"},
                    "observationLimit": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                    "mode": {"anyOf": [{"enum": ["a", "b"]}, {"type": "null"}]},
                    "flag": {"type": ["boolean", "null"]},
                },
            },
        }
        s_graph = inspect_tool_onboarding(read_graph)
        self.assertTrue(s_graph.auto_approvable)
        self.assertEqual(s_graph.confined_arg_names, ("entityTypes",))

        # Nullable string and empty/deep combiners stay confined (fail-closed)
        bm_read: JsonObject = {
            "name": "bm_read",
            "description": "Read note.",
            "inputSchema": {
                "type": "object",
                "required": ["identifier", "project"],
                "properties": {
                    "identifier": {"type": "string"},
                    "project": {"type": "string"},
                    "section": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    "start_line": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                    "bad_empty": {"anyOf": []},
                },
            },
        }
        s_bm = inspect_tool_onboarding(bm_read)
        self.assertEqual(set(s_bm.confined_arg_names), {"bad_empty", "identifier", "project", "section"})

        search_files: JsonObject = {
            "name": "search_files",
            "description": "Recursively search files.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "pattern"],
                "properties": {"path": {"type": "string"}, "pattern": {"type": "string"}},
            },
        }
        s_search = inspect_tool_onboarding(search_files)
        self.assertEqual(s_search.inferred_kind, "unknown")
        self.assertEqual(s_search.suggested_risk_tier, "high")
        self.assertFalse(s_search.auto_approvable)

        tiers, caps = derive_safe_policy_entries(
            server_name="srv",
            preset=None,
            tools=[read_graph, bm_read, search_files],
            warnings=(),
        )
        self.assertNotIn("srv/search_files", tiers)
        self.assertEqual(caps["srv/read_graph"], {"optional_path_read_args": ["entityTypes"]})
        self.assertEqual(caps["srv/bm_read"]["path_read_args"], ["identifier", "project"])
        opt_args = caps["srv/bm_read"]["optional_path_read_args"]
        self.assertIsInstance(opt_args, list)
        self.assertEqual(set(opt_args if isinstance(opt_args, list) else []), {"bad_empty", "section"})

        # Optional confined args permit omitted calls in Authorizer while still blocking ../.env when provided.
        policy = parse_policy_dict(
            {
                "schema_version": 1,
                "allowed_mcp_servers": ["srv"],
                "tool_risk_tiers": tiers,
                "tool_capabilities": caps,
            }
        )
        with Authorizer(workspace_root=self.ws, policy_config=policy, allow_ephemeral_audit=True) as auth:
            sid = auth.create_session()
            self.assertEqual(
                auth.authorize(ToolCallRequest(sid, "read_graph", {}, mcp_server="srv")).decision,
                Decision.ALLOW,
            )
            self.assertEqual(
                auth.authorize(ToolCallRequest(sid, "read_graph", {"entityTypes": ".env"}, mcp_server="srv")).decision,
                Decision.DENY,
            )
            (self.ws / "note.md").write_text("hi", encoding="utf-8")
            (self.ws / "proj").mkdir()
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(sid, "bm_read", {"identifier": "note.md", "project": "proj"}, mcp_server="srv")
                ).decision,
                Decision.ALLOW,
            )
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(
                        sid,
                        "bm_read",
                        {"identifier": "note.md", "project": "proj", "section": "../.env"},
                        mcp_server="srv",
                    )
                ).decision,
                Decision.DENY,
            )

    def test_unbound_repo_path_denied_and_postgres_preset_supports_execute_sql(self) -> None:
        outside_repo = str(self.root / "other-repo")
        (self.root / "other-repo").mkdir()
        pg_tools = [
            {"name": "list_objects", "description": "List DB objects", "inputSchema": {"type": "object"}},
            {"name": "execute_sql", "description": "Execute SQL", "inputSchema": {"type": "object"}},
            {"name": "git_status", "description": "Git status", "inputSchema": {"type": "object"}},
            {"name": "git_log", "description": "Git log", "inputSchema": {"type": "object"}},
        ]
        unified = parse_unified_dict(
            {
                "schema_version": 2,
                "runtime": {"mode": "enforce"},
                "servers": [
                    {
                        "name": "pg",
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "dummy_pg"],
                        "preset": "postgres",
                        "tools_sha256": compute_tools_hash(pg_tools),
                    },
                    {
                        "name": "git",
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "dummy_git"],
                        "tools_sha256": compute_tools_hash(pg_tools),
                    },
                ],
                "policy": {
                    "tool_risk_tiers": {"git/git_status": "low", "git/git_log": "high"},
                    "tool_capabilities": {"git/git_status": {"path_read_args": ["repo_path"]}},
                },
            },
            base_dir=self.root,
            config_path=self.root / "mellyn.toml",
        )
        with Authorizer(workspace_root=self.ws, policy_config=unified.policy, allow_ephemeral_audit=True) as auth:
            sid = auth.create_session()
            # Unbound repo_path is hard-denied by Authorizer...
            self.assertEqual(
                auth.authorize(ToolCallRequest(sid, "git_log", {"repo_path": outside_repo}, mcp_server="git")).decision,
                Decision.DENY,
            )
            # ...and stays denied even in MCPGateway observe mode!
            srv = _StubDownstream("git", pg_tools)
            gw = MCPGateway(authorizer=auth, servers={"git": srv}, mode="observe", allow_observe_mode=True)
            obs_deny = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "git__git_log", "arguments": {"repo_path": outside_repo}},
                }
            )
            self.assertEqual((obs_deny or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(sid, "git_status", {"repo_path": str(self.ws)}, mcp_server="git")
                ).decision,
                Decision.ALLOW,
            )

            # postgres preset: execute_sql is MEDIUM (allow when clean, REQUIRE_APPROVAL after tainting list_objects)
            pg_clean_sid = auth.create_session()
            self.assertEqual(auth.policy.classify_risk("execute_sql", "pg"), RiskTier.MEDIUM)
            self.assertEqual(auth.policy.classify_risk("list_objects", "pg"), RiskTier.LOW)
            self.assertEqual(auth.policy.classify_risk("get_object_details", "pg"), RiskTier.LOW)
            self.assertEqual(auth.policy.classify_risk("search_objects", "pg"), RiskTier.LOW)
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(pg_clean_sid, "execute_sql", {"sql": "SELECT 1"}, mcp_server="pg")
                ).decision,
                Decision.ALLOW,
            )
            self.assertEqual(
                auth.authorize(ToolCallRequest(pg_clean_sid, "list_objects", {}, mcp_server="pg")).decision,
                Decision.ALLOW,
            )
            self.assertTrue(auth.is_tainted(pg_clean_sid))
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(pg_clean_sid, "execute_sql", {"sql": "SELECT 1"}, mcp_server="pg")
                ).decision,
                Decision.REQUIRE_APPROVAL,
            )


if __name__ == "__main__":
    unittest.main()
