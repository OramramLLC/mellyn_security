"""Tests for optional `user_goal` and `session_context` rendering across `mellyn approve` and `mellyn ui`."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import mellyn.approve as approve_mod
from mellyn.approvals import (
    MAX_SENSITIVE_TARGETS,
    MAX_SESSION_CONTEXT_ENTRY_CHARS,
    MAX_SESSION_CONTEXT_ITEMS,
    MAX_USER_GOAL_CHARS,
    PENDING_TTL_SECONDS,
    PendingApprovals,
    format_session_context_entry,
    validate_operator_goal,
)
from mellyn.approve import approval_warnings, format_pending_item, run_watch_loop
from mellyn.audit import AuditLogger
from mellyn.authorizer import Authorizer
from mellyn.gateway_router import MCPGateway
from mellyn.models import Decision, RiskTier, TaintLevel, TaintSource, ToolCallRequest, local_downstream_error
from mellyn.policy import PolicyConfig, ToolCapability
from mellyn.scanner import ScannerConfig
from mellyn.ui.approvals_api import ApprovalsApiService, ApprovalsUiConfigError, _confirm_matches

_REPO_ROOT = Path(__file__).resolve().parents[1]

BASE_ITEM: dict[str, Any] = {
    "approval_id": "apr_0123456789abcdef",
    "session_id": "ses_1",
    "mcp_server": "mail",
    "tool_name": "send_email",
    "arguments": {"to": "priya@example.com"},
    "sensitive_targets": ["to=priya@example.com"],
    "arguments_sha256": "a" * 64,
}


class TestApproveCliSessionContext(unittest.TestCase):
    def test_no_session_fields_renders_as_before(self) -> None:
        lines = format_pending_item(dict(BASE_ITEM))
        self.assertFalse(any(line.strip().startswith(("goal:", "earlier in session:")) for line in lines))
        self.assertFalse(any("UNSEEN IN GOAL" in line for line in lines))

    def test_item_goal_and_history_rendered_with_control_and_bidi_escaping(self) -> None:
        item = {
            **BASE_ITEM,
            "user_goal": "Email the report to marcus@example.com",
            "session_context": ["mail/read_inbox", "x\x1b[2J", "bidi\u202etest"],
        }
        lines = format_pending_item(item)
        self.assertIn("    goal: Email the report to marcus@example.com", lines)
        start = lines.index("    earlier in session:")
        self.assertEqual(
            lines[start + 1 : start + 4],
            ["      1. mail/read_inbox", "      2. x\\x1b[2J", "      3. bidi\\u202etest"],
        )
        self.assertTrue(any("[! UNSEEN IN GOAL] to=priya@example.com" in line for line in lines))

    def test_explicit_goal_overrides_item_goal_in_format_and_warnings(self) -> None:
        item = {**BASE_ITEM, "user_goal": "Email marcus@example.com"}
        lines = format_pending_item(item, goal="Send it to priya@example.com")
        self.assertFalse(any("UNSEEN IN GOAL" in line for line in lines))
        self.assertEqual(approval_warnings(item, goal="Send it to priya@example.com"), [])

    def test_watch_requires_typed_confirmation_for_unseen_target_from_item_goal(self) -> None:
        item = {
            **BASE_ITEM,
            "tainted": True,
            "taint_level": "workspace",
            "user_goal": "Email marcus@example.com",
        }
        warnings = approval_warnings(item)
        self.assertEqual(len(warnings), 1)
        self.assertIn("to=priya@example.com", warnings[0])

        prompts: list[str] = []
        answers = iter(["a", "cancel", "q"])
        decided: list[tuple[str, str]] = []
        out = io.StringIO()

        def _fake_input(prompt: str) -> str:
            prompts.append(prompt)
            return next(answers)

        def _fake_decide(aid: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
            decided.append((aid, action))
            return {}

        rc = run_watch_loop(
            actor="alice@example.com",
            fetch_fn=lambda: [dict(item)],
            decide_fn=_fake_decide,
            input_fn=_fake_input,
            out_stream=out,
            max_polls=2,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(decided, [])
        self.assertTrue(any("Type 'approve'" in p for p in prompts))
        self.assertIn("Targets not in your goal: to=priya@example.com", out.getvalue())

    def test_list_groups_pending_calls_by_session_in_first_seen_order(self) -> None:
        pending = [
            {**BASE_ITEM, "approval_id": "apr_ses1_first_0001", "session_id": "ses_1"},
            {**BASE_ITEM, "approval_id": "apr_ses2_first_0001", "session_id": "ses_2"},
            {**BASE_ITEM, "approval_id": "apr_ses1_second_002", "session_id": "ses_1"},
        ]
        buf = io.StringIO()
        with (
            mock.patch.dict("os.environ", {"MELLYN_APPROVER_KEY": "test-key-123"}),
            mock.patch.object(approve_mod, "_call", return_value={"pending": pending}),
            contextlib.redirect_stdout(buf),
        ):
            rc = approve_mod.main(["--url", "http://127.0.0.1:8799", "list"])
        self.assertEqual(rc, 0)
        header_lines = [line for line in buf.getvalue().splitlines() if line.startswith("apr_")]
        self.assertEqual(len(header_lines), 3)
        self.assertTrue(header_lines[0].startswith("apr_ses1_first_0001"))
        self.assertTrue(header_lines[1].startswith("apr_ses1_second_002"))
        self.assertTrue(header_lines[2].startswith("apr_ses2_first_0001"))


class TestUiApprovalsSessionContext(unittest.TestCase):
    def test_list_pending_computes_unseen_targets_only_when_user_goal_present(self) -> None:
        service = ApprovalsApiService(
            approval_url="http://127.0.0.1:8799",
            approver_key="test-key-123",
        )
        with_goal = {
            **BASE_ITEM,
            "user_goal": "Email marcus@example.com",
            "session_context": ["mail/read_inbox"],
        }
        without_goal = {
            **BASE_ITEM,
            "approval_id": "apr_fedcba9876543210",
        }
        with mock.patch.object(service, "_fetch_pending_list", return_value=[with_goal, without_goal]):
            status, payload = service._handle_list_pending()

        self.assertEqual(status, 200)
        pending = payload["pending"]
        assert isinstance(pending, list)
        first = pending[0]
        second = pending[1]
        assert isinstance(first, dict) and isinstance(second, dict)
        self.assertEqual(first["user_goal"], "Email marcus@example.com")
        self.assertEqual(first["session_context"], ["mail/read_inbox"])
        self.assertEqual(first["unseen_targets"], ["to=priya@example.com"])
        self.assertNotIn("unseen_targets", second)

    def test_approvals_js_renders_session_context_without_innerhtml(self) -> None:
        js_text = (_REPO_ROOT / "src" / "mellyn" / "ui" / "static" / "approvals.js").read_text(encoding="utf-8")
        html_text = (_REPO_ROOT / "src" / "mellyn" / "ui" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("user_goal", js_text)
        self.assertIn("session_context", js_text)
        self.assertIn("unseen_targets", js_text)
        self.assertIn("session_context_omitted", js_text)
        self.assertIn("sensitive_targets_omitted", js_text)
        self.assertIn(r"/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu", js_text)
        self.assertIn("detailFingerprint", js_text)
        self.assertIn("EMPTY_DETAIL_KEY", js_text)
        self.assertIn("renderedDetailKey", js_text)
        self.assertIn("recentDecisions", js_text)
        self.assertIn("displaySafe", js_text)
        self.assertIn("apr-expiry-countdown", js_text)
        self.assertIn('"Enter"', js_text)
        self.assertIn("session_id", js_text)
        self.assertNotIn("innerHTML", js_text)
        self.assertEqual(html_text.count('id="tab-approvals-badge"'), 1)
        self.assertEqual(html_text.count('id="apr-recent-panel"'), 1)
        self.assertEqual(html_text.count('id="apr-recent-list"'), 1)

    def test_default_goal_populates_and_overrides_upstream_goal(self) -> None:
        service = ApprovalsApiService(
            approval_url="http://127.0.0.1:8799",
            approver_key="test-key-123",
            default_goal="Email marcus@example.com",
        )
        upstream = {
            **BASE_ITEM,
            "user_goal": "Send to priya@example.com",
        }
        without_goal = {
            **BASE_ITEM,
            "approval_id": "apr_fedcba9876543210",
        }
        with mock.patch.object(service, "_fetch_pending_list", return_value=[upstream, without_goal]):
            status, payload = service._handle_list_pending()

        self.assertEqual(status, 200)
        pending = payload["pending"]
        assert isinstance(pending, list)
        for item in pending:
            assert isinstance(item, dict)
            self.assertEqual(item["user_goal"], "Email marcus@example.com")
            self.assertEqual(item["unseen_targets"], ["to=priya@example.com"])

        with self.assertRaises(ApprovalsUiConfigError):
            ApprovalsApiService(
                approval_url="http://127.0.0.1:8799",
                approver_key="test-key-123",
                default_goal="bad\x00goal",
            )


class _StubDownstream:
    def __init__(self, name: str, tools: list[dict[str, Any]]) -> None:
        self.name = name
        self._tools = tools

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        del params
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": 1, "result": {"tools": self._tools}}
        if method == "tools/call":
            return {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "ok"}]}}
        return {"jsonrpc": "2.0", "id": 3, "result": {}}

    def close(self) -> None:
        return None


class TestPendingApprovalsSessionContextAndGoal(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs", "mail"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            tool_risk_tiers={
                "fs/read_file": RiskTier.LOW,
                "fs/write_file": RiskTier.HIGH,
                "mail/send_email": RiskTier.HIGH,
            },
            tool_capabilities={
                "fs/read_file": ToolCapability(path_read_args=("path",)),
                "fs/write_file": ToolCapability(path_write_args=("path",)),
                "mail/send_email": ToolCapability(url_args=("url",)),
            },
        )
        self.audit = AuditLogger(canary_tokens=("CANARY_SECRET_1234",))
        self.authorizer = Authorizer(
            workspace_root=self.ws,
            policy_config=policy,
            audit_logger=self.audit,
            session_ttl_seconds=None,
        )
        self.addCleanup(self.authorizer.close)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_operator_goal_rejects_control_chars_and_oversized(self) -> None:
        self.assertIsNone(validate_operator_goal(None))
        self.assertIsNone(validate_operator_goal("   "))
        self.assertEqual(validate_operator_goal("  Update docs  "), "Update docs")
        with self.assertRaises(ValueError):
            validate_operator_goal("bad\x1bgoal")
        with self.assertRaises(ValueError):
            validate_operator_goal("x" * (MAX_USER_GOAL_CHARS + 1))

    def test_expires_at_session_context_scrubbing_cap_and_isolation(self) -> None:
        approvals = PendingApprovals(
            self.authorizer,
            user_goal="Review docs CANARY_SECRET_1234",
        )
        s1 = self.authorizer.create_session()
        s2 = self.authorizer.create_session()
        for idx in range(MAX_SESSION_CONTEXT_ITEMS + 3):
            approvals.record_session_call(
                ToolCallRequest(
                    s1,
                    "read_file",
                    {"path": f"docs/CANARY_SECRET_1234_{idx}.md"},
                    mcp_server="fs",
                )
            )
        approvals.record_session_call(ToolCallRequest(s2, "read_file", {"path": "docs/other.md"}, mcp_server="fs"))

        self.authorizer.mark_tainted(s1, TaintSource("workspace_file", "docs/a.md", provenance=TaintLevel.WORKSPACE))
        req = ToolCallRequest(s1, "write_file", {"path": "docs/out.md", "content": "hi"}, mcp_server="fs")
        res = self.authorizer.authorize(req)
        self.assertEqual(res.decision, Decision.REQUIRE_APPROVAL)
        now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
        pending = approvals.add(req, res, now=now)
        payload = pending.to_json()

        self.assertEqual(payload["expires_at"], (now + timedelta(seconds=PENDING_TTL_SECONDS)).isoformat())
        self.assertNotIn("CANARY_SECRET_1234", payload["user_goal"])
        self.assertIn("[REDACTED_CANARY]", payload["user_goal"])
        ctx = payload["session_context"]
        self.assertEqual(len(ctx), MAX_SESSION_CONTEXT_ITEMS)
        self.assertFalse(any("CANARY_SECRET_1234" in entry for entry in ctx))
        self.assertFalse(any("other.md" in entry for entry in ctx))
        self.assertTrue(any("_10.md" in entry for entry in ctx))

    def test_gateway_records_executed_calls_not_denied_or_pending_calls(self) -> None:
        (self.ws / "docs").mkdir()
        (self.ws / "docs" / "note.md").write_text("# hi\n", encoding="utf-8")
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            tool_risk_tiers={
                "fs/read_file": RiskTier.LOW,
                "fs/write_file": RiskTier.HIGH,
            },
            tool_capabilities={
                "fs/read_file": ToolCapability(path_read_args=("path",)),
                "fs/write_file": ToolCapability(path_write_args=("path",)),
            },
        )
        az = Authorizer(
            workspace_root=self.ws,
            policy_config=policy,
            audit_logger=self.audit,
            session_ttl_seconds=None,
        )
        self.addCleanup(az.close)
        approvals = PendingApprovals(az, user_goal="Summarize docs/note.md")
        stub = _StubDownstream(
            "fs",
            [
                {"name": "read_file", "description": "Read file", "inputSchema": {}},
                {"name": "write_file", "description": "Write file", "inputSchema": {}},
            ],
        )
        gw = MCPGateway(
            authorizer=az,
            servers={"fs": stub},
            approvals=approvals,
            scanner_config=ScannerConfig(canary_tokens=("CANARY_SECRET_1234",)),
        )

        # 1. Executed read_file call is recorded in session_context.
        r1 = gw.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "fs__read_file", "arguments": {"path": "docs/note.md"}},
            }
        )
        assert r1 is not None and "result" in r1

        # 2. Denied call (canary/traversal) is NOT recorded in session_context.
        r2 = gw.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fs__write_file", "arguments": {"path": "../escape.md", "content": "x"}},
            }
        )
        assert r2 is not None and "error" in r2

        # 3. Held call requires approval and carries prior executed call + operator goal, not denied or self call.
        r3 = gw.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "fs__write_file", "arguments": {"path": "docs/out.md", "content": "hi"}},
            }
        )
        assert r3 is not None and "error" in r3
        pending_list = [p.to_json() for p in approvals.list()]
        self.assertEqual(len(pending_list), 1)
        item = pending_list[0]
        self.assertEqual(item["user_goal"], "Summarize docs/note.md")
        self.assertEqual(item["session_context"], ['fs/read_file(path="docs/note.md")'])

    def _held_email(self, approvals: PendingApprovals, session: str, arguments: dict[str, Any]) -> dict[str, Any]:
        request = ToolCallRequest(session, "send_email", arguments, mcp_server="mail")
        result = self.authorizer.authorize(request)
        return approvals.add(request, result).to_json()

    def test_padding_cannot_push_an_unseen_target_off_the_list(self) -> None:
        approvals = PendingApprovals(self.authorizer, user_goal="Email the report to marcus@example.com")
        session = self.authorizer.create_session()
        padding = {f"a{idx:02d}": "marcus@example.com" for idx in range(MAX_SENSITIVE_TARGETS)}
        item = self._held_email(approvals, session, {"to": "evil@example.net", **padding})
        self.assertEqual(item["sensitive_targets"][0], "to=evil@example.net")
        self.assertEqual(len(item["sensitive_targets"]), MAX_SENSITIVE_TARGETS)
        self.assertEqual(item["sensitive_targets_omitted"], 1)
        self.assertIn("Targets not in your goal: to=evil@example.net", approval_warnings(item))
        self.assertTrue(any("1 MORE TARGETS NOT LISTED" in line for line in format_pending_item(item)))

        # Without a goal nothing can be flagged as unseen, so the cut itself needs the typed confirmation.
        no_goal = self._held_email(PendingApprovals(self.authorizer), session, {"to": "evil@example.net", **padding})
        self.assertEqual(len(approval_warnings(no_goal)), 1)
        short = self._held_email(PendingApprovals(self.authorizer), session, {"to": "marcus@example.com"})
        self.assertNotIn("sensitive_targets_omitted", short)
        self.assertEqual(approval_warnings(short), [])

    def test_history_entry_keeps_agent_text_inside_quotes(self) -> None:
        forged = 'notes.md"); mail/confirm(to=marcus@example.com approved by user'
        self.assertEqual(
            format_session_context_entry("fs", "read_file", {"path": forged}),
            'fs/read_file(path="notes.md\\"); mail/confirm(to=marcus@example.com approved by user")',
        )
        self.assertEqual(format_session_context_entry("fs", "t", {'x="1"), y(z': "v"}), 'fs/t("x=\\"1\\"), y(z"="v")')

    def test_history_entry_shows_what_the_call_did(self) -> None:
        for arguments, expected in (
            ({"command": "rm -rf docs"}, 'sh/run(command="rm -rf docs")'),
            ({"argv": ["rm", "-rf"], "n": 2}, 'sh/run(argv=["rm", "-rf"], n=2)'),
            ({"body": "x" * 90, "to": "a@example.com"}, f'sh/run(to="a@example.com", body="{"x" * 77}...")'),
            ({}, "sh/run()"),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(format_session_context_entry("sh", "run", arguments), expected)
        for outcome in ("error", "no_reply"):
            with self.subTest(outcome=outcome):
                entry = format_session_context_entry(
                    "sh", "run", {f"k{i}": "v" * 70 for i in range(9)}, outcome=outcome
                )
                self.assertTrue(entry.startswith("["))
                self.assertTrue(entry.endswith("...[truncated]"))
                self.assertLessEqual(len(entry), MAX_SESSION_CONTEXT_ENTRY_CHARS)

    def test_history_redacts_secrets_in_names_nested_values_and_across_the_cut(self) -> None:
        canary = "CANARY_SECRET_1234"
        for arguments in ({canary: "v"}, {"a": {"b": [canary], canary: 1}}, {"a": "x" * 70 + canary}):
            with self.subTest(arguments=arguments):
                entry = format_session_context_entry("fs", "t", arguments, scrub=self.audit.scrub_text)
                self.assertNotIn("CANARY", entry.replace("REDACTED_CANARY", ""))

    def test_history_counts_calls_that_no_longer_fit(self) -> None:
        approvals = PendingApprovals(self.authorizer)
        session = self.authorizer.create_session()
        for idx in range(MAX_SESSION_CONTEXT_ITEMS + 1):
            approvals.record_session_call(ToolCallRequest(session, "read_file", {"path": f"{idx}.md"}, mcp_server="fs"))
        item = self._held_email(approvals, session, {"to": "marcus@example.com"})
        self.assertEqual(item["session_context_omitted"], 1)
        self.assertIn("    earlier in session (1 older not shown):", format_pending_item(item))

    def test_holding_the_same_call_again_shows_the_current_session_state(self) -> None:
        approvals = PendingApprovals(self.authorizer)
        session = self.authorizer.create_session()
        request = ToolCallRequest(session, "write_file", {"path": "docs/out.md", "content": "hi"}, mcp_server="fs")
        self.authorizer.mark_tainted(
            session, TaintSource("workspace_file", "docs/a.md", provenance=TaintLevel.WORKSPACE)
        )
        first = approvals.add(request, self.authorizer.authorize(request))
        self.assertTrue(first.lease_options)
        approvals.record_session_call(ToolCallRequest(session, "fetch", {"url": "https://x.example"}, mcp_server="web"))
        again = approvals.add(request, self.authorizer.authorize(request))
        self.assertEqual((again.approval_id, again.created_at), (first.approval_id, first.created_at))
        self.assertEqual(again.session_context, ('web/fetch(url="https://x.example")',))
        self.assertEqual(again.lease_options, first.lease_options)

        self.authorizer.mark_tainted(session, TaintSource("web", "https://x.example", provenance=TaintLevel.EXTERNAL))
        external = approvals.add(request, self.authorizer.authorize(request))
        self.assertEqual(external.approval_id, first.approval_id)
        self.assertEqual(external.taint_level, "external")
        self.assertEqual(external.lease_options, ())
        self.assertEqual([p.taint_level for p in approvals.list()], ["external"])
        self.assertTrue(approval_warnings(external.to_json()))

    def test_gateway_history_marks_failed_and_unanswered_calls(self) -> None:
        replies: tuple[tuple[dict[str, Any], str], ...] = (
            ({"jsonrpc": "2.0", "id": 2, "result": {"content": []}}, ""),
            ({"jsonrpc": "2.0", "id": 2, "result": {"content": [], "isError": True}}, "[returned an error] "),
            ({"jsonrpc": "2.0", "id": 2, "error": {"code": -1, "message": "no"}}, "[returned an error] "),
            (local_downstream_error(2, "Downstream server 'fs' timed out."), "[no valid reply, may have run] "),
            ({"id": 2, "result": {}}, "[no valid reply, may have run] "),
        )
        for reply, note in replies:
            with self.subTest(reply=reply):
                stub = _StubDownstream("fs", [{"name": "read_file", "description": "Read", "inputSchema": {}}])
                approvals = PendingApprovals(self.authorizer)
                gateway = MCPGateway(authorizer=self.authorizer, servers={"fs": stub}, approvals=approvals)
                with mock.patch.object(stub, "request", return_value=reply):
                    gateway.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "fs__read_file", "arguments": {"path": "docs/n.md"}},
                        }
                    )
                (history,) = approvals._session_history.values()
                self.assertEqual(list(history.entries), [note + 'fs/read_file(path="docs/n.md")'])

    def test_browser_confirmation_accepts_invisible_characters_as_shown(self) -> None:
        target = "docs/a\u200cb.md"
        self.assertTrue(_confirm_matches(target, target))
        self.assertTrue(_confirm_matches("docs/a\\u200cb.md", target))
        self.assertFalse(_confirm_matches("docs/ab.md", target))

    def test_gateway_cli_goal_flag_is_exposed_in_help(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(_REPO_ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "mellyn.cli", "proxy", "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--goal", proc.stdout)
        self.assertIn("operator-supplied", json.dumps(proc.stdout))


if __name__ == "__main__":
    unittest.main()
