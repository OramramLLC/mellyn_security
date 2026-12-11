"""Tests for PR 1A: strict scoped leases, fail-closed lease auditing, approve watch, and offline stats."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from mellyn.approval_relay import ApprovalRelayServer
from mellyn.approvals import (
    API_KEY_HEADER,
    MAX_LEASE_TTL_SECONDS,
    MAX_LEASE_USES,
    ApprovalHTTPServer,
    PendingApprovals,
)
from mellyn.approve import compute_approval_stats, format_pending_item, run_watch_loop
from mellyn.audit import AuditChainError, AuditLogger
from mellyn.authorizer import Authorizer
from mellyn.credentials import DIGEST_ENV, PEPPER_ENV, CredentialConfig, key_digest
from mellyn.egress.guards import NON_EXECUTABLE_WRITE_EXTENSIONS
from mellyn.models import Decision, RiskTier, TaintLevel, TaintSource, ToolCallRequest, validate_strict_lease_globs
from mellyn.policy import PolicyConfig, ToolCapability
from mellyn.state_store import SqliteStateStore
from mellyn.ui.audit_api import LedgerRegistry

_REPO_ROOT = Path(__file__).resolve().parents[1]
_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None


class TestStrictLeaseGlobsAndAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir()
        (self.ws / "docs").mkdir()
        (self.ws / "notes").mkdir()
        (self.ws / "src").mkdir()
        self.policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            tool_risk_tiers={
                "fs/read_file": RiskTier.LOW,
                "fs/write_file": RiskTier.HIGH,
                "http_post": RiskTier.HIGH,
                "shell_exec": RiskTier.HIGH,
            },
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_strict_lease_globs_enforces_literal_dir_no_doublestar_and_nonexec_ext(self) -> None:
        self.assertEqual(
            validate_strict_lease_globs(
                ["docs/*.md", "notes/sub/*.txt"], allowed_extensions=NON_EXECUTABLE_WRITE_EXTENSIONS
            ),
            ("docs/*.md", "notes/sub/*.txt"),
        )
        rejected = (
            ["*"],
            ["**"],
            ["**/*.md"],
            ["docs/**/*.md"],
            ["*.md"],
            ["docs/*/*.md"],
            ["src/*.py"],
            ["scripts/*.sh"],
            ["config/*.json"],
            ["config/*.toml"],
            ["docs/Makefile"],
            ["docs/*.*"],
            ["docs/*.m*"],
            ["../docs/*.md"],
        )
        for bad in rejected:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_strict_lease_globs(bad, allowed_extensions=NON_EXECUTABLE_WRITE_EXTENSIONS)

    def test_leases_never_cover_or_derive_from_hidden_paths(self) -> None:
        (self.ws / "docs" / ".drafts").mkdir()
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            tool_risk_tiers={"fs/write_file": RiskTier.HIGH},
            tool_capabilities={"fs/write_file": ToolCapability(path_write_args=("path",))},
        )
        audit, handle = AuditLogger.open_chained(self.root / "hidden.jsonl")
        with handle:
            auth = Authorizer(workspace_root=self.ws, policy_config=policy, audit_logger=audit)
            approvals = PendingApprovals(auth)
            sid = auth.create_session()
            auth.mark_tainted(sid, TaintSource("workspace_file", "docs/a.md", provenance=TaintLevel.WORKSPACE))

            def _write(path: str) -> tuple[ToolCallRequest, Decision]:
                req = ToolCallRequest(sid, "write_file", {"path": path, "content": "x"}, mcp_server="fs")
                result = auth.authorize(req)
                return req, result.decision

            # A held write to a hidden file or directory gets no lease offer.
            for hidden in ("docs/.notes.md", "docs/.drafts/plan.md"):
                req_hidden, decision = _write(hidden)
                self.assertEqual(decision, Decision.REQUIRE_APPROVAL)
                self.assertEqual(approvals.add(req_hidden, auth.authorize(req_hidden)).lease_options, (), hidden)

            # A `docs/*.md` lease covers visible docs but never a dotfile in the same directory.
            auth.issue_scoped_lease(
                session_id=sid,
                tool_name="write_file",
                mcp_server="fs",
                path_globs=("docs/*.md",),
                approved_by="alice@example.com",
            )
            self.assertEqual(_write("docs/visible.md")[1], Decision.ALLOW)
            self.assertEqual(_write("docs/.hidden.md")[1], Decision.REQUIRE_APPROVAL)

    def test_issue_scoped_lease_audits_fail_closed_and_classifies_info(self) -> None:
        ledger_path = self.root / "audit.jsonl"
        now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
        audit, handle = AuditLogger.open_chained(ledger_path)
        with handle:
            auth = Authorizer(workspace_root=self.ws, policy_config=self.policy, audit_logger=audit)
            sid = auth.create_session(now=now)
            auth.mark_tainted(
                sid, TaintSource("workspace_file", "docs/notes.md", provenance=TaintLevel.WORKSPACE), now=now
            )
            grant = auth.issue_scoped_lease(
                session_id=sid,
                tool_name="write_file",
                mcp_server="fs",
                path_globs=("docs/*.md",),
                approved_by="alice@example.com",
                max_uses=5,
                ttl_seconds=600,
                max_taint_level=TaintLevel.WORKSPACE,
                now=now,
            )
            self.assertTrue(grant.is_scoped_lease)

        # Ledger verifies cleanly and UI/IR classify lease_granted as INFO (verdict_allow=True)
        reg = LedgerRegistry(audit_logs=(ledger_path,))
        lid = str(reg.list_ledgers()["ledgers"][0]["id"])  # type: ignore[index]
        rep = reg.get_report(lid)
        assert rep is not None
        self.assertTrue(rep["verification"]["valid"])
        lease_entries = [
            e for e in rep["entries"] if e["action"] == "approval_decision" and "lease" in e["reason"].lower()
        ]
        self.assertEqual(len(lease_entries), 1)
        self.assertEqual(lease_entries[0]["severity"], "INFO")
        self.assertTrue(lease_entries[0]["verdict_allow"])

        if _HAS_PYDANTIC:
            from mellyn.ir_lab.reconstruct import reconstruct_incident

            ir = reconstruct_incident(ledger_path)
            self.assertTrue(ir.chain_valid)
            self.assertEqual(ir.status, "CLEAN")

        # AuditChainError on lease issuance fails closed and stores NO grant in state
        auth2 = Authorizer(workspace_root=self.ws, policy_config=self.policy, allow_ephemeral_audit=True)
        sid2 = auth2.create_session(now=now)
        auth2.mark_tainted(
            sid2, TaintSource("workspace_file", "docs/notes.md", provenance=TaintLevel.WORKSPACE), now=now
        )
        with mock.patch.object(auth2.audit, "record_approval_decision", side_effect=AuditChainError("disk full")):
            with self.assertRaises(AuditChainError):
                auth2.issue_scoped_lease(
                    session_id=sid2,
                    tool_name="write_file",
                    mcp_server="fs",
                    path_globs=("docs/*.md",),
                    approved_by="alice@example.com",
                    now=now,
                )
        res = auth2.authorize(
            ToolCallRequest(sid2, "write_file", {"path": "docs/out.md", "content": "hi"}, mcp_server="fs"),
            now=now + timedelta(seconds=5),
        )
        self.assertEqual(res.decision, Decision.REQUIRE_APPROVAL)


class TestApprovalServerLeaseOffersAndChannel(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir()
        (self.ws / "docs").mkdir()
        (self.ws / "src").mkdir()
        self.ledger_path = self.root / "audit.jsonl"
        self.db_path = self.root / "state.db"
        self.ledger_handle = None
        self.authorizer = None
        self.audit, self.ledger_handle = AuditLogger.open_chained(self.ledger_path)
        self.addCleanup(self.ledger_handle.close)
        self.store = SqliteStateStore(self.db_path)
        self.addCleanup(self.store.close)

        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            allowed_egress_domains=frozenset({"example.com"}),
            tool_risk_tiers={
                "fs/read_file": RiskTier.LOW,
                "fs/write_file": RiskTier.HIGH,
                "http_post": RiskTier.HIGH,
                "shell_exec": RiskTier.HIGH,
            },
            tool_capabilities={
                "fs/write_file": ToolCapability(path_write_args=("path",)),
                "http_post": ToolCapability(url_args=("url",)),
                "shell_exec": ToolCapability(shell_argv_arg="argv"),
            },
        )
        self.authorizer = Authorizer(
            workspace_root=self.ws,
            policy_config=policy,
            audit_logger=self.audit,
            state_store=self.store,
        )
        self.approvals = PendingApprovals(self.authorizer)
        pepper = secrets.token_urlsafe(32)
        self.approver_key = secrets.token_urlsafe(32)
        creds = CredentialConfig.from_env(
            {
                PEPPER_ENV: pepper,
                DIGEST_ENV["agent"]: key_digest(secrets.token_urlsafe(32), pepper),
                DIGEST_ENV["approver"]: key_digest(self.approver_key, pepper),
            }
        )
        self.server = ApprovalHTTPServer(self.approvals, creds, port=0)
        self.server.start_in_background()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.relay = ApprovalRelayServer(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.server.server_address[1],
        )
        threading.Thread(target=self.relay.serve_forever, daemon=True).start()
        self.addCleanup(self.relay.server_close)
        self.addCleanup(self.relay.shutdown)

    def tearDown(self) -> None:
        self.doCleanups()
        self._tmp.cleanup()

    def _http(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        url = (base_url or self.server.url) + path
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310 - loopback test HTTP URL only
            url,
            data=data,
            method=method,
            headers={API_KEY_HEADER: self.approver_key, "Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_server_derived_lease_offers_enforced_across_http_and_relay(self) -> None:
        sid = self.authorizer.create_session()
        self.authorizer.mark_tainted(
            sid, TaintSource("workspace_file", "docs/readme.md", provenance=TaintLevel.WORKSPACE)
        )

        # 1. Lease-eligible pending call under WORKSPACE taint
        req_doc = ToolCallRequest(sid, "write_file", {"path": "docs/guide.md", "content": "# Guide"}, mcp_server="fs")
        r_doc = self.authorizer.authorize(req_doc)
        self.assertEqual(r_doc.decision, Decision.REQUIRE_APPROVAL)
        p_doc = self.approvals.add(req_doc, r_doc)

        # Non-eligible pending calls (executable py, root file, http_post, shell_exec)
        for req_non in (
            ToolCallRequest(sid, "write_file", {"path": "src/app.py", "content": "x=1"}, mcp_server="fs"),
            ToolCallRequest(sid, "write_file", {"path": "README.md", "content": "hi"}, mcp_server="fs"),
            ToolCallRequest(sid, "http_post", {"url": "https://example.com/hook"}),
            ToolCallRequest(sid, "shell_exec", {"argv": ["git", "status"]}),
        ):
            res_non = self.authorizer.authorize(req_non)
            self.assertEqual(res_non.decision, Decision.REQUIRE_APPROVAL)
            p_non = self.approvals.add(req_non, res_non)
            self.assertEqual(p_non.lease_options, ())

        st, listing = self._http("GET", "/v1/pending")
        self.assertEqual(st, 200)
        by_id = {p["approval_id"]: p for p in listing["pending"]}
        doc_item = by_id[p_doc.approval_id]
        self.assertEqual(doc_item["taint_level"], "workspace")
        self.assertTrue(doc_item["lease_eligible"])
        self.assertEqual(len(doc_item["lease_options"]), 1)
        offer = doc_item["lease_options"][0]
        self.assertEqual(offer["path_globs"], ["docs/*.md"])
        self.assertEqual(offer["max_taint_level"], "workspace")
        self.assertEqual(offer["max_uses"], MAX_LEASE_USES)
        self.assertEqual(offer["max_ttl_seconds"], MAX_LEASE_TTL_SECONDS)

        # Reject arbitrary globs, missing sha256, mismatched sha256, oversized ttl/uses
        for bad_payload, expected_code in (
            ({"approved_by": "alice", "path_globs": ["**"]}, 400),
            ({"approved_by": "alice", "lease_option_id": offer["lease_option_id"]}, 400),
            (
                {
                    "approved_by": "alice",
                    "lease_option_id": offer["lease_option_id"],
                    "arguments_sha256": "0" * 64,
                },
                409,
            ),
            (
                {
                    "approved_by": "alice",
                    "lease_option_id": offer["lease_option_id"],
                    "arguments_sha256": doc_item["arguments_sha256"],
                    "ttl_seconds": MAX_LEASE_TTL_SECONDS + 1,
                },
                400,
            ),
            (
                {
                    "approved_by": "alice",
                    "lease_option_id": offer["lease_option_id"],
                    "arguments_sha256": doc_item["arguments_sha256"],
                    "max_uses": MAX_LEASE_USES + 1,
                },
                400,
            ),
            (
                {
                    "approved_by": "alice",
                    "lease_option_id": "lso_wrong",
                    "arguments_sha256": doc_item["arguments_sha256"],
                },
                400,
            ),
        ):
            code, _ = self._http("POST", f"/v1/pending/{p_doc.approval_id}/approve", bad_payload)
            self.assertEqual(code, expected_code, bad_payload)

        # Approve lease THROUGH THE RELAY using exact sha256 echo
        st, lease_resp = self._http(
            "POST",
            f"/v1/pending/{p_doc.approval_id}/approve",
            {
                "approved_by": "alice",
                "lease_option_id": offer["lease_option_id"],
                "arguments_sha256": doc_item["arguments_sha256"],
                "max_uses": 5,
                "ttl_seconds": 600,
            },
            base_url=f"http://127.0.0.1:{self.relay.server_address[1]}",
        )
        self.assertEqual(st, 200, lease_resp)
        self.assertTrue(lease_resp["lease"])
        self.assertEqual(lease_resp["scope_path_globs"], ["docs/*.md"])
        self.assertEqual(lease_resp["max_taint_level"], "workspace")

        # Subsequent matching docs/*.md writes succeed automatically at WORKSPACE taint!
        r_next = self.authorizer.authorize(
            ToolCallRequest(sid, "write_file", {"path": "docs/changelog.md", "content": "v2"}, mcp_server="fs")
        )
        self.assertEqual(r_next.decision, Decision.ALLOW)
        self.assertEqual(r_next.grant_id, lease_resp["grant_id"])

        # Once EXTERNAL content taints session, lease stops applying AND new pending calls offer NO lease_options!
        self.authorizer.mark_tainted(
            sid, TaintSource("web_fetch", "https://untrusted.example", provenance=TaintLevel.EXTERNAL)
        )
        req_ext = ToolCallRequest(sid, "write_file", {"path": "docs/after.md", "content": "ext"}, mcp_server="fs")
        r_ext = self.authorizer.authorize(req_ext)
        self.assertEqual(r_ext.decision, Decision.REQUIRE_APPROVAL)
        p_ext = self.approvals.add(req_ext, r_ext)
        self.assertEqual(p_ext.lease_options, ())

        # Escalating session to EXTERNAL taint between hold and approval ALSO fails closed!
        sid_race = self.authorizer.create_session()
        self.authorizer.mark_tainted(
            sid_race, TaintSource("workspace_file", "docs/notes.md", provenance=TaintLevel.WORKSPACE)
        )
        req_race = ToolCallRequest(sid_race, "write_file", {"path": "docs/race.md", "content": "r"}, mcp_server="fs")
        r_race = self.authorizer.authorize(req_race)
        p_race = self.approvals.add(req_race, r_race)
        self.assertEqual(len(p_race.lease_options), 1)
        self.authorizer.mark_tainted(
            sid_race, TaintSource("web_fetch", "https://evil.example", provenance=TaintLevel.EXTERNAL)
        )
        st_race, err_race = self._http(
            "POST",
            f"/v1/pending/{p_race.approval_id}/approve",
            {
                "approved_by": "alice",
                "lease_option_id": p_race.lease_options[0].lease_option_id,
                "arguments_sha256": p_race.arguments_sha256,
            },
        )
        self.assertEqual(st_race, 400)
        self.assertIn("EXTERNAL", err_race["error"])


class TestApproveWatchAndOfflineStats(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_run_watch_loop_actions_skip_lease_confirm_and_terminal_escaping(self) -> None:
        pending_items: list[dict[str, Any]] = [
            {
                "approval_id": "apr_item_one",
                "session_id": "ses_1",
                "mcp_server": "fs",
                "tool_name": "write_file\x1b[31m",
                "risk_tier": "medium",
                "tainted": True,
                "taint_level": "workspace",
                "taint_sources": ["workspace_file:docs/a.md"],
                "sensitive_targets": ["path=docs/out.md"],
                "arguments_sha256": "a" * 64,
                "arguments": {"path": "docs/out.md", "content": "ok"},
                "reasons": ["Medium-risk tool in tainted session."],
                "lease_options": [
                    {
                        "lease_option_id": "lso_docs_1",
                        "path_globs": ["docs/*.md"],
                        "max_taint_level": "workspace",
                        "default_max_uses": 10,
                        "default_ttl_seconds": 600,
                    }
                ],
            },
            {
                "approval_id": "apr_item_two",
                "session_id": "ses_1",
                "mcp_server": None,
                "tool_name": "http_post",
                "risk_tier": "high",
                "tainted": True,
                "taint_level": "external",
                "taint_sources": ["web_fetch:https://evil.example"],
                "sensitive_targets": ["url=https://evil.example/leak"],
                "arguments_sha256": "b" * 64,
                "arguments": {"url": "https://evil.example/leak"},
                "reasons": ["External taint high-risk call."],
                "lease_options": [],
            },
        ]

        # Terminal escape neutralizes ANSI sequences
        rendered = "\n".join(format_pending_item(pending_items[0]))
        self.assertNotIn("\x1b", rendered)
        self.assertIn("\\x1b[31m", rendered)
        self.assertIn("lso_docs_1", rendered)

        recorded_calls: list[tuple[str, str, dict[str, Any]]] = []

        def _fetch() -> list[dict[str, Any]]:
            return list(pending_items)

        def _decide(aid: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
            recorded_calls.append((aid, action, payload))
            pending_items[:] = [p for p in pending_items if p["approval_id"] != aid]
            return {
                "grant_id": f"grt_{aid}",
                "expires_at": "2026-12-11T12:00:00Z",
                "scope_path_globs": ["docs/*.md"],
                "max_uses": 10,
            }

        # Sequence:
        # 1. Skip item 1 -> next poll shows item 2 (not item 1!)
        # 2. Try [l]ease on item 2 (rejected, no lease_options), then [r]eject item 2
        # 3. Reset skipped item 1? No, test quit cleanly after verifying skipped item isn't shown!
        inputs = iter(["s", "l", "r", "q"])
        out = io.StringIO()
        rc = run_watch_loop(
            actor="sec@example.com",
            fetch_fn=_fetch,
            decide_fn=_decide,
            goal="Summarize docs only",
            poll_seconds=0.05,
            input_fn=lambda _prompt: next(inputs),
            sleep_fn=lambda _sec: None,
            out_stream=out,
            max_polls=10,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(recorded_calls), 1)
        self.assertEqual(recorded_calls[0][0], "apr_item_two")
        self.assertEqual(recorded_calls[0][1], "reject")
        self.assertIn("No scoped lease option available", out.getvalue())

        # Now test lease cancel [l]->[n] then confirm [l]->[y] on item 1
        pending_only_one = [dict(pending_items[0])]
        lease_calls: list[tuple[str, str, dict[str, Any]]] = []
        inputs2 = iter(["l", "n", "l", "y", "q"])
        out2 = io.StringIO()
        rc2 = run_watch_loop(
            actor="sec@example.com",
            fetch_fn=lambda: list(pending_only_one),
            decide_fn=lambda aid, act, pay: (
                lease_calls.append((aid, act, pay)),
                pending_only_one.clear(),
                {
                    "grant_id": "grt_l1",
                    "scope_path_globs": ["docs/*.md"],
                    "max_uses": 10,
                    "expires_at": "2026-12-11T12:00:00Z",
                },
            )[-1],
            input_fn=lambda _p: next(inputs2),
            sleep_fn=lambda _s: None,
            out_stream=out2,
            max_polls=5,
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(len(lease_calls), 1)
        self.assertEqual(lease_calls[0][2]["lease_option_id"], "lso_docs_1")
        self.assertEqual(lease_calls[0][2]["arguments_sha256"], "a" * 64)

    def test_watch_requires_typed_confirmation_for_external_taint_or_unseen_targets(self) -> None:
        def _item(aid: str, *, taint: str, targets: list[str]) -> dict[str, Any]:
            return {
                "approval_id": aid,
                "session_id": "ses_1",
                "mcp_server": "web",
                "tool_name": "http_post",
                "risk_tier": "high",
                "tainted": taint != "clean",
                "taint_level": taint,
                "taint_sources": [],
                "sensitive_targets": targets,
                "arguments_sha256": "c" * 64,
                "arguments": {},
                "reasons": [],
                "lease_options": [],
            }

        cases = (
            # (item, goal, keystrokes, expect_approved)
            (_item("apr_ext_cancel", taint="external", targets=[]), "", ["a", "y"], False),
            (_item("apr_ext_ok", taint="external", targets=[]), "", ["a", "APPROVE "], True),
            (_item("apr_unseen", taint="workspace", targets=["url=https://evil.example/x"]), "docs", ["a", ""], False),
            (
                _item("apr_seen", taint="workspace", targets=["url=https://docs.example/x"]),
                "https://docs.example/x",
                ["a"],
                True,
            ),
            (_item("apr_plain", taint="workspace", targets=[]), "", ["a"], True),
        )
        for item, goal, keys, expect_approved in cases:
            with self.subTest(approval_id=item["approval_id"]):
                pending = [item]
                approved: list[str] = []
                prompts: list[str] = []
                keystrokes = iter([*keys, "q"])

                def _decide(
                    aid: str, action: str, payload: dict[str, Any], _p: list[Any] = pending, _a: list[str] = approved
                ) -> dict[str, Any]:
                    _a.append(f"{action}:{aid}")
                    _p.clear()
                    return {"grant_id": "grt_x", "expires_at": "2026-12-11T12:00:00Z"}

                def _input(prompt: str, _k: Any = keystrokes, _pr: list[str] = prompts) -> str:
                    _pr.append(prompt)
                    return str(next(_k))

                out = io.StringIO()
                rc = run_watch_loop(
                    actor="sec@example.com",
                    fetch_fn=lambda _p=pending: list(_p),
                    decide_fn=_decide,
                    goal=goal,
                    input_fn=_input,
                    sleep_fn=lambda _s: None,
                    out_stream=out,
                    max_polls=3,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(approved, [f"approve:{item['approval_id']}"] if expect_approved else [])
                needs_typed = item["taint_level"] == "external" or item["approval_id"] == "apr_unseen"
                self.assertEqual(any("Type 'approve'" in p for p in prompts), needs_typed)
                if not expect_approved:
                    self.assertIn("Approval cancelled; call remains pending.", out.getvalue())

    def test_offline_stats_counts_decisions_and_fails_closed_on_tamper(self) -> None:
        ws = self.root / "ws"
        ws.mkdir()
        (ws / "docs").mkdir()
        ledger_path = self.root / "stats.jsonl"
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            allowed_egress_domains=frozenset({"example.com"}),
            tool_risk_tiers={"fs/read_file": RiskTier.LOW, "fs/write_file": RiskTier.MEDIUM},
        )
        audit, handle = AuditLogger.open_chained(ledger_path)
        with handle:
            auth = Authorizer(workspace_root=ws, policy_config=policy, audit_logger=audit)
            sid = auth.create_session()
            auth.mark_tainted(sid, TaintSource("workspace_file", "docs/in.md", provenance=TaintLevel.WORKSPACE))
            req1 = ToolCallRequest(sid, "write_file", {"path": "docs/a.md", "content": "1"}, mcp_server="fs")
            res1 = auth.authorize(req1)
            self.assertEqual(res1.decision, Decision.REQUIRE_APPROVAL)
            approvals = PendingApprovals(auth)
            p1 = approvals.add(req1, res1)
            approvals.approve_lease(
                p1.approval_id,
                lease_option_id=p1.lease_options[0].lease_option_id,
                arguments_sha256=p1.arguments_sha256,
                approved_by="alice",
            )
            req2 = ToolCallRequest(sid, "write_file", {"path": "README.md", "content": "2"}, mcp_server="fs")
            res2 = auth.authorize(req2)
            self.assertEqual(res2.decision, Decision.REQUIRE_APPROVAL)
            p2 = approvals.add(req2, res2)
            approvals.reject(p2.approval_id, rejected_by="alice")

        stats = compute_approval_stats(ledger_path)
        self.assertTrue(stats["verification"]["valid"])
        self.assertEqual(stats["totals"]["require_approval"], 2)
        self.assertEqual(stats["totals"]["lease_granted"], 1)
        self.assertEqual(stats["totals"]["approval_rejected"], 1)
        self.assertEqual(stats["by_tool"]["fs/write_file"]["lease_granted"], 1)

        env = dict(os.environ)
        env["PYTHONPATH"] = str(_REPO_ROOT / "src")
        proc = subprocess.run(  # noqa: S603 - literal CLI argv in test
            [sys.executable, "-m", "mellyn.cli", "approve", "stats", "--audit-log", str(ledger_path), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        cli_stats = json.loads(proc.stdout)
        self.assertEqual(cli_stats["totals"]["lease_granted"], 1)

        # Tamper ledger -> stats fails closed with exit code 2
        tampered = ledger_path.read_text(encoding="utf-8").replace("docs/in.md", "docs/tampered.md")
        ledger_path.write_text(tampered, encoding="utf-8")
        bad_proc = subprocess.run(  # noqa: S603 - literal CLI argv in test
            [sys.executable, "-m", "mellyn.cli", "approve", "stats", "--audit-log", str(ledger_path)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
