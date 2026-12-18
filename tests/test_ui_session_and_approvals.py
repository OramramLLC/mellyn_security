"""Tests for Pass 1B: `mellyn ui` bounded session expiry and opt-in read-the-call Approvals tab."""

from __future__ import annotations

import http.client
import json
import os
import secrets
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from mellyn.approval_relay import ApprovalRelayServer
from mellyn.approvals import ApprovalHTTPServer, PendingApprovals
from mellyn.audit import AuditLogger
from mellyn.authorizer import Authorizer
from mellyn.core.audit import CoreAuditLedger
from mellyn.core.audit_storage import EMPTY_JSON_OBJECT_SHA256
from mellyn.credentials import DIGEST_ENV, PEPPER_ENV, CredentialConfig, key_digest
from mellyn.models import Decision, RiskTier, TaintLevel, TaintSource, ToolCallRequest
from mellyn.policy import PolicyConfig, ToolCapability
from mellyn.state_store import SqliteStateStore
from mellyn.ui.approvals_api import (
    ApprovalsApiService,
    ApprovalsUiConfigError,
    confirm_challenge,
    load_approver_key_from_options,
    validate_loopback_approval_url,
)
from mellyn.ui.audit_api import LedgerRegistry
from mellyn.ui.server import LOOPBACK_HOST, MellynUiServer

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _confirm(item: dict[str, Any]) -> dict[str, Any]:
    """Approve body a careful operator would send: the displayed digest plus the typed read-the-call text."""
    return {"arguments_sha256": str(item["arguments_sha256"]), "confirm_text": confirm_challenge(item)[1]}


class _FakeClock:
    def __init__(self, initial_mono: float = 1000.0, initial_wall: float = 1_765_000_000.0) -> None:
        self.mono = initial_mono
        self.wall = initial_wall

    def monotonic(self) -> float:
        return self.mono

    def time(self) -> float:
        return self.wall

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.wall += seconds


def _make_airlock_event(seq_hint: int) -> dict[str, Any]:
    return {
        "event_id": f"evt_ui_ttl_{seq_hint}",
        "timestamp_utc": f"2026-12-11T12:00:{seq_hint:02d}Z",
        "zone": "airlock",
        "action": "tools/call",
        "verdict_allow": True,
        "severity": "ALLOW",
        "rule_id": "airlock.agbom_verified",
        "reason": "Tool pinned and clean.",
        "artifact_sha256": EMPTY_JSON_OBJECT_SHA256,
        "tool_name": "get_weather",
        "request_id": seq_hint + 1,
        "redactions": [],
        "metadata": {"session_id": "sess-ttl"},
    }


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    cookie: str | None = None,
    csrf: str | None = None,
    origin: str | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    headers: dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    if cookie is not None:
        headers["Cookie"] = cookie
    if csrf is not None:
        headers["X-Mellyn-CSRF"] = csrf
    if origin is not None:
        headers["Origin"] = origin
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
    try:
        conn.request(method, path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        data_bytes = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        parsed = json.loads(data_bytes.decode("utf-8")) if data_bytes else {}
        return resp.status, resp_headers, parsed
    finally:
        conn.close()


class TestUiSessionExpiry(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.audit_dir = self.tmp_dir / "logs"
        self.audit_dir.mkdir()
        self.ledger_path = self.audit_dir / "audit.jsonl"
        led = CoreAuditLedger(self.ledger_path, source="airlock")
        led.append(_make_airlock_event(0))
        led.close()
        self._servers: list[MellynUiServer] = []
        self._threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for srv in reversed(self._servers):
            srv.shutdown()
            srv.server_close()
        for t in self._threads:
            t.join(timeout=2.0)
        self._tmp.cleanup()

    def _start_server(self, clock: _FakeClock, *, ttl_seconds: float = 120.0) -> MellynUiServer:
        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        srv = MellynUiServer(
            registry=reg,
            port=0,
            session_ttl_seconds=ttl_seconds,
            clock=clock.monotonic,
            wall_clock=clock.time,
            sse_poll_interval=0.05,
            sse_heartbeat_interval=0.05,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self._servers.append(srv)
        self._threads.append(t)
        return srv

    def test_session_cookie_max_age_expiry_and_default_read_only_routes(self) -> None:
        clock = _FakeClock()
        srv = self._start_server(clock, ttl_seconds=120.0)
        port = srv.actual_port
        origin = f"http://127.0.0.1:{port}"
        code = srv.sessions.bootstrap_code
        assert code is not None

        st, hdrs, boot = _http_request(port, "POST", "/api/v1/session", origin=origin, body={"code": code})
        self.assertEqual(st, 200)
        set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        self.assertIn("Path=/", set_cookie)
        self.assertIn("Max-Age=120", set_cookie)
        self.assertEqual(boot["ttl_seconds"], 120)
        self.assertIn("expires_at", boot)
        self.assertEqual(boot["default_tab"], "audit")
        self.assertEqual(boot["capabilities"], {"audit": True, "onboarding": False, "approvals": False})
        cookie = set_cookie.split(";", 1)[0]
        csrf = str(boot["csrf_token"])

        # Default server (no approval config) returns 404 on approval routes even when authenticated.
        st_apr, _, _ = _http_request(port, "GET", "/api/v1/approvals/pending", cookie=cookie)
        self.assertEqual(st_apr, 404)
        st_apr_post, _, _ = _http_request(
            port,
            "POST",
            "/api/v1/approvals/apr_12345678/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body={"arguments_sha256": "a" * 64, "confirm_text": "write_file"},
        )
        self.assertEqual(st_apr_post, 404)

        # Mid-session TTL shrinks deterministically.
        clock.advance(45.0)
        st_mid, _, sess_mid = _http_request(port, "GET", "/api/v1/session", cookie=cookie)
        self.assertEqual(st_mid, 200)
        self.assertEqual(sess_mid["ttl_seconds"], 75)

        # Past TTL -> 401 and cookie cleared with Max-Age=0.
        clock.advance(75.0)
        st_exp, hdrs_exp, _ = _http_request(port, "GET", "/api/v1/ledgers", cookie=cookie)
        self.assertEqual(st_exp, 401)
        self.assertIn("Max-Age=0", hdrs_exp.get("set-cookie", ""))

    def test_fresh_sign_in_link_is_reissued_only_after_every_session_ends(self) -> None:
        clock = _FakeClock()
        announced: list[str] = []
        srv = MellynUiServer(
            registry=LedgerRegistry(audit_dirs=(self.audit_dir,)),
            port=0,
            session_ttl_seconds=60.0,
            clock=clock.monotonic,
            wall_clock=clock.time,
            on_sign_in_reissued=announced.append,
        )
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self._servers.append(srv)
        port = srv.actual_port
        origin = f"http://127.0.0.1:{port}"

        def _sign_in(code: str) -> tuple[int, str, str]:
            st, hdrs, boot = _http_request(port, "POST", "/api/v1/session", origin=origin, body={"code": code})
            return st, hdrs.get("set-cookie", "").split(";", 1)[0], str(boot.get("csrf_token", ""))

        first_code = srv.sessions.bootstrap_code
        assert first_code is not None
        st, cookie, csrf = _sign_in(first_code)
        self.assertEqual(st, 200)

        # While a session is live, unauthenticated traffic never mints a new code.
        for _ in range(3):
            self.assertEqual(_http_request(port, "GET", "/api/v1/ledgers")[0], 401)
        self.assertEqual(announced, [])
        self.assertIsNone(srv.sessions.bootstrap_code)

        # Expiry: the browser has dropped the cookie, so the next request carries none and still triggers reissue.
        clock.advance(61.0)
        self.assertEqual(_http_request(port, "GET", "/api/v1/session")[0], 401)
        self.assertEqual(len(announced), 1)
        self.assertTrue(announced[0].startswith(f"http://127.0.0.1:{port}/#code="))
        second_code = announced[0].split("#code=", 1)[1]
        self.assertNotEqual(second_code, first_code)

        # The old code stays dead; the new one works exactly once.
        self.assertEqual(_sign_in(first_code)[0], 401)
        st2, cookie2, csrf2 = _sign_in(second_code)
        self.assertEqual(st2, 200)
        self.assertEqual(_sign_in(second_code)[0], 401)
        self.assertEqual(len(announced), 1)

        # Logout of the only session also issues a replacement link.
        st_out, _, _ = _http_request(
            port, "POST", "/api/v1/session/logout", cookie=cookie2, csrf=csrf2, origin=origin, body={}
        )
        self.assertEqual(st_out, 200)
        self.assertEqual(len(announced), 2)
        self.assertEqual(_http_request(port, "GET", "/api/v1/ledgers", cookie=cookie2)[0], 401)
        del cookie, csrf

    def test_sse_stream_terminates_cleanly_on_session_expiry(self) -> None:
        clock = _FakeClock()
        srv = self._start_server(clock, ttl_seconds=60.0)
        port = srv.actual_port
        origin = f"http://127.0.0.1:{port}"
        code = srv.sessions.bootstrap_code
        assert code is not None

        st, hdrs, _ = _http_request(port, "POST", "/api/v1/session", origin=origin, body={"code": code})
        self.assertEqual(st, 200)
        cookie = hdrs["set-cookie"].split(";", 1)[0]

        _, _, ledgers = _http_request(port, "GET", "/api/v1/ledgers", cookie=cookie)
        lid = str(ledgers["ledgers"][0]["id"])

        conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
        conn.request("GET", f"/api/v1/ledgers/{lid}/stream", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        try:
            # Read initial verification event.
            lines: list[str] = []
            while True:
                line = resp.fp.readline().decode("utf-8").rstrip("\r\n")
                if line == "":
                    break
                lines.append(line)
            self.assertTrue(any(item == "event: verification" for item in lines))

            # Advance clock past TTL; next heartbeat wakes and emits session_expired + EOF.
            clock.advance(61.0)
            expired_lines: list[str] = []
            while True:
                raw = resp.fp.readline()
                if not raw:
                    break
                decoded = raw.decode("utf-8").rstrip("\r\n")
                if decoded.startswith(":"):
                    continue
                if decoded:
                    expired_lines.append(decoded)
            self.assertTrue(any(item == "event: session_expired" for item in expired_lines), expired_lines)
        finally:
            conn.close()


class TestUiApprovalsTab(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir()
        (self.ws / "docs").mkdir()
        (self.ws / "src").mkdir()
        self.audit_dir = self.root / "logs"
        self.audit_dir.mkdir()
        self.ledger_path = self.audit_dir / "gw-audit.jsonl"
        self.audit, self._audit_handle = AuditLogger.open_chained(self.ledger_path)
        self.addCleanup(self._audit_handle.__exit__, None, None, None)
        self.store = SqliteStateStore(self.root / "state.db")
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            allow_workspace_tainted_doc_writes=False,
            tool_risk_tiers={
                "fs/read_file": RiskTier.LOW,
                "fs/write_file": RiskTier.HIGH,
                "shell_exec": RiskTier.HIGH,
            },
            tool_capabilities={
                "fs/write_file": ToolCapability(path_write_args=("path",)),
                "shell_exec": ToolCapability(shell_argv_arg="argv"),
            },
        )
        self.authorizer = Authorizer(
            workspace_root=self.ws,
            policy_config=policy,
            audit_logger=self.audit,
            state_store=self.store,
        )
        self.addCleanup(self.authorizer.close)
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
        self.apr_server = ApprovalHTTPServer(self.approvals, creds, port=0)
        self.apr_server.start_in_background()
        self.addCleanup(self.apr_server.server_close)
        self.addCleanup(self.apr_server.shutdown)
        self.relay = ApprovalRelayServer(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.apr_server.server_address[1],
        )
        threading.Thread(target=self.relay.serve_forever, daemon=True).start()
        self.addCleanup(self.relay.server_close)
        self.addCleanup(self.relay.shutdown)

    def tearDown(self) -> None:
        self.doCleanups()
        self._tmp.cleanup()

    def _start_ui(
        self,
        *,
        approval_url: str | None = None,
        max_approvals_per_minute: int = 10,
        default_goal: str | None = None,
        default_tab: str = "audit",
        clock: _FakeClock | None = None,
    ) -> tuple[MellynUiServer, str, str]:
        active_clock = clock or _FakeClock()
        service = ApprovalsApiService(
            approval_url=approval_url or self.apr_server.url,
            approver_key=self.approver_key,
            default_actor="alice@mellyn",
            default_goal=default_goal,
            max_approvals_per_minute=max_approvals_per_minute,
            clock=active_clock.monotonic,
        )
        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        srv = MellynUiServer(
            registry=reg,
            port=0,
            approvals_api_handler=service.handle_request,
            has_approvals=True,
            default_tab=default_tab,  # type: ignore[arg-type]
            clock=active_clock.monotonic,
            wall_clock=active_clock.time,
        )
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        code = srv.sessions.bootstrap_code
        assert code is not None
        st, hdrs, boot = _http_request(
            srv.actual_port,
            "POST",
            "/api/v1/session",
            origin=f"http://127.0.0.1:{srv.actual_port}",
            body={"code": code},
        )
        self.assertEqual(st, 200)
        self.assertTrue(boot["capabilities"]["approvals"])
        self.assertEqual(boot["default_tab"], default_tab)
        cookie = hdrs["set-cookie"].split(";", 1)[0]
        csrf = str(boot["csrf_token"])
        return srv, cookie, csrf

    def test_read_the_call_approve_and_scoped_lease_via_relay_with_external_refusal(self) -> None:
        clock = _FakeClock()
        relay_url = f"http://127.0.0.1:{self.relay.server_address[1]}"
        srv, cookie, csrf = self._start_ui(approval_url=relay_url, max_approvals_per_minute=5, clock=clock)
        port = srv.actual_port
        origin = f"http://127.0.0.1:{port}"

        sid = self.authorizer.create_session()
        self.authorizer.mark_tainted(
            sid, TaintSource("workspace_file", "docs/readme.md", provenance=TaintLevel.WORKSPACE)
        )
        req_doc = ToolCallRequest(sid, "write_file", {"path": "docs/note.md", "content": "# Hi"}, mcp_server="fs")
        res_doc = self.authorizer.authorize(req_doc)
        self.assertEqual(res_doc.decision, Decision.REQUIRE_APPROVAL)
        pending_doc = self.approvals.add(req_doc, res_doc)

        # Unauthenticated pending list returns 401; key never leaks in response.
        st_unauth, _, _ = _http_request(port, "GET", "/api/v1/approvals/pending")
        self.assertEqual(st_unauth, 401)
        st_list, _, listing = _http_request(port, "GET", "/api/v1/approvals/pending", cookie=cookie)
        self.assertEqual(st_list, 200)
        self.assertNotIn(self.approver_key, json.dumps(listing))
        self.assertEqual(len(listing["pending"]), 1)
        item = listing["pending"][0]
        sha = str(item["arguments_sha256"])
        offer_id = str(item["lease_options"][0]["lease_option_id"])
        ok_body = _confirm(item)
        self.assertEqual(item["confirm_hint"], "the first sensitive target's value (after '=')")
        self.assertEqual(ok_body["confirm_text"], "docs/note.md")

        # Missing CSRF -> 403
        st_csrf, _, _ = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{pending_doc.approval_id}/approve",
            cookie=cookie,
            origin=origin,
            body=ok_body,
        )
        self.assertEqual(st_csrf, 403)

        # Missing confirmation, raw globs, browser-chosen identity, a stale digest, wrong typed text, or
        # max_uses > 1 without a lease all fail closed.
        for bad_body, expected_status in (
            ({"arguments_sha256": sha}, 400),
            ({"confirm_text": "docs/note.md"}, 400),
            ({**ok_body, "path_globs": ["**"]}, 400),
            ({**ok_body, "max_uses": 3}, 400),
            ({**ok_body, "approved_by": "mallory"}, 400),
            ({"arguments_sha256": "0" * 64, "confirm_text": "docs/note.md"}, 409),
            ({"arguments_sha256": sha, "confirm_text": "write_file"}, 409),
            ({"arguments_sha256": sha, "confirm_text": sha[:6]}, 409),
        ):
            st_bad, _, _ = _http_request(
                port,
                "POST",
                f"/api/v1/approvals/{pending_doc.approval_id}/approve",
                cookie=cookie,
                csrf=csrf,
                origin=origin,
                body=bad_body,
            )
            self.assertEqual(st_bad, expected_status, bad_body)

        # Matching 6-char hex prefix grants the server-derived lease via relay and audits `lease_granted`.
        st_lease, _, lease_res = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{pending_doc.approval_id}/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body={
                "arguments_sha256": sha,
                "confirm_text": "  DOCS/NOTE.MD ",
                "lease_option_id": offer_id,
                "max_uses": 4,
                "ttl_seconds": 300,
            },
        )
        self.assertEqual(st_lease, 200, lease_res)
        self.assertTrue(lease_res["lease"])
        self.assertEqual(lease_res["scope_path_globs"], ["docs/*.md"])
        self.assertEqual(lease_res["max_uses"], 4)

        # Held call and follow-up docs write now succeed at WORKSPACE taint.
        self.assertEqual(self.authorizer.authorize(req_doc).decision, Decision.ALLOW)
        follow = ToolCallRequest(sid, "write_file", {"path": "docs/todo.md", "content": "# Todo"}, mcp_server="fs")
        self.assertEqual(self.authorizer.authorize(follow).decision, Decision.ALLOW)

        # Promote session to EXTERNAL taint -> lease stops working & UI refuses issuing any lease.
        self.authorizer.mark_tainted(
            sid, TaintSource("web_page", "https://untrusted.example/page", provenance=TaintLevel.EXTERNAL)
        )
        req_ext = ToolCallRequest(sid, "write_file", {"path": "docs/ext.md", "content": "ext"}, mcp_server="fs")
        res_ext = self.authorizer.authorize(req_ext)
        self.assertEqual(res_ext.decision, Decision.REQUIRE_APPROVAL)
        p_ext = self.approvals.add(req_ext, res_ext)
        ext_body = _confirm(p_ext.to_json())

        st_ext_lease, _, _ = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{p_ext.approval_id}/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body={**ext_body, "lease_option_id": offer_id},
        )
        self.assertEqual(st_ext_lease, 409)

        # Exact-call Approve Once with matching 6-char prefix succeeds.
        st_once, _, once_res = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{p_ext.approval_id}/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body=ext_body,
        )
        self.assertEqual(st_once, 200, once_res)
        res_after = self.authorizer.authorize(req_ext)
        self.assertEqual(res_after.decision, Decision.ALLOW)
        # The identity on the grant is stamped server-side, never chosen by the browser.
        self.assertTrue(any("approved_by=ui:alice@mellyn" in r for r in res_after.reasons), res_after.reasons)

        self._audit_handle.__exit__(None, None, None)
        reg = LedgerRegistry(audit_logs=(self.ledger_path,))
        lid = str(reg.list_ledgers()["ledgers"][0]["id"])  # type: ignore[index]
        rep = reg.get_report(lid)
        assert rep is not None
        self.assertTrue(rep["verification"]["valid"])
        self.assertTrue(
            any(e["action"] == "approval_decision" and "lease" in e["reason"].lower() for e in rep["entries"])
        )

    def test_rate_limit_blocks_rapid_approvals_while_allowing_reject_and_recovering_after_60s(self) -> None:
        clock = _FakeClock()
        srv, cookie, csrf = self._start_ui(max_approvals_per_minute=2, clock=clock)
        port = srv.actual_port
        origin = f"http://127.0.0.1:{port}"
        sid = self.authorizer.create_session()
        self.authorizer.mark_tainted(sid, TaintSource("web", "https://untrusted.example"))

        pending_ids: list[tuple[str, dict[str, Any]]] = []
        for idx in range(4):
            req = ToolCallRequest(sid, "write_file", {"path": f"src/f{idx}.py", "content": f"x={idx}"}, mcp_server="fs")
            res = self.authorizer.authorize(req)
            self.assertEqual(res.decision, Decision.REQUIRE_APPROVAL)
            p = self.approvals.add(req, res)
            pending_ids.append((p.approval_id, _confirm(p.to_json())))

        # First 2 approvals succeed.
        for aid, body_ok in pending_ids[:2]:
            st, _, body = _http_request(
                port,
                "POST",
                f"/api/v1/approvals/{aid}/approve",
                cookie=cookie,
                csrf=csrf,
                origin=origin,
                body=body_ok,
            )
            self.assertEqual(st, 200, body)

        # 3rd approval within 60s hits 429 rate cap.
        aid3, body3 = pending_ids[2]
        st_429, _, body_429 = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{aid3}/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body=body3,
        )
        self.assertEqual(st_429, 429)
        self.assertGreaterEqual(int(body_429["retry_after_seconds"]), 1)

        # Rejecting 4th call while throttled still succeeds; the browser cannot name the rejecter.
        aid4, _ = pending_ids[3]
        st_rej_actor, _, _ = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{aid4}/reject",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body={"rejected_by": "mallory"},
        )
        self.assertEqual(st_rej_actor, 400)
        st_rej, _, body_rej = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{aid4}/reject",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body={},
        )
        self.assertEqual(st_rej, 200)
        self.assertTrue(body_rej["rejected"])

        # Advancing clock past 60s re-opens the approval quota window.
        clock.advance(60.5)
        st_ok, _, _ = _http_request(
            port,
            "POST",
            f"/api/v1/approvals/{aid3}/approve",
            cookie=cookie,
            csrf=csrf,
            origin=origin,
            body=body3,
        )
        self.assertEqual(st_ok, 200)

    def test_confirm_challenge_is_derived_from_what_the_call_does(self) -> None:
        cases = (
            (
                ["url=https://Evil.Example:8443/collect?d=1"],
                "write_file",
                "the host of the first sensitive target",
                "evil.example",
            ),
            (
                ["recipient=bob@corp.example", "url=https://x.example"],
                "send",
                "the first sensitive target's value (after '=')",
                "bob@corp.example",
            ),
            (["note=" + "z" * 300 + "...[truncated]"], "t", "the first sensitive target's value (after '=')", "z" * 64),
            (["url=http://[::1"], "t", "the first sensitive target's value (after '=')", "http://[::1"),
            (["malformed-entry", "key="], "delete_file", "the tool name", "delete_file"),
            ([], "read_file", "the tool name", "read_file"),
        )
        for targets, tool, hint, expected in cases:
            with self.subTest(targets=targets):
                self.assertEqual(confirm_challenge({"sensitive_targets": targets, "tool_name": tool}), (hint, expected))
        self.assertEqual(confirm_challenge({"sensitive_targets": []}), ("the tool name", ""))

    def test_upstream_redirect_is_refused_and_url_and_key_validation_fail_closed(self) -> None:
        for bad_url in (
            "",
            "https://127.0.0.1:8080",
            "http://example.com:8080",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080/v1/pending",
            "http://127.0.0.1:8080?x=1",
        ):
            with self.assertRaises(ApprovalsUiConfigError):
                validate_loopback_approval_url(bad_url)

        empty_file = self.root / "empty.key"
        empty_file.write_text("\n", encoding="utf-8")
        with self.assertRaises(ApprovalsUiConfigError):
            load_approver_key_from_options(key_file=empty_file)
        with self.assertRaises(ApprovalsUiConfigError):
            load_approver_key_from_options(key_file=empty_file, key_env="SOME_ENV")
        with self.assertRaises(ApprovalsUiConfigError):
            load_approver_key_from_options(key_env="INVALID-ENV-NAME")

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                del format, args

            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://example.invalid/steal")
                self.end_headers()

        redir_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _RedirectHandler)
        threading.Thread(target=redir_srv.serve_forever, daemon=True).start()
        self.addCleanup(redir_srv.server_close)
        self.addCleanup(redir_srv.shutdown)

        svc = ApprovalsApiService(
            approval_url=f"http://127.0.0.1:{redir_srv.server_address[1]}",
            approver_key="secret-should-not-redirect",
        )
        st, err = svc.handle_request("GET", "/api/v1/approvals/pending", {}) or (0, {})
        self.assertEqual(st, 502)
        self.assertIn("redirect", str(err.get("error", "")).lower())

    def test_cli_flag_validation_for_session_ttl_and_opt_in_approvals(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(_REPO_ROOT / "src")

        help_proc = subprocess.run(
            [sys.executable, "-m", "mellyn.cli", "ui", "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        for flag in (
            "--session-ttl",
            "--approval-url",
            "--approver-key-file",
            "--approver-key-env",
            "--approver-actor",
            "--goal",
            "--max-approvals-per-minute",
        ):
            self.assertIn(flag, help_proc.stdout)
        self.assertNotIn("--allow-remote", help_proc.stdout)

        key_file = self.root / "approver.key"
        key_file.write_text("k" * 32, encoding="utf-8")
        bad_invocations = (
            ["--session-ttl", "10"],
            ["--session-ttl", "99999"],
            ["--max-approvals-per-minute", "0"],
            ["--max-approvals-per-minute", "100"],
            ["--approval-url", "http://127.0.0.1:9000"],
            ["--approver-key-env", "MELLYN_APPROVER_KEY"],
            ["--goal", "Summarize docs"],
            [
                "--approval-url",
                "http://127.0.0.1:9000",
                "--approver-key-file",
                str(key_file),
                "--goal",
                "bad\x1bgoal",
            ],
            [
                "--approval-url",
                "http://127.0.0.1:9000",
                "--approver-key-file",
                str(key_file),
                "--goal",
                "x" * 600,
            ],
            [
                "--approval-url",
                "http://127.0.0.1:9000",
                "--approver-key-file",
                str(key_file),
                "--approver-key-env",
                "MELLYN_APPROVER_KEY",
            ],
        )
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                proc = subprocess.run(  # noqa: S603 - test CLI invocation
                    [sys.executable, "-m", "mellyn.cli", "ui", *argv],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, proc.stderr or proc.stdout)

    def test_default_tab_approvals_when_approvals_enabled(self) -> None:
        srv, cookie, _ = self._start_ui(default_tab="approvals")
        st, _, data = _http_request(srv.actual_port, "GET", "/api/v1/session", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(data["default_tab"], "approvals")
        self.assertEqual(data["capabilities"], {"audit": True, "onboarding": False, "approvals": True})


if __name__ == "__main__":
    unittest.main()
