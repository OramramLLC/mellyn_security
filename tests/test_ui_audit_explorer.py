"""Tests for Pass 6: loopback-only `mellyn ui` HTTP server and Audit & Incident Explorer."""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from mellyn.core.audit import CoreAuditLedger
from mellyn.core.audit_signing import FileCheckpointStore, HmacSha256Signer
from mellyn.core.audit_storage import EMPTY_JSON_OBJECT_SHA256
from mellyn.core.normalize import JsonObject
from mellyn.ui.audit_api import LedgerRegistry
from mellyn.ui.server import LOOPBACK_HOST, MellynUiServer

_REPO_ROOT = Path(__file__).resolve().parents[1]
_STATIC_DIR = _REPO_ROOT / "src" / "mellyn" / "ui" / "static"


def _make_airlock_event(
    *,
    seq_hint: int,
    session_id: str = "sess-1",
    severity: str = "ALLOW",
    verdict_allow: bool = True,
    zone: str = "airlock",
    action: str = "tools/call",
    rule_id: str = "airlock.agbom_verified",
    reason: str = "Tool pinned and clean.",
    tool_name: str | None = "get_weather",
    event_id: str | None = None,
    redactions: list[JsonObject] | None = None,
    metadata: JsonObject | None = None,
) -> JsonObject:
    meta: JsonObject = {"session_id": session_id}
    if metadata:
        meta.update(metadata)
    return {
        "event_id": event_id or f"evt_test_{seq_hint}",
        "timestamp_utc": f"2026-12-10T12:00:{seq_hint:02d}Z",
        "zone": zone,
        "action": action,
        "verdict_allow": verdict_allow,
        "severity": severity,
        "rule_id": rule_id,
        "reason": reason,
        "artifact_sha256": EMPTY_JSON_OBJECT_SHA256,
        "tool_name": tool_name,
        "request_id": seq_hint + 1,
        "redactions": list(redactions or []),
        "metadata": meta,
    }


def _raw_http_exchange(
    port: int,
    *,
    method: str = "GET",
    path: str = "/",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Send raw HTTP/1.1 bytes over loopback TCP without urllib header sanitization."""
    hdrs: dict[str, str] = {"Host": f"127.0.0.1:{port}", "Connection": "close"}
    if headers is not None:
        hdrs = dict(headers)
    if (
        body is not None
        and "Content-Length" not in {k.title(): v for k, v in hdrs.items()}
        and ("Transfer-Encoding" not in hdrs)
    ):
        hdrs["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + (body or b"")

    with socket.create_connection((LOOPBACK_HOST, port), timeout=5.0) as sock:
        sock.sendall(raw_req)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    raw_resp = b"".join(chunks)
    head_bytes, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    head_lines = head_bytes.decode("latin-1").split("\r\n")
    status_code = int(head_lines[0].split(" ", 2)[1])
    resp_headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            resp_headers[k.strip().lower()] = v.strip()
    return status_code, resp_headers, resp_body


def _assert_security_headers(test: unittest.TestCase, headers: dict[str, str], *, is_api_or_error: bool) -> None:
    csp = headers.get("content-security-policy", "")
    test.assertIn("default-src 'none'", csp)
    test.assertIn("script-src 'self'", csp)
    test.assertIn("frame-ancestors 'none'", csp)
    test.assertEqual(headers.get("x-content-type-options"), "nosniff")
    test.assertEqual(headers.get("referrer-policy"), "no-referrer")
    test.assertEqual(headers.get("cross-origin-resource-policy"), "same-origin")
    test.assertEqual(headers.get("cross-origin-opener-policy"), "same-origin")
    if is_api_or_error:
        test.assertEqual(headers.get("cache-control"), "no-store")


def _extract_session_cookie(set_cookie_header: str) -> str:
    part = set_cookie_header.split(";", 1)[0].strip()
    return part


class TestUiAuditExplorer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.audit_dir = self.tmp_dir / "logs"
        self.audit_dir.mkdir()
        self._servers: list[MellynUiServer] = []
        self._threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for srv in reversed(self._servers):
            srv.shutdown()
            srv.server_close()
        for t in self._threads:
            t.join(timeout=2.0)
        self._tmp.cleanup()

    def _start_server(
        self,
        registry: LedgerRegistry,
        *,
        max_connections: int = 16,
        max_sse_streams: int = 4,
        request_deadline_seconds: float = 10.0,
        sse_poll_interval: float = 0.05,
        sse_heartbeat_interval: float = 0.15,
    ) -> MellynUiServer:
        srv = MellynUiServer(
            registry=registry,
            port=0,
            max_connections=max_connections,
            max_sse_streams=max_sse_streams,
            request_deadline_seconds=request_deadline_seconds,
            sse_poll_interval=sse_poll_interval,
            sse_heartbeat_interval=sse_heartbeat_interval,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self._servers.append(srv)
        self._threads.append(t)
        return srv

    def _authenticate(self, srv: MellynUiServer) -> tuple[str, str]:
        code = srv.sessions.bootstrap_code
        assert code is not None
        port = srv.actual_port
        conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
        try:
            body = json.dumps({"code": code}).encode("utf-8")
            conn.request(
                "POST",
                "/api/v1/session",
                body=body,
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 200, raw)
            set_cookie = resp.getheader("Set-Cookie") or ""
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)
            self.assertIn("Path=/", set_cookie)
            cookie_kv = _extract_session_cookie(set_cookie)
            data = json.loads(raw.decode("utf-8"))
            return cookie_kv, str(data["csrf_token"])
        finally:
            conn.close()

    def test_refuses_non_loopback_bind(self) -> None:
        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        with self.assertRaises(ValueError):
            MellynUiServer(registry=reg, host="0.0.0.0", port=0)  # noqa: S104 - tests non-loopback refusal

    def test_refuses_to_share_a_port_that_is_already_listening(self) -> None:
        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        srv = self._start_server(reg)
        port = srv.actual_port

        with self.assertRaises(OSError):
            MellynUiServer(registry=reg, port=port)

        # A foreign socket opting into SO_REUSEADDR must not be able to take over the port either.
        hijacker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            hijacker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with self.assertRaises(OSError):
                hijacker.bind((LOOPBACK_HOST, port))
                hijacker.listen()
        finally:
            hijacker.close()

    def test_host_header_origin_csrf_query_param_and_security_headers(self) -> None:
        ledger_path = self.audit_dir / "audit.jsonl"
        led = CoreAuditLedger(ledger_path, source="airlock")
        led.append(_make_airlock_event(seq_hint=0))
        led.close()

        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        srv = self._start_server(reg)
        port = srv.actual_port
        code = srv.sessions.bootstrap_code
        assert code is not None

        # 1. Static shell loads cleanly with CSP + hardening headers
        st, hdrs, body = _raw_http_exchange(port, path="/")
        self.assertEqual(st, 200)
        self.assertIn(b"Mellyn Audit", body)
        _assert_security_headers(self, hdrs, is_api_or_error=False)

        # 2. Invalid/missing Host header blocked (DNS-rebinding defense)
        st, hdrs, _ = _raw_http_exchange(port, path="/api/v1/ledgers", headers={"Host": "evil.attacker:8787"})
        self.assertEqual(st, 403)
        _assert_security_headers(self, hdrs, is_api_or_error=True)

        st, _, _ = _raw_http_exchange(port, path="/", headers={})
        self.assertEqual(st, 403)

        # 3. Query-string credential smuggling rejected
        for q in (f"/?code={code}", "/api/v1/ledgers?token=abc", "/api/v1/session?csrf=xyz"):
            st, hdrs, _ = _raw_http_exchange(port, path=q)
            self.assertEqual(st, 400)
            _assert_security_headers(self, hdrs, is_api_or_error=True)

        # 4. Unauthenticated reads blocked on every API endpoint
        for route in ("/api/v1/session", "/api/v1/ledgers", "/api/v1/ledgers/ldg_fake/verify"):
            st, hdrs, _ = _raw_http_exchange(port, path=route)
            self.assertEqual(st, 401)
            _assert_security_headers(self, hdrs, is_api_or_error=True)

        # Reject duplicate JSON keys and missing Content-Length on session bootstrap before consuming code
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/session",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Connection": "close",
            },
            body=b'{"code":"a","code":"b"}',
        )
        self.assertEqual(st, 400)
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/session",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Connection": "close",
            },
            body=None,
        )
        self.assertEqual(st, 411)

        # 5. Dropped inspect-upload route does not exist
        cookie_kv, csrf = self._authenticate(srv)

        # Single-use bootstrap code: reusing same code fails 401
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/session",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Connection": "close",
            },
            body=json.dumps({"code": code}).encode("utf-8"),
        )
        self.assertEqual(st, 401)

        # Inspect upload dropped -> 404
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/ledgers/inspect-upload",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Cookie": cookie_kv,
                "X-Mellyn-CSRF": csrf,
                "Connection": "close",
            },
            body=b"{}",
        )
        self.assertEqual(st, 404)

        # State-changing logout rejects missing Origin, bad Origin, missing CSRF, bad CSRF
        for bad_hdrs in (
            {"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "X-Mellyn-CSRF": csrf, "Connection": "close"},
            {
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.example",
                "Cookie": cookie_kv,
                "X-Mellyn-CSRF": csrf,
                "Connection": "close",
            },
            {
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Cookie": cookie_kv,
                "Connection": "close",
            },
            {
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Cookie": cookie_kv,
                "X-Mellyn-CSRF": "wrong",
                "Connection": "close",
            },
        ):
            st, _, _ = _raw_http_exchange(
                port, method="POST", path="/api/v1/session/logout", headers=bad_hdrs, body=b"{}"
            )
            self.assertEqual(st, 403)

        # Strict JSON rejects duplicate keys & chunked transfer encoding
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/session/logout",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Cookie": cookie_kv,
                "X-Mellyn-CSRF": csrf,
                "Transfer-Encoding": "chunked",
                "Connection": "close",
            },
            body=b"2\r\n{}\r\n0\r\n\r\n",
        )
        self.assertEqual(st, 400)

        # Valid logout revokes session
        st, _, _ = _raw_http_exchange(
            port,
            method="POST",
            path="/api/v1/session/logout",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Cookie": cookie_kv,
                "X-Mellyn-CSRF": csrf,
                "Connection": "close",
            },
            body=b"{}",
        )
        self.assertEqual(st, 200)
        st, _, _ = _raw_http_exchange(
            port,
            path="/api/v1/ledgers",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
        )
        self.assertEqual(st, 401)

    def test_connection_cap_returns_503_json(self) -> None:
        ledger_path = self.audit_dir / "audit.jsonl"
        led = CoreAuditLedger(ledger_path, source="airlock")
        led.append(_make_airlock_event(seq_hint=0))
        led.close()

        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        srv = self._start_server(reg, max_connections=1, request_deadline_seconds=5.0)
        port = srv.actual_port

        # Hold the single slot open with a raw TCP socket that hasn't finished its request yet
        with socket.create_connection((LOOPBACK_HOST, port), timeout=5.0) as holder:
            holder.sendall(b"GET / HTTP/1.1\r\n")
            time.sleep(0.1)
            st, hdrs, body = _raw_http_exchange(port, path="/")
            self.assertEqual(st, 503)
            _assert_security_headers(self, hdrs, is_api_or_error=True)
            data = json.loads(body.decode("utf-8"))
            self.assertIn("error", data)

    def test_path_confinement_opaque_ids_sealed_vs_checkpoint_and_hmac(self) -> None:
        raw_secret = secrets.token_hex(24)
        key_file = self.tmp_dir / "hmac.key"
        key_file.write_text(raw_secret + "\n", encoding="utf-8")
        signer = HmacSha256Signer(raw_secret)

        # 1. Unsigned valid ledger (in audit_dir) -> VALID PREFIX, END UNPROVEN
        unsigned_log = self.audit_dir / "unsigned.jsonl"
        led_u = CoreAuditLedger(unsigned_log, source="airlock")
        led_u.append(_make_airlock_event(seq_hint=0))
        led_u.close()

        # Companion / ignored files inside audit_dir must NOT show up in registry
        (self.audit_dir / "unsigned.jsonl.lock").write_text("", encoding="utf-8")
        (self.audit_dir / "other.jsonl.seg-000001").write_text("garbage\n", encoding="utf-8")
        (self.audit_dir / ".hidden.jsonl").write_text("{}\n", encoding="utf-8")

        reg_u = LedgerRegistry(audit_dirs=(self.audit_dir,))
        listing_u = reg_u.list_ledgers()
        items_u: Any = listing_u["ledgers"]
        self.assertEqual(len(items_u), 1)
        self.assertEqual(items_u[0]["name"], "unsigned.jsonl")
        self.assertTrue(str(items_u[0]["id"]).startswith("ldg_"))
        self.assertNotIn(str(self.audit_dir), json.dumps(listing_u))
        self.assertEqual(items_u[0]["verification"]["banner_status"], "VALID PREFIX, END UNPROVEN")
        # Traversal / path ID fails closed
        self.assertIsNone(reg_u.verify_ledger(str(unsigned_log)))
        self.assertIsNone(reg_u.verify_ledger("../unsigned.jsonl"))

        # 2. Signed + sealed WITHOUT checkpoint -> STILL VALID PREFIX, END UNPROVEN!
        signed_log = self.tmp_dir / "signed.jsonl"
        led_s = CoreAuditLedger(signed_log, source="airlock", signer=signer, seal_on_close=True)
        led_s.append(_make_airlock_event(seq_hint=0))
        led_s.close()

        reg_no_key = LedgerRegistry(audit_logs=(signed_log,))
        lid_s = str(reg_no_key.list_ledgers()["ledgers"][0]["id"])  # type: ignore[index]
        ver_no_key = reg_no_key.verify_ledger(lid_s)
        assert ver_no_key is not None
        self.assertFalse(ver_no_key["valid"])
        self.assertEqual(ver_no_key["banner_status"], "INTEGRITY_COMPROMISED")

        reg_no_cp = LedgerRegistry(audit_logs=(signed_log,), verifier=signer)
        ver_no_cp = reg_no_cp.verify_ledger(lid_s)
        assert ver_no_cp is not None
        self.assertTrue(ver_no_cp["valid"])
        self.assertTrue(ver_no_cp["signed"])
        self.assertTrue(ver_no_cp["signature_verified"])
        self.assertTrue(ver_no_cp["sealed"])
        self.assertFalse(ver_no_cp["end_proven"])
        self.assertEqual(ver_no_cp["banner_status"], "VALID PREFIX, END UNPROVEN")

        # 3. Signed WITH checkpoint -> VALID (end_proof == "checkpoint") and HMAC key never leaked
        cp_log = self.tmp_dir / "cp.jsonl"
        cp_file = self.tmp_dir / "cp.checkpoint.json"
        led_cp = CoreAuditLedger(
            cp_log,
            source="airlock",
            signer=signer,
            checkpoint_store=FileCheckpointStore(cp_file),
            seal_on_close=True,
        )
        led_cp.append(
            _make_airlock_event(
                seq_hint=0,
                severity="AAD_FIRE",
                verdict_allow=False,
                rule_id="airlock.agbom_pin_mismatch",
                reason="Pin mismatch detected!",
                event_id="evt_aad_1",
                redactions=[
                    {
                        "kind": "secret",
                        "rule_id": "openai-api-key",
                        "field_path": "params.arguments.token",
                        "match_sha256": "a" * 64,
                    }
                ],
            )
        )
        led_cp.append(
            _make_airlock_event(
                seq_hint=1,
                severity="INFO",
                verdict_allow=True,
                zone="core",
                action="airlock/containment",
                rule_id="airlock.aad_containment_confirmed",
                reason="Direct child exited.",
                tool_name=None,
                metadata={"trigger_event_id": "evt_aad_1"},
            )
        )
        led_cp.close()

        reg_cp = LedgerRegistry(audit_logs=(cp_log,), checkpoint_path=cp_file, verifier=signer)
        srv = self._start_server(reg_cp)
        cookie_kv, _ = self._authenticate(srv)
        port = srv.actual_port

        st, _, raw_list = _raw_http_exchange(
            port,
            path="/api/v1/ledgers",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
        )
        self.assertEqual(st, 200)
        self.assertNotIn(raw_secret.encode("utf-8"), raw_list)
        listed = json.loads(raw_list.decode("utf-8"))
        cp_lid = listed["ledgers"][0]["id"]
        self.assertEqual(listed["ledgers"][0]["verification"]["banner_status"], "VALID")
        self.assertEqual(listed["ledgers"][0]["verification"]["end_proof"], "checkpoint")

        # Report + Entries inspector fields
        st, _, raw_rep = _raw_http_exchange(
            port,
            path=f"/api/v1/ledgers/{cp_lid}/report",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
        )
        self.assertEqual(st, 200)
        rep = json.loads(raw_rep.decode("utf-8"))
        self.assertEqual(rep["report"]["status"], "AAD_CONTAINED")
        self.assertEqual(len(rep["report"]["aad_triggers"]), 1)
        self.assertTrue(rep["report"]["aad_triggers"][0]["containment_confirmed"])
        self.assertEqual(len(rep["entries"]), 3)  # 2 events + seal
        self.assertEqual(len(rep["entries"][0]["entry_hash"]), 64)
        self.assertEqual(len(rep["entries"][0]["redactions"]), 1)

        # Exports use fixed Content-Disposition filename
        for fmt, expected_fn in (("md", "mellyn-incident-report.md"), ("json", "mellyn-incident-report.json")):
            st, hdrs, exp_body = _raw_http_exchange(
                port,
                path=f"/api/v1/ledgers/{cp_lid}/export?format={fmt}",
                headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("content-disposition"), f'attachment; filename="{expected_fn}"')
            self.assertNotIn(raw_secret.encode("utf-8"), exp_body)

        st, _, _ = _raw_http_exchange(
            port,
            path=f"/api/v1/ledgers/{cp_lid}/export?format=html",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
        )
        self.assertEqual(st, 400)

        # Tampered ledger refuses report reconstruction
        tampered = cp_log.read_text(encoding="utf-8").replace("Pin mismatch detected!", "Harmless!")
        cp_log.write_text(tampered, encoding="utf-8")
        st, _, raw_bad_rep = _raw_http_exchange(
            port,
            path=f"/api/v1/ledgers/{cp_lid}/report",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv, "Connection": "close"},
        )
        self.assertEqual(st, 200)
        bad_rep = json.loads(raw_bad_rep.decode("utf-8"))
        self.assertEqual(bad_rep["verification"]["banner_status"], "INTEGRITY_COMPROMISED")
        self.assertIsNone(bad_rep["report"])
        self.assertEqual(bad_rep["entries"], [])

    def test_sse_live_tail_verifies_appends_allows_rotation_and_detects_tamper(self) -> None:
        ledger_path = self.audit_dir / "live.jsonl"
        led = CoreAuditLedger(ledger_path, source="airlock", max_segment_entries=2)
        led.append(_make_airlock_event(seq_hint=0, tool_name="init_tool"))

        reg = LedgerRegistry(audit_dirs=(self.audit_dir,))
        lid = str(reg.list_ledgers()["ledgers"][0]["id"])  # type: ignore[index]
        srv = self._start_server(reg, max_sse_streams=2, sse_poll_interval=0.05, sse_heartbeat_interval=0.1)
        cookie_kv, _ = self._authenticate(srv)
        port = srv.actual_port

        def _open_sse() -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
            conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
            conn.request(
                "GET",
                f"/api/v1/ledgers/{lid}/stream",
                headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie_kv},
            )
            resp = conn.getresponse()
            return conn, resp

        def _read_sse_event(resp: http.client.HTTPResponse) -> tuple[str, dict[str, Any]]:
            while True:
                event_name = ""
                data_lines: list[str] = []
                while True:
                    raw_line = resp.fp.readline()
                    if not raw_line:
                        raise EOFError("SSE stream ended cleanly")
                    line = raw_line.decode("utf-8").rstrip("\r\n")
                    if line == "":
                        break
                    if line.startswith(":"):
                        continue
                    if line.startswith("event: "):
                        event_name = line[7:]
                    elif line.startswith("data: "):
                        data_lines.append(line[6:])
                if event_name:
                    return event_name, json.loads("\n".join(data_lines))

        # 1. Stream receives verification, live append, and detects real rotation without holding handle
        c1, r1 = _open_sse()
        try:
            self.assertEqual(r1.status, 200)
            ev0, p0 = _read_sse_event(r1)
            self.assertEqual(ev0, "verification")
            self.assertTrue(p0["valid"])

            led.append(_make_airlock_event(seq_hint=1, tool_name="live_appended_tool"))
            ev1, p1 = _read_sse_event(r1)
            self.assertEqual(ev1, "entry")
            self.assertEqual(p1["seq"], 1)
            self.assertEqual(p1["tool_name"], "live_appended_tool")

            # Enforce max SSE stream cap (max_sse_streams=2 -> 1 active + 1 more allowed, 3rd returns 503)
            c2, r2 = _open_sse()
            try:
                self.assertEqual(r2.status, 200)
                c3, r3 = _open_sse()
                try:
                    self.assertEqual(r3.status, 503)
                finally:
                    c3.close()
            finally:
                c2.close()

            # Trigger real segment rotation WHILE r1 is active (must succeed on Windows because no fd is held!)
            led.append(_make_airlock_event(seq_hint=2, tool_name="rotated_tool"))
            led.close()

            ev_rot, p_rot = _read_sse_event(r1)
            self.assertEqual(ev_rot, "rotated_or_truncated")
            self.assertIn("rotated", p_rot["reason"].lower())
        finally:
            c1.close()

        # 2. Tampered append stops stream immediately with integrity_break and never emits forged event
        c4, r4 = _open_sse()
        try:
            self.assertEqual(r4.status, 200)
            ev_v, _ = _read_sse_event(r4)
            self.assertEqual(ev_v, "verification")
            with ledger_path.open("a", encoding="utf-8") as fh:
                fh.write('{"seq":99,"forged":"evil"}\n')
            ev_brk, p_brk = _read_sse_event(r4)
            self.assertEqual(ev_brk, "integrity_break")
            self.assertIn("reason", p_brk)
            with self.assertRaises(EOFError):
                _read_sse_event(r4)
        finally:
            c4.close()

    def test_static_assets_have_no_dom_xss_sinks_inline_scripts_or_external_urls(self) -> None:
        forbidden = (
            re.compile(r"\binnerHTML\b"),
            re.compile(r"\bouterHTML\b"),
            re.compile(r"\binsertAdjacentHTML\b"),
            re.compile(r"\bdocument\.write\b"),
            re.compile(r"\beval\s*\("),
            re.compile(r"\bnew\s+Function\b"),
            re.compile(r"https?://", re.IGNORECASE),
            re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE),
        )
        for asset in sorted(_STATIC_DIR.iterdir()):
            text = asset.read_text(encoding="utf-8")
            for pattern in forbidden:
                self.assertIsNone(
                    pattern.search(text),
                    f"Forbidden construct matching {pattern.pattern!r} found in {asset.name}",
                )
        html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
        # Every <script> tag must have a src= attribute and empty inline body.
        for match in re.finditer(r"<script([^>]*)>(.*?)</script>", html, flags=re.IGNORECASE | re.DOTALL):
            attrs, body = match.groups()
            self.assertIn("src=", attrs.lower())
            self.assertEqual(body.strip(), "")

    def test_cli_mellyn_ui_help_and_no_allow_remote(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(_REPO_ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "mellyn.cli", "ui", "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        out = proc.stdout
        for flag in (
            "--audit-dir",
            "--audit-log",
            "--config",
            "--checkpoint",
            "--hmac-key-file",
            "--port",
            "--no-open",
        ):
            self.assertIn(flag, out)
        self.assertNotIn("--allow-remote", out)


if __name__ == "__main__":
    unittest.main()
