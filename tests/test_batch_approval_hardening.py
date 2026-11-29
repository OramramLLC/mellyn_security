"""Regression tests for batch-approval atomicity, approver-terminal escaping, and bounded target extraction."""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
for _p in (REPO_ROOT, SRC_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from mellyn import (  # noqa: E402
    Authorizer,
    CredentialConfig,
    Decision,
    Role,
    ToolCallRequest,
    parse_policy_dict,
)
from mellyn.approvals import (  # noqa: E402
    MAX_SENSITIVE_TARGET_CHARS,
    ApprovalHTTPServer,
    BatchDecisionItem,
    BatchNotFoundError,
    PendingApprovals,
    extract_sensitive_targets,
)
from mellyn.approve import format_pending_item, terminal_safe  # noqa: E402
from mellyn.audit import AuditLogger  # noqa: E402
from mellyn.credentials import key_digest  # noqa: E402
from mellyn.models import ApprovalGrant, utc_now  # noqa: E402
from mellyn.state_store import InMemoryStateStore, SqliteStateStore  # noqa: E402

CANARY = "CANARY_HARDEN_7731"


def _policy() -> Any:
    return parse_policy_dict(
        {
            "allowed_mcp_servers": ["mail"],
            "tool_risk_tiers": {"send_email": "medium"},
            "tool_capabilities": {"send_email": {"pure": True}},
        }
    )


def _call(session_id: str, to: str) -> ToolCallRequest:
    return ToolCallRequest(session_id=session_id, tool_name="send_email", mcp_server="mail", arguments={"to": to})


class TestBatchIsAllOrNothing(unittest.TestCase):
    def _run_ended_session_batch(self, state_store: Any, root: Path) -> None:
        logger, handle = AuditLogger.open_chained(root / "audit.jsonl")
        self.addCleanup(handle.close)
        authorizer = Authorizer(
            workspace_root=root,
            policy_config=_policy(),
            audit_logger=logger,
            session_ttl_seconds=600,
            state_store=state_store,
        )
        self.addCleanup(authorizer.close)
        approvals = PendingApprovals(authorizer)
        t0 = utc_now()
        live = authorizer.create_session(now=t0)
        ended = authorizer.create_session(now=t0)
        held = []
        for sid, to in ((live, "a@x.io"), (ended, "b@x.io"), (live, "c@x.io")):
            req = _call(sid, to)
            held.append((approvals.add(req, authorizer.authorize(req, now=t0), now=t0), sid, to))
        authorizer.authorize(_call(live, "keepalive@x.io"), now=t0 + timedelta(seconds=500))
        batch_time = t0 + timedelta(seconds=700)  # `ended` has idled out; `live` has not
        self.assertTrue(authorizer.has_session(live, now=batch_time))
        self.assertFalse(authorizer.has_session(ended, now=batch_time))

        with self.assertRaises(BatchNotFoundError):
            approvals.apply_batch(
                [BatchDecisionItem(p.approval_id, "approve", p.arguments_sha256) for p, _, _ in held],
                approved_by="reviewer",
                now=batch_time,
            )

        # Nothing left the queue, no grant exists, and no decision was written to the ledger.
        self.assertEqual(
            {p.approval_id for p, _, _ in held},
            {p.approval_id for p in approvals.list(now=batch_time)},
        )
        self.assertEqual(state_store.active_grants_snapshot(), {})
        for to in ("a@x.io", "c@x.io"):
            self.assertEqual(authorizer.authorize(_call(live, to), now=batch_time).decision, Decision.REQUIRE_APPROVAL)
        events = [json.loads(line)["event"] for line in (root / "audit.jsonl").read_text("utf-8").splitlines() if line]
        self.assertFalse([e for e in events if e.get("event_type") == "approval_decision"])

    def _tmp_root(self) -> Path:
        # Registered first so it is removed last, after the ledger and database handles close (Windows).
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_ended_session_in_batch_applies_nothing_in_memory(self) -> None:
        self._run_ended_session_batch(InMemoryStateStore(), self._tmp_root())

    def test_ended_session_in_batch_applies_nothing_sqlite(self) -> None:
        root = self._tmp_root()
        self._run_ended_session_batch(SqliteStateStore(root / "state.db"), root)

    def test_store_issue_grants_is_all_or_nothing(self) -> None:
        root = self._tmp_root()
        now = utc_now()
        for store in (InMemoryStateStore(), SqliteStateStore(root / "state.db")):
            with self.subTest(store=type(store).__name__):
                self.addCleanup(store.close)
                store.create_session("ses_known", now=now, session_ttl_seconds=600, max_sessions=10)

                def grant(session_id: str, grant_id: str) -> ApprovalGrant:
                    return ApprovalGrant(
                        grant_id=grant_id,
                        session_id=session_id,
                        tool_name="send_email",
                        mcp_server="mail",
                        arguments_json="{}",
                        approved_by="reviewer",
                        expires_at=now + timedelta(seconds=60),
                        max_uses=1,
                    )

                with self.assertRaises(KeyError):
                    store.issue_grants(
                        [grant("ses_known", "grt_first"), grant("ses_missing", "grt_second")],
                        now=now,
                        session_ttl_seconds=600,
                    )
                self.assertEqual(store.active_grants_snapshot(), {})

    def test_http_batch_returns_404_and_keeps_queue_when_grant_issue_fails(self) -> None:
        root = self._tmp_root()
        logger, handle = AuditLogger.open_chained(root / "audit.jsonl")
        self.addCleanup(handle.close)
        authorizer = Authorizer(workspace_root=root, policy_config=_policy(), audit_logger=logger)
        self.addCleanup(authorizer.close)
        approvals = PendingApprovals(authorizer)
        pepper, key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        credentials = CredentialConfig.from_env(
            {"MELLYN_API_KEY_PEPPER": pepper, "MELLYN_APPROVER_KEY_DIGEST": key_digest(key, pepper)},
            roles=frozenset({Role.APPROVER}),
        )
        server = ApprovalHTTPServer(approvals, credentials)
        server.start_in_background()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        sid = authorizer.create_session()
        held = [approvals.add(req, authorizer.authorize(req)) for req in (_call(sid, "a@x.io"), _call(sid, "b@x.io"))]

        body = {
            "approved_by": "reviewer",
            "decisions": [
                {"approval_id": p.approval_id, "action": "approve", "arguments_sha256": p.arguments_sha256}
                for p in held
            ],
        }
        request = urllib.request.Request(  # noqa: S310 - loopback test server
            server.url + "/v1/pending/batch",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-Mellyn-API-Key": key},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with mock.patch.object(authorizer, "issue_grants", side_effect=KeyError("Unknown session")):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(request, timeout=10)
        with ctx.exception as exc:
            self.assertEqual(exc.code, 404)
            self.assertIn("nothing was applied", json.loads(exc.read())["error"])
        self.assertEqual(len(approvals.list()), 2)


class TestApproverTerminalEscaping(unittest.TestCase):
    def test_agent_text_cannot_carry_terminal_controls(self) -> None:
        hostile = "boss@corp.io\x1b[2K\r\x9b1A‮ "
        item = {
            "approval_id": "apr_abcdefgh12",
            "session_id": "ses_x",
            "mcp_server": "mail",
            "tool_name": "send_email",
            "risk_tier": "high",
            "tainted": True,
            "taint_sources": [f"tool_result:{hostile}"],
            "sensitive_targets": [f"to={hostile}"],
            "arguments_sha256": "0" * 64,
            "arguments": {"to": hostile},
            "reasons": [f"held {hostile}"],
        }
        rendered = "\n".join(format_pending_item(item, goal="email someone"))
        for raw in ("\x1b", "\x9b", "\r", "‮", " "):
            self.assertNotIn(raw, rendered)
        self.assertIn("\\x1b", rendered)
        self.assertIn("\\u202e", rendered)
        self.assertIn("[! UNSEEN IN GOAL]", rendered)
        self.assertEqual(terminal_safe("plain café text"), "plain café text")


class TestSensitiveTargetExtraction(unittest.TestCase):
    def test_long_arguments_scan_in_linear_time(self) -> None:
        for value in ("a" * 60_000, "a." * 30_000, "a@" + "a" * 60_000, "x" + "@a" * 30_000):
            start = time.perf_counter()
            extract_sensitive_targets({"body": value})
            self.assertLess(time.perf_counter() - start, 0.5)

    def test_entries_are_bounded_and_scrubbed_before_the_cut(self) -> None:
        # "to=" plus this prefix puts the canary across the cut, so cutting first would leave "CANARY_" visible.
        value = "a" * (MAX_SENSITIVE_TARGET_CHARS - 24) + CANARY + "tail"
        entries = extract_sensitive_targets(
            {"to": value, "cc": "z " + "b" * 50_000},
            scrub=lambda text: text.replace(CANARY, "[REDACTED]"),
        )
        self.assertTrue(entries)
        for entry in entries:
            self.assertLessEqual(len(entry), MAX_SENSITIVE_TARGET_CHARS)
            self.assertNotIn(CANARY[:6], entry)

    def test_alphanumeric_iban_is_extracted_from_free_text(self) -> None:
        entries = extract_sensitive_targets({"note": "pay GB29NWBK60161331926819 today"})
        self.assertIn("note=GB29NWBK60161331926819", entries)


if __name__ == "__main__":
    unittest.main()
