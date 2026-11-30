"""Fail-closed boundary tests for `mellyn.authorizer`, pinned by the Layer 2 mutation sweep.

They kill logic mutants that survived the existing suites: capability guards that returned "allowed" on an invalid
path, `continue` -> `break` loops that skipped later path arguments, `resources/read` URI checks, a scoped
REQUIRE_APPROVAL rule falling through to the tier default, risk-signal thresholds, grant and constructor bounds,
taint bookkeeping and origin hashing, and the fields every decision writes to the audit ledger.
"""

from __future__ import annotations

import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from mellyn.audit import AuditLogger, hash_untrusted_identifier
from mellyn.authorizer import MAX_GRANT_TTL_SECONDS, MAX_GRANT_USES, Authorizer
from mellyn.models import Decision, RiskSignals, RiskTier, TaintSource, ToolCallRequest, utc_now
from mellyn.policy import PolicyConfig, ScopedRule, ToolCapability
from mellyn.state_store import SqliteStateStore

CANARY = "CANARY_AUTHZ_BOUNDARY_5521"
LONG_SRV = "s" * 70
LONG_TOOL = "t" * 70


def _config(**overrides: Any) -> PolicyConfig:
    base: dict[str, Any] = {
        "tool_risk_tiers": {
            "opt_read": RiskTier.LOW,
            "list_read": RiskTier.LOW,
            "approve_me": RiskTier.LOW,
            "srv/workspace_read": RiskTier.LOW,
            "srv/bound_read": RiskTier.LOW,
            f"srv/{LONG_TOOL}": RiskTier.HIGH,
        },
        "tool_capabilities": {
            "opt_read": ToolCapability(optional_path_read_args=("path",)),
            "list_read": ToolCapability(path_read_list_args=("paths",)),
            "approve_me": ToolCapability(pure=True),
            "srv/bound_read": ToolCapability(path_read_args=("path",)),
        },
        "allowed_mcp_servers": frozenset({"srv", LONG_SRV}),
        "allowed_egress_domains": frozenset({"example.com"}),
        "scoped_rules": (
            ScopedRule("needs_human", "approve_me", Decision.REQUIRE_APPROVAL),
            ScopedRule("allow_staging", "deploy", Decision.ALLOW, arg_equals={"env": ("staging",)}),
            ScopedRule("deny_prod", "deploy", Decision.DENY, arg_equals={"env": ("prod",)}),
        ),
    }
    base.update(overrides)
    return PolicyConfig(**base)


class _AuthzFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for rel in ("CLAUDE.md", "src/a.py", ".env"):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text("x", encoding="utf-8")
        self.authz = self.make()
        self.t0 = utc_now()
        self.sid = self.authz.create_session(now=self.t0)

    def make(self, **kwargs: Any) -> Authorizer:
        config = kwargs.pop("policy_config", None) or _config()
        authz = Authorizer(workspace_root=self.root, policy_config=config, **kwargs)
        self.addCleanup(authz.close)
        return authz

    def decide(self, tool: str, args: dict[str, Any], **kw: Any) -> Decision:
        authz = kw.pop("authz", self.authz)
        sid = kw.pop("sid", self.sid)
        now = kw.pop("now", self.t0)
        return authz.authorize(ToolCallRequest(sid, tool, args, **kw), now=now).decision


class TestCapabilityGuards(_AuthzFixture):
    def test_optional_path_reads_default_to_the_root_and_are_checked_as_reads(self) -> None:
        for args in ({}, {"path": "src/a.py"}, {"path": "CLAUDE.md"}):
            with self.subTest(args=args):
                self.assertEqual(self.decide("opt_read", args), Decision.ALLOW)
        for args in ({"path": ".env"}, {"path": "../outside"}, {"path": 5}):
            with self.subTest(args=args):
                self.assertEqual(self.decide("opt_read", args), Decision.DENY)

    def test_path_lists_must_be_non_empty_lists_of_readable_paths(self) -> None:
        self.assertEqual(self.decide("list_read", {"paths": ["src/a.py", "CLAUDE.md"]}), Decision.ALLOW)
        self.assertEqual(self.decide("list_read", {"paths": ("src/a.py",)}), Decision.ALLOW)
        for args in ({"paths": ["src/a.py", ".env"]}, {"paths": []}, {"paths": "src/a.py"}, {}):
            with self.subTest(args=args):
                self.assertEqual(self.decide("list_read", args), Decision.DENY)

    def test_bound_read_arguments_are_not_rechecked_as_writes(self) -> None:
        # Default capability on an MCP server: its bound "path" is a read; other path-like args are writes.
        self.assertEqual(self.decide("workspace_read", {"path": "CLAUDE.md"}, mcp_server="srv"), Decision.ALLOW)
        self.assertEqual(
            self.decide("workspace_read", {"path": "src/a.py", "dest": "CLAUDE.md"}, mcp_server="srv"), Decision.DENY
        )
        # An explicit binding is trusted as written: no name-based guessing on top of it.
        self.assertEqual(
            self.decide("bound_read", {"path": "CLAUDE.md", "dest": "CLAUDE.md"}, mcp_server="srv"), Decision.ALLOW
        )

    def test_unbound_path_guessing_checks_every_argument_and_element(self) -> None:
        for args in ({"note": "x", "path": ".env"}, {"path": [5, ".env"]}, {"note": 1, "dest": "CLAUDE.md"}):
            with self.subTest(args=args):
                self.assertEqual(self.decide("unbound_tool", args), Decision.DENY)
        self.assertEqual(self.decide("unbound_tool", {"path": ["src/a.py", 5]}), Decision.REQUIRE_APPROVAL)

    def test_url_arguments_are_egress_checked_on_unbound_tools(self) -> None:
        self.assertEqual(self.decide("unbound_tool", {"url": "http://169.254.169.254/"}), Decision.DENY)
        self.assertEqual(self.decide("unbound_tool", {"url": "https://api.example.com/x"}), Decision.REQUIRE_APPROVAL)
        self.assertEqual(self.decide("approve_me", {"url": "https://evil.test/"}), Decision.DENY)


class TestResourceUris(_AuthzFixture):
    def check(self, uri: object) -> bool:
        return self.authz._check_resource_uri(uri)[0]

    def test_bad_resource_uris_fail_closed(self) -> None:
        env_uri = (self.root / ".env").as_uri()
        ok_uri = (self.root / "src" / "a.py").as_uri()
        for uri in (
            None,
            5,
            "",
            "   ",
            "custom://host/x\n",
            "http://[::1",
            "no-scheme-here",
            "https://user@example.com/x",
            "custom://@host/x",
            "custom://host:/x",
            "custom://host:0/x",
            "custom://[::1]:/x",
            "https://evil.test/x",
            env_uri,
            ok_uri + "?x=1",
            ok_uri + "#frag",
            ok_uri + "?",
            ok_uri.replace("file://", "file://remote.example", 1),
            ok_uri.replace("file://", "file://localhost:8080", 1),
        ):
            with self.subTest(uri=uri):
                self.assertFalse(self.check(uri))

    def test_good_resource_uris_pass(self) -> None:
        claude_uri = (self.root / "CLAUDE.md").as_uri()
        for uri in (
            "custom://host/x",
            "custom://host:1/x",
            "custom://[::1]/x",
            "https://api.example.com/x",
            claude_uri,
            claude_uri.replace("file://", "file://LOCALHOST", 1),
        ):
            with self.subTest(uri=uri):
                self.assertTrue(self.check(uri), self.authz._check_resource_uri(uri)[1])


class TestDecisionsAndSignals(_AuthzFixture):
    def test_a_scoped_approval_rule_overrides_a_low_tier(self) -> None:
        self.assertEqual(self.decide("approve_me", {}), Decision.REQUIRE_APPROVAL)

    def test_dlp_signal_escalates_or_denies(self) -> None:
        dlp = RiskSignals(dlp_secret_detected=True)
        self.assertEqual(self.decide("opt_read", {}, signals=dlp), Decision.DENY)
        lenient = self.make(policy_config=_config(deny_on_dlp_secret=False))
        sid = lenient.create_session(now=self.t0)
        self.assertEqual(self.decide("opt_read", {}, authz=lenient, sid=sid, signals=dlp), Decision.REQUIRE_APPROVAL)
        self.assertEqual(self.decide("approve_me", {}, authz=lenient, sid=sid, signals=dlp), Decision.REQUIRE_APPROVAL)

    def test_injection_thresholds_are_inclusive(self) -> None:
        for score, expected in ((0.69, Decision.ALLOW), (0.70, Decision.REQUIRE_APPROVAL), (0.90, Decision.DENY)):
            with self.subTest(score=score):
                self.assertEqual(self.decide("opt_read", {}, signals=RiskSignals(injection_score=score)), expected)

    def test_an_escalated_call_neither_reports_nor_spends_its_grant(self) -> None:
        args = {"path": "src/a.py"}
        self.authz.issue_grant(
            session_id=self.sid, tool_name="unbound_tool", arguments=args, approved_by="h", now=self.t0
        )
        escalated = self.authz.authorize(
            ToolCallRequest(self.sid, "unbound_tool", args, signals=RiskSignals(injection_score=0.95)), now=self.t0
        )
        self.assertEqual((escalated.decision, escalated.grant_id), (Decision.DENY, None))
        allowed = self.authz.authorize(ToolCallRequest(self.sid, "unbound_tool", args), now=self.t0)
        self.assertEqual(allowed.decision, Decision.ALLOW)
        self.assertIsNotNone(allowed.grant_id)

    def test_a_grant_spent_concurrently_falls_back_to_approval(self) -> None:
        args = {"path": "src/a.py"}
        self.authz.issue_grant(
            session_id=self.sid, tool_name="unbound_tool", arguments=args, approved_by="h", now=self.t0
        )
        with mock.patch.object(self.authz._state, "consume_grant", return_value=False):
            raced = self.authz.authorize(ToolCallRequest(self.sid, "unbound_tool", args), now=self.t0)
        self.assertEqual((raced.decision, raced.grant_id), (Decision.REQUIRE_APPROVAL, None))
        self.assertIn("already consumed or expired", raced.reasons[-1])


class TestBounds(_AuthzFixture):
    def test_constructor_limits_must_be_positive(self) -> None:
        for kwargs in ({"session_ttl_seconds": 0}, {"max_sessions": 0}, {"max_taint_sample": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.make(**kwargs)
        authz = self.make(session_ttl_seconds=1, max_sessions=1, max_taint_sample=1)
        self.assertEqual((authz.session_ttl_seconds, authz.max_sessions, authz.max_taint_sample), (1, 1, 1))
        self.assertIsNone(self.make(session_ttl_seconds=None).session_ttl_seconds)

    def test_sessions_expire_after_their_ttl(self) -> None:
        authz = self.make(session_ttl_seconds=60)
        sid = authz.create_session(now=self.t0)
        self.assertNotEqual(
            self.decide("opt_read", {}, authz=authz, sid=sid, now=self.t0 + timedelta(seconds=30)), Decision.DENY
        )
        later = authz.authorize(ToolCallRequest(sid, "opt_read", {}), now=self.t0 + timedelta(seconds=120))
        self.assertEqual(later.decision, Decision.DENY)
        self.assertIn("Unknown session", later.reasons[0])

    def test_grant_bounds_are_inclusive_and_default_to_fifteen_minutes(self) -> None:
        grant = self.authz.issue_grant(session_id=self.sid, tool_name="x", arguments={}, approved_by="h", now=self.t0)
        self.assertEqual((grant.expires_at, grant.max_uses), (self.t0 + timedelta(seconds=900), 1))
        top = self.authz.issue_grant(
            session_id=self.sid,
            tool_name="x",
            arguments={},
            approved_by="h",
            ttl_seconds=MAX_GRANT_TTL_SECONDS,
            max_uses=MAX_GRANT_USES,
            mcp_server="srv",
            mcp_method="resources/read",
            now=self.t0,
        )
        self.assertEqual((top.max_uses, top.mcp_server, top.mcp_method), (MAX_GRANT_USES, "srv", "resources/read"))
        for kwargs in (
            {"ttl_seconds": 0},
            {"ttl_seconds": MAX_GRANT_TTL_SECONDS + 1},
            {"max_uses": 0},
            {"max_uses": MAX_GRANT_USES + 1},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.authz.issue_grant(session_id=self.sid, tool_name="x", arguments={}, approved_by="h", **kwargs)


class TestTaint(_AuthzFixture):
    def test_unknown_sessions_cannot_be_tainted_or_counted(self) -> None:
        with self.assertRaises(KeyError):
            self.authz.mark_tainted("ses_unknown", TaintSource("issue", "x"))
        self.assertFalse(
            self.authz.record_tool_result_taint(ToolCallRequest("ses_unknown", "workspace_read", {}, mcp_server="srv"))
        )
        self.assertEqual(
            (self.authz.get_taint_count("ses_unknown"), self.authz.get_taint_sources("ses_unknown")), (0, ())
        )
        self.assertFalse(self.authz.record_tool_result_taint(ToolCallRequest(self.sid, "opt_read", {})))
        self.assertEqual(self.authz.get_taint_count(self.sid), 0)

    def test_taint_origins_name_known_identifiers_and_hash_unknown_ones(self) -> None:
        cases = (
            (ToolCallRequest(self.sid, "workspace_read", {}, mcp_server="srv"), "srv:workspace_read"),
            (
                ToolCallRequest(self.sid, "zz_unknown", {}, mcp_server="srv"),
                f"srv:{hash_untrusted_identifier('untrusted_tool', 'zz_unknown')}",
            ),
            (
                ToolCallRequest(self.sid, "workspace_read", {}, mcp_server="other_srv"),
                f"{hash_untrusted_identifier('untrusted_srv', 'other_srv')}:workspace_read",
            ),
            (ToolCallRequest(self.sid, LONG_TOOL, {}, mcp_server=LONG_SRV), f"{LONG_SRV[:64]}:{LONG_TOOL[:64]}"),
            (ToolCallRequest(self.sid, "http_fetch", {}), "local:http_fetch"),
        )
        for request, origin in cases:
            with self.subTest(origin=origin):
                self.assertTrue(self.authz.record_tool_result_taint(request, now=self.t0))
                self.assertEqual(self.authz.get_taint_sources(self.sid)[-1].origin, origin)
                self.assertEqual(self.authz.get_taint_sources(self.sid)[-1].recorded_at, self.t0)
        self.assertEqual(self.authz.get_taint_count(self.sid), len(cases))

    def test_marked_taint_is_bounded_scrubbed_and_keeps_its_time(self) -> None:
        authz = self.make(audit_logger=AuditLogger(canary_tokens=[CANARY]))
        sid = authz.create_session(now=self.t0)
        when = self.t0 - timedelta(minutes=5)
        with mock.patch.object(authz.audit, "record_taint", wraps=authz.audit.record_taint) as recorded:
            authz.mark_tainted(sid, TaintSource("k" * 70, f"issue {CANARY}", recorded_at=when), now=self.t0)
        [source] = authz.get_taint_sources(sid)
        self.assertEqual((source.source_type, source.recorded_at), ("k" * 64, when))
        self.assertNotIn(CANARY, source.origin)
        entries = recorded.call_args.kwargs["taint_sources"]
        self.assertNotIn(CANARY, " ".join(entries))
        self.assertEqual(recorded.call_args.kwargs["taint_count"], 1)
        self.assertIn(entries[-1], recorded.call_args.kwargs["reason"])


class TestAuditFields(_AuthzFixture):
    def recorded(self, request: ToolCallRequest, authz: Authorizer | None = None) -> tuple[Any, dict[str, Any]]:
        authz = authz or self.authz
        with mock.patch.object(authz.audit, "record", wraps=authz.audit.record) as record:
            result = authz.authorize(request, now=self.t0)
        return result, record.call_args.kwargs

    def test_unknown_session_audit_fields(self) -> None:
        self.authz.mark_tainted(self.sid, TaintSource("issue", "x"), now=self.t0)
        result, kw = self.recorded(ToolCallRequest("ses_nope", "opt_read", {}))
        self.assertEqual(result.decision, Decision.DENY)
        self.assertTrue(result.audit_id)
        self.assertEqual(result.audit_id, kw.get("audit_id", result.audit_id))
        self.assertEqual((kw["tainted"], kw["taint_count"], kw["session_known"]), (False, 0, False))

    def test_every_decision_path_records_identity_taint_and_rule(self) -> None:
        result, kw = self.recorded(ToolCallRequest(self.sid, "workspace_read", {"path": "src/a.py"}, mcp_server="srv"))
        self.assertEqual(result.decision, Decision.ALLOW)
        self.assertEqual(
            (
                kw["mcp_server"],
                kw["arguments"],
                kw["taint_count"],
                kw["session_known"],
                kw["tool_known"],
                kw["server_known"],
            ),
            ("srv", {"path": "src/a.py"}, 1, True, True, True),
        )
        self.assertEqual(self.authz.get_taint_count(self.sid), 1)
        _, kw = self.recorded(ToolCallRequest(self.sid, "opt_read", {"path": ".env"}))
        self.assertEqual((kw["decision"], kw["tainted"], kw["taint_count"]), (Decision.DENY, True, 1))
        result, kw = self.recorded(ToolCallRequest(self.sid, "deploy", {"env": "prod"}))
        self.assertEqual((result.decision, result.policy_id), (Decision.DENY, "deny_prod"))
        self.assertEqual((kw["policy_id"], kw["taint_count"]), ("deny_prod", 1))
        clean = self.authz.create_session(now=self.t0)
        result, kw = self.recorded(ToolCallRequest(clean, "deploy", {"env": "staging"}))
        self.assertEqual(
            (result.decision, result.policy_id, kw["policy_id"]), (Decision.ALLOW, "allow_staging", "allow_staging")
        )
        self.authz.issue_grant(session_id=clean, tool_name="unbound_tool", arguments={}, approved_by="h", now=self.t0)
        result, kw = self.recorded(ToolCallRequest(clean, "unbound_tool", {}))
        self.assertEqual((result.decision, kw["grant_id"]), (Decision.ALLOW, result.grant_id))
        self.assertTrue(result.grant_id)
        _, kw = self.recorded(ToolCallRequest(self.sid, "zz_unknown", {}, mcp_server="srv"))
        self.assertEqual((kw["server_known"], kw["tool_known"]), (True, False))
        _, kw = self.recorded(ToolCallRequest(self.sid, "workspace_read", {}, mcp_server="other_srv"))
        self.assertEqual((kw["server_known"], kw["tool_known"]), (False, False))

    def test_approval_decisions_pass_every_field_to_the_ledger(self) -> None:
        fields = {
            "session_id": self.sid,
            "tool_name": "send",
            "mcp_server": "srv",
            "arguments": {"to": "a@x.io"},
            "decision": "approval_granted",
            "risk_tier": "high",
            "tainted": True,
            "taint_sources": ("issue:x",),
            "reasons": ("ok",),
            "grant_id": "grt_1",
            "policy_id": "approvals.custom",
        }
        with mock.patch.object(
            self.authz.audit, "record_approval_decision", wraps=self.authz.audit.record_approval_decision
        ) as rec:
            self.authz.record_approval_decision(**fields)
        self.assertEqual(rec.call_args.kwargs, fields)
        with mock.patch.object(
            self.authz.audit, "record_approval_decision", wraps=self.authz.audit.record_approval_decision
        ) as rec:
            self.authz.record_approval_decision(**{k: v for k, v in fields.items() if k != "policy_id"})
        self.assertEqual(rec.call_args.kwargs["policy_id"], "approvals.human")


class TestOwnedFiles(unittest.TestCase):
    def test_the_ledger_and_state_database_are_write_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            logger, handle = AuditLogger.open_chained(root / "audit.jsonl")
            store = SqliteStateStore(root / "state.db")
            authz = Authorizer(
                workspace_root=root, audit_logger=logger, state_store=store, owned_files=((root / "p.toml", ("",)),)
            )
            try:
                for rel in ("audit.jsonl", "audit.jsonl.lock", "state.db", "state.db-wal", "p.toml"):
                    with self.subTest(rel=rel):
                        self.assertFalse(authz.path_guard.validate_path(rel, is_write=True)[0])
                self.assertTrue(authz.path_guard.validate_path("other.txt", is_write=True)[0])
            finally:
                authz.close()
                handle.close()


if __name__ == "__main__":
    unittest.main()
