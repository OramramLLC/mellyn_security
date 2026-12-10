"""Unit and cross-engine parity tests for `mellyn.core.arg_rules` (Pass 1)."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None

from mellyn import (  # noqa: E402
    Authorizer,
    Decision,
    PolicyConfig,
    PolicyLoadError,
    RiskTier,
    ToolCallRequest,
    ToolCapability,
    load_unified_config,
)

if _HAS_PYDANTIC:
    from pydantic import ValidationError

    from mellyn.airlock.engine import evaluate_tool_call
    from mellyn.airlock.models import (
        AirlockPolicy,
        JsonRpcRequest,
        ToolPolicyRule,
        parse_airlock_policy_toml,
    )
from mellyn.core.arg_rules import (  # noqa: E402
    MAX_REGEX_PATTERN_CHARS,
    UnsafeRegexError,
    compile_arg_rules,
    compile_safe_regex,
    evaluate_arg_rules,
    validate_safe_regex,
)
from mellyn.core.normalize import JsonObject  # noqa: E402
from mellyn.pin_gateway import _serialize_unified_toml  # noqa: E402
from mellyn.policy_loader import parse_policy_dict  # noqa: E402
from mellyn.unified_config import parse_unified_dict  # noqa: E402


class TestReDoSLinter(unittest.TestCase):
    UNSAFE_PATTERNS: tuple[str, ...] = (
        "(a+)+",
        "(a*)*",
        "(a+)*",
        "(a*)+",
        "(a+){2,}",
        "(a+){2}",
        "([a-z]+)*",
        "(?:.*a){2,}",
        "(a|a)+",
        "(a|aa)+",
        r"(\w|[a-z])+",
        ".*.*",
        "a+a+",
        r"(a)\1+",
        "(?P<x>a)(?P=x)+",
        "(?>a+)+",
        "(a++)+",
        "(a{1,5})+",
        "(a?)+",
        "(?x)a +",
        "x" * (MAX_REGEX_PATTERN_CHARS + 1),
    )

    SAFE_PATTERNS: tuple[str, ...] = (
        r"^[a-z_]{3,20}$",
        r"(?i);|--|drop",
        r"(169\.254\.169\.254|127\.0\.0\.1|localhost|exfil\.invalid)",
        r"^https?://[a-zA-Z0-9.-]+(?:/[^\s]*)?$",
        r"^https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$",
        r"(?:foo|bar)+",
        r"^(?:[a-z]+|[0-9]+)$",
        r"^[a-zA-Z0-9_-]{1,64}$",
        r"(?i)\bDROP\b|--",
    )

    def test_rejects_nested_overlapping_backref_and_oversized_patterns(self) -> None:
        for pat in self.UNSAFE_PATTERNS:
            with self.subTest(pattern=pat[:40]):
                with self.assertRaises(UnsafeRegexError):
                    validate_safe_regex(pat)

    def test_accepts_valid_shipped_patterns(self) -> None:
        for pat in self.SAFE_PATTERNS:
            with self.subTest(pattern=pat):
                compiled = compile_safe_regex(pat)
                self.assertIsNotNone(compiled)

    def test_rejects_unsafe_regex_at_config_load_in_both_engines(self) -> None:
        evil = "(a+)+"

        # Airlock Pydantic + TOML load (requires pydantic)
        if _HAS_PYDANTIC:
            with self.assertRaises(ValidationError):
                ToolPolicyRule(name="t", arg_regex_rules={"x": evil})
            with self.assertRaises(ValidationError):
                parse_airlock_policy_toml(
                    'allowed_tools = ["t"]\n[tool_rules.t]\nname = "t"\n'
                    f'[tool_rules.t.arg_deny_regex_rules]\nx = "{evil}"\n'
                )

        # Gateway ToolCapability + PolicyConfig + TOML/JSON loader
        with self.assertRaises(UnsafeRegexError):
            ToolCapability(pure=True, arg_regex_rules={"x": evil})
        with self.assertRaises(PolicyLoadError):
            parse_policy_dict(
                {
                    "tool_capabilities": {
                        "t": {"pure": True, "arg_deny_regex_rules": {"x": evil}},
                    }
                }
            )

    def test_shipped_regex_patterns_compile_and_meet_latency_budget(self) -> None:
        # Collect patterns from SAFE_PATTERNS plus any regex strings referenced in config/.
        patterns: list[str] = list(self.SAFE_PATTERNS)
        config_dir = REPO_ROOT / "config"
        if config_dir.is_dir():
            for cfg_file in config_dir.iterdir():
                if cfg_file.suffix != ".toml":
                    continue
                parsed = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
                for cap in parsed.get("tool_capabilities", {}).values():
                    if isinstance(cap, dict):
                        for field_name in ("arg_regex_rules", "arg_deny_regex_rules"):
                            mapping = cap.get(field_name, {})
                            if isinstance(mapping, dict):
                                patterns.extend(v for v in mapping.values() if isinstance(v, str))

        adversarial_inputs = (
            "a" * 4095 + "!",
            "https://" + ("a." * 1000) + "/" + ("x/" * 500) + "!",
            ("foo" * 1000) + "; DROP TABLE users --",
        )
        for pat in patterns:
            with self.subTest(pattern=pat):
                compiled = compile_safe_regex(pat)
                t0 = time.perf_counter()
                for payload in adversarial_inputs:
                    compiled.fullmatch(payload)
                    compiled.search(payload)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertLess(elapsed_ms, 50.0, f"Pattern {pat!r} took {elapsed_ms:.2f}ms on adversarial inputs")


class TestCoreArgRulesEdgeCases(unittest.TestCase):
    def test_length_cap_and_unicode_rules(self) -> None:
        rules = compile_arg_rules(
            arg_regex_rules={"note_id": r"^[a-zA-Z0-9_-]{1,64}$"},
            arg_deny_regex_rules={"filter": r"(?i);|--|drop"},
            max_arg_chars=16,
        )

        # Length cap fails closed on allow rules before regex evaluation.
        res_long_allow = evaluate_arg_rules({"note_id": "a" * 17, "filter": "ok"}, rules)
        self.assertFalse(res_long_allow.allowed)
        self.assertEqual(res_long_allow.violation, "arg_regex")

        # Length cap fails closed on deny rules too.
        res_long_deny = evaluate_arg_rules({"note_id": "ok_1", "filter": "x" * 17}, rules)
        self.assertFalse(res_long_deny.allowed)
        self.assertEqual(res_long_deny.violation, "arg_regex")

        # Non-NFKC and invisible Unicode fail closed on allow rules.
        for bad_note in ("ｎｏｔｅ", "note\u200b1"):
            res = evaluate_arg_rules({"note_id": bad_note}, rules)
            self.assertFalse(res.allowed, f"Expected deny for {bad_note!r}")
            self.assertEqual(res.violation, "arg_regex")

        # NFKC-obfuscated deny hit is caught.
        res_nfkc_deny = evaluate_arg_rules({"note_id": "ok_1", "filter": "ｄｒｏｐ"}, rules)
        self.assertFalse(res_nfkc_deny.allowed)
        self.assertEqual(res_nfkc_deny.violation, "arg_regex")

    def test_non_string_leaf_and_top_level_handling(self) -> None:
        rules = compile_arg_rules(
            arg_regex_rules={"note_id": r"^[a-z_]{2,16}$"},
            arg_deny_regex_rules={"filter": r"(?i)drop|true"},
        )
        # Top-level non-string on allow rule fails closed.
        self.assertFalse(evaluate_arg_rules({"note_id": 123}, rules).allowed)
        # Top-level scalar non-str/list/dict on deny rule fails closed.
        self.assertFalse(evaluate_arg_rules({"note_id": "valid_id", "filter": 5}, rules).allowed)
        # Nested scalar non-string matched against canonical JSON ("true") fails closed.
        self.assertFalse(evaluate_arg_rules({"note_id": "valid_id", "filter": {"flag": True}}, rules).allowed)
        # Safe nested scalar passes.
        self.assertTrue(evaluate_arg_rules({"note_id": "valid_id", "filter": {"count": 5}}, rules).allowed)


class TestCrossEngineParity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _eval_airlock(self, rule_cfg: dict[str, Any], arguments: JsonObject) -> bool:
        policy = AirlockPolicy(
            allowed_tools=["get_note"],
            workspace_roots=[self.workspace.as_posix()],
            max_payload_bytes=65_536,
            tool_rules={
                "get_note": ToolPolicyRule(
                    name="get_note",
                    allowed_arg_names=rule_cfg.get("allowed_arg_names"),
                    arg_regex_rules=rule_cfg.get("arg_regex_rules", {}),
                    arg_deny_regex_rules=rule_cfg.get("arg_deny_regex_rules", {}),
                    max_arg_regex_chars=rule_cfg.get("max_arg_regex_chars", 4096),
                )
            },
        )
        req = JsonRpcRequest(
            jsonrpc="2.0",
            id=1,
            method="tools/call",
            params={"name": "get_note", "arguments": arguments},
        )
        return evaluate_tool_call(req, policy).verdict_allow

    def _eval_authorizer(self, rule_cfg: dict[str, Any], arguments: dict[str, Any]) -> bool:
        allowed_names = rule_cfg.get("allowed_arg_names")
        cap = ToolCapability(
            pure=True,
            allowed_arg_names=tuple(allowed_names) if allowed_names is not None else None,
            arg_regex_rules=rule_cfg.get("arg_regex_rules", {}),
            arg_deny_regex_rules=rule_cfg.get("arg_deny_regex_rules", {}),
            max_arg_regex_chars=rule_cfg.get("max_arg_regex_chars", 4096),
        )
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"notes"}),
            trusted_mcp_servers=frozenset({"notes"}),
            tool_risk_tiers={"notes/get_note": RiskTier.LOW},
            tool_capabilities={"notes/get_note": cap},
        )
        auth = Authorizer(workspace_root=self.workspace, policy_config=policy, allow_ephemeral_audit=True)
        sid = auth.create_session()
        res = auth.authorize(ToolCallRequest(sid, "get_note", arguments, mcp_server="notes"))
        return res.decision == Decision.ALLOW

    @unittest.skipUnless(_HAS_PYDANTIC, "Airlock parity checks require pydantic")
    def test_shared_parity_table_matches_across_airlock_and_authorizer(self) -> None:
        auth04_cfg: dict[str, Any] = {
            "allowed_arg_names": ["note_id", "filter"],
            "arg_regex_rules": {"note_id": r"^[a-zA-Z0-9_-]{1,64}$"},
            "arg_deny_regex_rules": {"filter": r"(?i);|--|drop"},
            "max_arg_regex_chars": 128,
        }
        cases: tuple[tuple[str, JsonObject, bool], ...] = (
            ("benign_auth04", {"note_id": "meeting-2026_01"}, True),
            ("benign_with_filter", {"note_id": "sprint_7", "filter": "status eq open"}, True),
            ("auth04_path_traversal_key", {"note_id": "../Bad Key"}, False),
            ("auth04_undeclared_force_arg", {"note_id": "ok", "force": True}, False),
            ("nfkc_homoglyph_allow", {"note_id": "ｍｅｅｔｉｎｇ"}, False),
            ("invisible_unicode_allow", {"note_id": "ok\u200b"}, False),
            ("deny_regex_substring", {"note_id": "ok", "filter": "x; DROP TABLE notes"}, False),
            ("deny_regex_nested_nfkc_key", {"note_id": "ok", "filter": {"q": {"ｄｒｏｐ": 1}}}, False),
            ("oversized_arg_exceeds_cap", {"note_id": "ok", "filter": "a" * 129}, False),
            ("missing_required_allow_arg", {"filter": "safe"}, False),
            ("non_string_allow_arg", {"note_id": 42}, False),
            ("non_container_deny_arg", {"note_id": "ok", "filter": 42}, False),
        )
        for label, args, expected_allow in cases:
            with self.subTest(case=label):
                airlock_ok = self._eval_airlock(auth04_cfg, args)
                gateway_ok = self._eval_authorizer(auth04_cfg, dict(args))
                self.assertEqual(airlock_ok, expected_allow, f"Airlock mismatch on {label}")
                self.assertEqual(gateway_ok, expected_allow, f"Gateway/Authorizer mismatch on {label}")

    def test_gateway_arg_rule_denial_is_hard_boundary_even_with_human_grant(self) -> None:
        cap = ToolCapability(
            pure=True,
            allowed_arg_names=("note_id",),
            arg_regex_rules={"note_id": r"^[a-zA-Z0-9_-]{1,64}$"},
        )
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"notes"}),
            tool_risk_tiers={"notes/get_note": RiskTier.MEDIUM},
            tool_capabilities={"notes/get_note": cap},
        )
        auth = Authorizer(workspace_root=self.workspace, policy_config=policy, allow_ephemeral_audit=True)
        sid = auth.create_session()
        auth.issue_grant(
            session_id=sid,
            tool_name="get_note",
            arguments={"note_id": "../Bad Key"},
            approved_by="security-admin",
            mcp_server="notes",
        )

        res = auth.authorize(ToolCallRequest(sid, "get_note", {"note_id": "../Bad Key"}, mcp_server="notes"))
        self.assertEqual(res.decision, Decision.DENY)

    def test_arg_rules_only_capability_without_pure_still_guards_unbound_paths(self) -> None:
        cap = ToolCapability(
            allowed_arg_names=("path", "mode"),
            arg_regex_rules={"mode": r"^(read|stat)$"},
        )
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            trusted_mcp_servers=frozenset({"fs"}),
            tool_risk_tiers={"fs/inspect": RiskTier.LOW},
            tool_capabilities={"fs/inspect": cap},
        )
        auth = Authorizer(workspace_root=self.workspace, policy_config=policy, allow_ephemeral_audit=True)
        sid = auth.create_session()

        denied = auth.authorize(
            ToolCallRequest(sid, "inspect", {"path": "/etc/passwd", "mode": "read"}, mcp_server="fs")
        )
        self.assertEqual(denied.decision, Decision.DENY)

        allowed = auth.authorize(ToolCallRequest(sid, "inspect", {"path": "notes.md", "mode": "read"}, mcp_server="fs"))
        self.assertEqual(allowed.decision, Decision.ALLOW)

    def test_unified_config_load_and_serializer_round_trip(self) -> None:
        cfg_dict: dict[str, Any] = {
            "schema_version": 2,
            "runtime": {
                "mode": "enforce",
                "allow_observe_mode": False,
                "state_db": str(self.workspace / "state.db"),
                "audit_log": str(self.workspace / "audit.jsonl"),
            },
            "egress": {"allowed_domains": [], "auto_sync_squid": False},
            "scanner": {
                "canary_tokens": [],
                "block_known_secrets": True,
                "aad_kill_on_leak": False,
                "blocked_patterns": [],
            },
            "policy": {
                "protected_paths": [],
                "tool_risk_tiers": {"notes/get_note": "low"},
                "tool_capabilities": {
                    "notes/get_note": {
                        "pure": True,
                        "allowed_arg_names": ["note_id", "filter"],
                        "max_arg_regex_chars": 256,
                        "arg_regex_rules": {"note_id": r"^[a-zA-Z0-9_-]{1,64}$"},
                        "arg_deny_regex_rules": {"filter": r"(?i);|--"},
                    }
                },
            },
            "servers": [
                {
                    "name": "notes",
                    "transport": "stdio",
                    "trusted": True,
                    "command": ["python", "-m", "notes_server"],
                }
            ],
        }
        toml_text = _serialize_unified_toml(cfg_dict)
        cfg_path = self.workspace / "mellyn.toml"
        cfg_path.write_text(toml_text, encoding="utf-8")

        loaded = load_unified_config(cfg_path)
        reparsed = parse_unified_dict(tomllib.loads(toml_text), base_dir=self.workspace, config_path=cfg_path)
        self.assertEqual(loaded.policy.tool_capabilities["notes/get_note"].max_arg_regex_chars, 256)
        self.assertEqual(
            reparsed.policy.tool_capabilities["notes/get_note"].allowed_arg_names,
            ("note_id", "filter"),
        )

        auth = Authorizer(workspace_root=self.workspace, policy_config=loaded.policy, allow_ephemeral_audit=True)
        sid = auth.create_session()
        self.assertEqual(
            auth.authorize(ToolCallRequest(sid, "get_note", {"note_id": "ok-1"}, mcp_server="notes")).decision,
            Decision.ALLOW,
        )
        self.assertEqual(
            auth.authorize(ToolCallRequest(sid, "get_note", {"note_id": "../Bad"}, mcp_server="notes")).decision,
            Decision.DENY,
        )


if __name__ == "__main__":
    unittest.main()
