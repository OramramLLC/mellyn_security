"""Boundary and precedence tests for `mellyn.policy`, pinned by the Layer 2 mutation sweep.

They kill the logic mutants that survived the existing suites: DENY-over-ALLOW precedence, argv-key resolution,
fail-closed policy validation loops, option-cluster parsing in the inline-eval blocklist, and the known
tool/server sets that decide whether an identifier reaches the audit ledger verbatim or hashed.
"""

from __future__ import annotations

import unittest

from mellyn.models import Decision, RiskTier, ToolCallRequest
from mellyn.policy import (
    PolicyConfig,
    PolicyEngine,
    ScopedRule,
    ToolCapability,
    program_name,
    resolve_capability,
    validate_argv,
)

HEX64 = "a" * 64


def _shell(argv: object, **extra: object) -> ToolCallRequest:
    return ToolCallRequest("sess", "shell_exec", {"argv": argv, **extra})


class TestScopedRulePrecedenceAndArgvKey(unittest.TestCase):
    def test_a_later_deny_rule_beats_an_earlier_allow_rule(self) -> None:
        allow = ScopedRule("allow_status", "shell_exec", Decision.ALLOW, arg_equals={"argv": (["git", "status"],)})
        deny = ScopedRule("deny_git", "shell_exec", Decision.DENY, programs=frozenset({"git"}))
        request = _shell(["git", "status"])
        for rules in ((allow, deny), (deny, allow)):
            with self.subTest(order=[r.rule_id for r in rules]):
                engine = PolicyEngine(PolicyConfig(scoped_rules=rules))
                matched = engine.match_scoped_rule(request, argv_key="argv")
                self.assertEqual(getattr(matched, "rule_id", None), "deny_git")

    def test_without_a_deny_the_first_matching_rule_wins(self) -> None:
        first = ScopedRule("first", "shell_exec", Decision.REQUIRE_APPROVAL, programs=frozenset({"git"}))
        second = ScopedRule("second", "shell_exec", Decision.ALLOW, arg_equals={"argv": (["git", "log"],)})
        engine = PolicyEngine(PolicyConfig(scoped_rules=(first, second)))
        matched = engine.match_scoped_rule(_shell(["git", "log"]))
        self.assertEqual(getattr(matched, "rule_id", None), "first")
        self.assertIsNone(engine.match_scoped_rule(_shell(["ls"])))

    def test_argv_key_defaults_to_the_bound_capability_argument(self) -> None:
        deny = ScopedRule("deny_curl", "run", Decision.DENY, programs=frozenset({"curl"}), mcp_server="srv")
        engine = PolicyEngine(
            PolicyConfig(
                tool_capabilities={"srv/run": ToolCapability(shell_argv_arg="cmd")},
                scoped_rules=(deny,),
            )
        )
        request = ToolCallRequest("sess", "run", {"cmd": ["curl", "https://x.example"]}, mcp_server="srv")
        matched = engine.match_scoped_rule(request)
        self.assertEqual(getattr(matched, "rule_id", None), "deny_curl")
        self.assertIsNone(engine.match_scoped_rule(request, argv_key="argv"))
        # A capability without shell_argv_arg, or no capability at all, falls back to "argv".
        fallback = PolicyEngine(
            PolicyConfig(
                tool_capabilities={"srv/pure_tool": ToolCapability(pure=True)},
                scoped_rules=(
                    ScopedRule("d1", "pure_tool", Decision.DENY, programs=frozenset({"curl"}), mcp_server="srv"),
                    ScopedRule("d2", "unbound_tool", Decision.DENY, programs=frozenset({"curl"}), mcp_server="srv"),
                ),
            )
        )
        for tool, rule_id in (("pure_tool", "d1"), ("unbound_tool", "d2")):
            with self.subTest(tool=tool):
                matched = fallback.match_scoped_rule(
                    ToolCallRequest("sess", tool, {"argv": ["curl", "x"]}, mcp_server="srv")
                )
                self.assertEqual(getattr(matched, "rule_id", None), rule_id)
        local = PolicyEngine(
            PolicyConfig(scoped_rules=(ScopedRule("d", "shell_exec", Decision.DENY, programs=frozenset({"curl"})),))
        )
        self.assertIsNotNone(local.match_scoped_rule(_shell(["curl"])))


class TestScopedRuleMatching(unittest.TestCase):
    def test_allow_rule_requires_every_named_argument(self) -> None:
        rule = ScopedRule("r", "fs_tool", Decision.ALLOW, arg_equals={"path": ("a.txt",)})
        self.assertTrue(rule.matches(ToolCallRequest("s", "fs_tool", {"path": "a.txt"})))
        self.assertFalse(rule.matches(ToolCallRequest("s", "fs_tool", {})))
        self.assertFalse(rule.matches(ToolCallRequest("s", "fs_tool", {"path": "b.txt"})))

    def test_unserializable_argument_values_never_match(self) -> None:
        rule = ScopedRule("r", "fs_tool", Decision.DENY, arg_equals={"path": ("a.txt",)})
        for bad in (float("nan"), {1, 2}, object()):
            with self.subTest(bad=type(bad).__name__):
                self.assertFalse(rule.matches(ToolCallRequest("s", "fs_tool", {"path": bad})))

    def test_program_rules_need_a_real_argv_list(self) -> None:
        rule = ScopedRule("r", "shell_exec", Decision.DENY, programs=frozenset({"rm", "r"}))
        self.assertTrue(rule.matches(_shell(["rm", "-rf", "x"])))
        for argv in ("rm", [], [1], (), None, {"0": "rm"}):
            with self.subTest(argv=argv):
                self.assertFalse(rule.matches(_shell(argv)))

    def test_program_rules_name_their_argv_and_nothing_else(self) -> None:
        approve = ScopedRule("r", "shell_exec", Decision.REQUIRE_APPROVAL, programs=frozenset({"git"}))
        self.assertTrue(approve.matches(_shell(["git", "push"])))
        self.assertFalse(approve.matches(_shell(["git", "push"], force=True)))
        allow = ScopedRule("a", "fs_tool", Decision.ALLOW, arg_equals={"path": ("a.txt",)})
        self.assertFalse(allow.matches(ToolCallRequest("s", "fs_tool", {"path": "a.txt", "argv": ["x"]})))


class TestPolicyConfigFailsClosed(unittest.TestCase):
    def test_pinned_hashes_must_be_lowercase_sha256_hex(self) -> None:
        PolicyConfig(pinned_tool_hashes={"srv": HEX64})
        for digest in ("abc", HEX64.upper(), "g" * 64, HEX64 + "0"):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                PolicyConfig(pinned_tool_hashes={"srv": digest})

    def test_every_low_or_medium_tier_is_checked_after_a_high_or_exempt_entry(self) -> None:
        for leading in ({"a_high_tool": RiskTier.HIGH}, {"srv0/resources/read": RiskTier.LOW}):
            with self.subTest(leading=leading), self.assertRaises(ValueError):
                PolicyConfig(tool_risk_tiers={**leading, "srv/unbound_tool": RiskTier.LOW})

    def test_only_resources_read_is_exempt_from_capability_binding(self) -> None:
        PolicyConfig(tool_risk_tiers={"srv/resources/read": RiskTier.LOW, "other/resources/read": RiskTier.MEDIUM})
        # A local "resources/read" key parses as server "resources", tool "read", so it needs a binding too.
        for key in ("srv/resources", "srv/resources/list", "resources/read"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                PolicyConfig(tool_risk_tiers={key: RiskTier.LOW})

    def test_unknown_preset_names_resolve_to_no_capability(self) -> None:
        self.assertIsNone(
            resolve_capability("read_file", "s", tool_capabilities={}, server_presets={"s": "no-such-preset"})
        )


class TestKnownToolsAndServers(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = PolicyEngine(
            PolicyConfig(
                tool_risk_tiers={"tier_srv/ns/tier_tool": RiskTier.HIGH, "local_tier_tool": RiskTier.HIGH},
                tool_capabilities={"cap_srv/cap_tool": ToolCapability(pure=True)},
                server_presets={"fs": "mcp-filesystem"},
                scoped_rules=(
                    ScopedRule("r", "rule_tool", Decision.DENY, programs=frozenset({"x"}), mcp_server="rule_srv"),
                ),
            )
        )

    def test_configured_servers_are_known_and_others_are_not(self) -> None:
        for srv in (None, "tier_srv", "cap_srv", "fs", "rule_srv"):
            with self.subTest(srv=srv):
                self.assertTrue(self.engine.is_known_mcp_server(srv))
        for srv in ("unknown_srv", "local_tier_tool", "tier_srv/ns", "ns"):
            with self.subTest(srv=srv):
                self.assertFalse(self.engine.is_known_mcp_server(srv))

    def test_configured_tools_are_known_by_name_on_any_server(self) -> None:
        for name, srv in (
            ("ns/tier_tool", "tier_srv"),
            ("ns/tier_tool", "other_srv"),
            ("local_tier_tool", None),
            ("local_tier_tool", "other_srv"),
            ("cap_tool", "cap_srv"),
            ("cap_tool", None),
            ("rule_tool", None),
            ("read_file", "anything"),
        ):
            with self.subTest(name=name, srv=srv):
                self.assertTrue(self.engine.is_known_tool(name, srv))
        for name, srv in (("totally_unknown_tool", "tier_srv"), ("tier_tool", "tier_srv"), ("ns", None)):
            with self.subTest(name=name, srv=srv):
                self.assertFalse(self.engine.is_known_tool(name, srv))

    def test_explicit_capability_needs_a_binding_or_a_preset_entry(self) -> None:
        self.assertTrue(self.engine.has_explicit_capability("cap_tool", "cap_srv"))
        self.assertTrue(self.engine.has_explicit_capability("read_file", "fs"))
        for name, srv in (
            ("cap_tool", "other_srv"),
            ("cap_tool", None),
            ("search_files", "fs"),
            ("read_file", None),
            ("read_file", "other_srv"),
        ):
            with self.subTest(name=name, srv=srv):
                self.assertFalse(self.engine.has_explicit_capability(name, srv))


class TestArgvValidation(unittest.TestCase):
    def assertDenied(self, argv: list[str]) -> None:
        allowed, reason = validate_argv({"argv": argv})
        self.assertFalse(allowed, argv)
        self.assertTrue(reason)

    def assertAllowed(self, argv: list[str]) -> None:
        allowed, reason = validate_argv({"argv": argv})
        self.assertTrue(allowed, f"{argv}: {reason}")

    def test_a_command_string_is_refused_unless_it_is_the_argv_key(self) -> None:
        self.assertFalse(validate_argv({"command": "rm -rf /", "argv": ["ls"]})[0])
        self.assertTrue(validate_argv({"command": ["ls", "-l"]}, argv_key="command")[0])

    def test_program_name_strips_win32_dots_spaces_and_suffixes(self) -> None:
        for raw in ("C:\\Py\\python. .EXE", "/usr/bin/Python3.exe.", "python "):
            with self.subTest(raw=raw):
                self.assertRegex(program_name(raw), r"^python3?$")
        self.assertDenied(["C:\\Py\\python. .exe", "-c", "print(1)"])

    def test_option_parsing_reaches_the_end_without_running_past_it(self) -> None:
        for argv in (
            ["python", "-I"],
            ["git", "--no-pager"],
            ["git", "-C", "repo"],
            ["perl", "--version"],
            ["ruby", "--version"],
            ["php", "--version"],
            ["php", "-l", "x.php"],
            ["lua", "--version"],
            ["lua", "-i"],
            ["node", "eval"],
            ["php", "script.php"],
            ["find", ".", "-name", "*.py"],
        ):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    def test_python_options_with_values_do_not_hide_a_later_dash_c(self) -> None:
        for argv in (
            ["python", "--check-hash-based-pycs", "always", "-c", "x"],
            ["python", "-I", "--check-hash-based-pycs", "always", "-c", "x"],
            ["python", "-I", "-W", "ignore", "-c", "x"],
        ):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    def test_runtime_specific_inline_eval_spellings_are_denied(self) -> None:
        for argv in (
            ["deno", "eval", "x"],
            ["node", "-pi", "1"],
            ["perl", "-MMIME::Base64=x;system(1)"],
            ["perl", "-Mstrict;exit(0)#M"],
            ["php", "--run", "echo 1;"],
            ["find", ".", "-exec", "id", ";"],
        ):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    def test_git_config_overrides_are_found_past_other_global_options(self) -> None:
        for argv in (
            ["git", "-ccore.pager=sh", "log"],
            ["git", "-c", "core.pager=sh", "log"],
            ["git", "-p", "-C", "dir", "-c", "x=y", "status"],
            ["git", "--no-pager", "-c", "x=y", "log"],
            ["git", "-p", "--no-pager", "-c", "x=y", "log"],
        ):
            with self.subTest(argv=argv):
                self.assertDenied(argv)


if __name__ == "__main__":
    unittest.main()
