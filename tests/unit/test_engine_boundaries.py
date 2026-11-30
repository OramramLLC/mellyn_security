"""Fail-closed boundary tests for `mellyn.airlock.engine`, pinned by the Layer 2 mutation sweep.

They kill logic mutants that survived the existing suites: path-containment checks that returned "allowed" on an
error, `continue` -> `break` loops that skipped later roots/arguments/rules, envelope size and id bounds, NFKC key
collisions, per-tool payload caps, scanner settings dropped on the way to `scan_payload`, and `resources/read`
blob scanning (previously untested).
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import tempfile
import unittest
from pathlib import Path
from typing import Any

from mellyn.airlock.engine import (
    evaluate_resource_read,
    evaluate_tool_call,
    evaluate_tool_response,
    rpc_id_problem,
    verify_tools_list,
)
from mellyn.airlock.models import (
    AirlockPolicy,
    JsonRpcErrorResponse,
    JsonRpcRequest,
    JsonRpcSuccessResponse,
    ToolDefinition,
    ToolPolicyRule,
)
from mellyn.core.normalize import exact_json_bytes

CANARY = "CANARY_ENGINE_BOUNDARY_7781"
MARKER = "FORBIDDEN_MARKER_ZZ"


def _request(arguments: Any, *, name: str = "t", rid: int | str = 1) -> JsonRpcRequest:
    return JsonRpcRequest(jsonrpc="2.0", id=rid, method="tools/call", params={"name": name, "arguments": arguments})


class _EngineFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        other = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(other.cleanup)
        self.ws = Path(tmp.name).resolve()
        self.ws2 = Path(other.name).resolve()
        (self.ws / "notes").mkdir()
        (self.ws / "notes" / "a.md").write_text("hi", encoding="utf-8")
        (self.ws2 / "b.md").write_text("hi", encoding="utf-8")

    def policy(self, **rule: Any) -> AirlockPolicy:
        roots = rule.pop("roots", [self.ws.as_posix()])
        extra = {k: rule.pop(k) for k in list(rule) if k in AirlockPolicy.model_fields}
        return AirlockPolicy(
            allowed_tools=["t"],
            workspace_roots=roots,
            tool_rules={"t": ToolPolicyRule(name="t", **rule)},
            **extra,
        )

    def verdict(self, arguments: Any, policy: AirlockPolicy | None = None, **kw: Any) -> Any:
        return evaluate_tool_call(_request(arguments, **kw), policy or self.policy(path_arg_names=["path"]))

    def assertAllowed(self, arguments: Any, policy: AirlockPolicy | None = None, **kw: Any) -> None:
        v = self.verdict(arguments, policy, **kw)
        self.assertTrue(v.verdict_allow, f"{arguments}: {v.rule_id} {v.reason}")

    def assertBlocked(
        self, arguments: Any, policy: AirlockPolicy | None = None, *, rule_id: str | None = None, **kw: Any
    ) -> Any:
        v = self.verdict(arguments, policy, **kw)
        self.assertFalse(v.verdict_allow, arguments)
        self.assertEqual(v.severity, "BLOCK", arguments)
        if rule_id is not None:
            self.assertEqual(v.rule_id, rule_id, f"{arguments}: {v.reason}")
        return v


class TestPathContainment(_EngineFixture):
    def test_file_uris_inside_the_workspace_are_paths(self) -> None:
        ws = self.ws.as_posix().lstrip("/")
        self.assertAllowed({"path": "notes/a.md"})
        self.assertAllowed({"path": "notes/new_file.md"})
        self.assertAllowed({"path": f"file:///{ws}/notes/a.md"})
        self.assertAllowed({"path": f"file://localhost/{ws}/notes/a.md"})
        self.assertAllowed({"path": "./notes/a.md"})
        self.assertAllowed({"path": "notes/../notes/a.md"})

    def test_malformed_remote_or_non_file_locations_are_blocked(self) -> None:
        ws = self.ws.as_posix().lstrip("/")
        for value in (
            "",
            "http://example.com/notes/a.md",
            "notes:a.md",
            f"file://evil.example/{ws}/notes/a.md",
            f"file:///{ws}/notes/a.md?x=1",
            f"file:///{ws}/notes/a.md#frag",
            f"file:///{ws}/notes/a.md?",
            f"file:///{ws}/notes/a.md#",
            "file:",
            f"file:///{ws}/notes/a%01b.md",
            f"file:///{ws}/notes/a%E2%80%8Bb.md",
            "file:///C:/Windows/x.txt",
            "notes./a.md",
            "notes /a.md",
            "../outside.md",
        ):
            with self.subTest(value=value):
                self.assertBlocked({"path": value}, rule_id="airlock.path_boundary_violation")

    def test_every_root_is_tried_and_blank_roots_are_skipped(self) -> None:
        policy = self.policy(path_arg_names=["path"], allowed_path_roots=[" ", self.ws2.as_posix(), self.ws.as_posix()])
        self.assertAllowed({"path": (self.ws / "notes" / "a.md").as_posix()}, policy)
        self.assertAllowed({"path": "b.md"}, policy)

    def test_tool_roots_replace_policy_roots_and_no_roots_fails_closed(self) -> None:
        policy = self.policy(path_arg_names=["path"], allowed_path_roots=[self.ws2.as_posix()])
        self.assertAllowed({"path": (self.ws2 / "b.md").as_posix()}, policy)
        self.assertBlocked({"path": (self.ws / "notes" / "a.md").as_posix()}, policy)
        self.assertBlocked({"path": "notes/a.md"}, self.policy(path_arg_names=["path"], roots=[]))


class TestPathCandidates(_EngineFixture):
    def test_explicit_path_arguments_need_non_empty_string_values(self) -> None:
        policy = self.policy(path_arg_names=["q"])
        self.assertBlocked({"q": "../../etc/passwd"}, policy)
        self.assertAllowed({"q": ["notes/a.md"]}, policy)
        for value in ([], ["notes/a.md", 3], [3], {"x": "notes/a.md"}, 7):
            with self.subTest(value=value):
                self.assertBlocked({"q": value}, policy, rule_id="airlock.path_boundary_violation")

    def test_nested_path_like_keys_are_all_checked(self) -> None:
        for args in (
            {"opts": {"path": "../../etc/passwd"}},
            {"opts": {"a": "x", "path": "../../etc/passwd"}},
            {"opts": [{"a": "x"}, {"path": "../../etc/passwd"}]},
        ):
            with self.subTest(args=args):
                self.assertBlocked(args, rule_id="airlock.path_boundary_violation")

    def test_only_clean_http_urls_under_uri_keys_skip_containment(self) -> None:
        self.assertAllowed({"uri": "https://example.com/r"})
        self.assertAllowed({"resourceUri": "https://example.com/r"})
        for args in (
            {"path": "https://example.com/x"},
            {"uri": "https:///etc/passwd"},
            {"uri": "https://example.com/a/../b"},
            {"uri": "https://example.com/r", "path": "../../etc/passwd"},
        ):
            with self.subTest(args=args):
                self.assertBlocked(args, rule_id="airlock.path_boundary_violation")


class TestRegexRules(_EngineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.rx = self.policy(
            arg_regex_rules={"table": "^[a-z_]{3,20}$"},
            arg_deny_regex_rules={"filter": "(?i);|--|drop", "note": "evil"},
        )

    def test_required_regex_arguments_must_be_present_and_strings(self) -> None:
        self.assertAllowed({"table": "users", "filter": "x"}, self.rx)
        for args in ({"filter": "x"}, {"table": 5}, {"table": ["users", 5]}, {"table": []}):
            with self.subTest(args=args):
                self.assertBlocked(args, self.rx, rule_id="airlock.arg_regex_violation")

    def test_every_deny_rule_runs_and_checks_types_and_normalized_keys(self) -> None:
        for args in (
            {"table": "users", "note": "evil plan"},
            {"table": "users", "filter": 5},
            {"table": "users", "filter": {"ｄｒｏｐ": 1}},
            {"table": "users", "filter": ["ok", "x; rm"]},
        ):
            with self.subTest(args=args):
                self.assertBlocked(args, self.rx, rule_id="airlock.arg_regex_violation")


class TestEnvelope(_EngineFixture):
    def test_rpc_id_bounds_are_inclusive_signed_64_bit(self) -> None:
        for ok in (-(2**63), 2**63 - 1, "x" * 128, 0):
            with self.subTest(ok=ok):
                self.assertIsNone(rpc_id_problem(ok))
        for bad in (-(2**63) - 1, 2**63, "x" * 129, "a\nb"):
            with self.subTest(bad=bad):
                self.assertIsNotNone(rpc_id_problem(bad))

    def test_payload_cap_is_inclusive_and_a_tool_cap_overrides_the_policy(self) -> None:
        args = {"path": "notes/a.md"}
        size = len(exact_json_bytes(_request(args).model_dump(mode="json")))
        self.assertAllowed(args, self.policy(path_arg_names=["path"], max_payload_bytes=size))
        self.assertBlocked(
            args, self.policy(path_arg_names=["path"], max_payload_bytes=size - 1), rule_id="airlock.payload_too_large"
        )
        tool_capped = AirlockPolicy(
            allowed_tools=["t"],
            workspace_roots=[self.ws.as_posix()],
            max_payload_bytes=size * 10,
            tool_rules={"t": ToolPolicyRule(name="t", path_arg_names=["path"], max_payload_bytes=size - 1)},
        )
        self.assertBlocked(args, tool_capped, rule_id="airlock.payload_too_large")

    def test_keys_that_collide_after_nfkc_are_rejected(self) -> None:
        self.assertBlocked({"ﬁle": "a", "file": "b"}, rule_id="airlock.request_canonicalization_error")

    def test_non_strict_json_request_and_manifest_fail_closed(self) -> None:
        bad_request = JsonRpcRequest.model_construct(
            jsonrpc="2.0", id=1, method="tools/call", params={"name": "t", "arguments": {"x": float("nan")}}
        )
        v = evaluate_tool_call(bad_request, self.policy())
        self.assertEqual((v.verdict_allow, v.severity), (False, "BLOCK"))
        self.assertEqual(v.rule_id, "airlock.request_canonicalization_error")
        self.assertRegex(v.artifact_sha256, r"^[0-9a-f]{64}$")
        tool = ToolDefinition.model_construct(name="t", description="", inputSchema={"x": float("nan")})
        raw = [tool.wire_dict()]
        v = verify_tools_list([tool], AirlockPolicy(agbom_pins={"t": "0" * 64}))
        self.assertEqual(
            (v.verdict_allow, v.severity, v.rule_id), (False, "AAD_FIRE", "airlock.manifest_canonicalization_error")
        )
        self.assertEqual(v.artifact_sha256, hashlib.sha256(repr(raw).encode("utf-8", errors="replace")).hexdigest())
        self.assertIn("not strict JSON", v.reason)

    def test_verified_manifest_is_returned_as_the_payload(self) -> None:
        from mellyn.airlock.engine import compute_tool_pin

        tool = ToolDefinition(name="t", description="reads")
        v = verify_tools_list([tool], AirlockPolicy(agbom_pins={"t": compute_tool_pin(tool)}))
        self.assertTrue(v.verdict_allow)
        self.assertEqual(v.redacted_payload, [tool.wire_dict()])


class TestScannerSettingsReachTheScanner(_EngineFixture):
    def test_blocked_patterns_entropy_threshold_and_min_length_are_applied(self) -> None:
        random40 = base64.b64encode(secrets.token_bytes(30)).decode()
        self.assertBlocked(
            {"note": f"x {MARKER} y"},
            self.policy(blocked_patterns=[MARKER]),
            rule_id="egress.secret_or_blocked_pattern",
        )
        self.assertBlocked({"note": random40}, self.policy(), rule_id="egress.secret_or_blocked_pattern")
        self.assertAllowed({"note": random40}, self.policy(entropy_threshold=7.5))
        twenty = "aB3dE5gH7jK9mN1pQrS2"  # 20 distinct characters: flagged at the default minimum length of 20
        self.assertBlocked({"note": twenty}, self.policy(), rule_id="egress.secret_or_blocked_pattern")
        self.assertAllowed({"note": twenty}, self.policy(min_entropy_length=24))

    def test_canary_and_blocked_ids_and_redacted_payloads(self) -> None:
        policy = self.policy(canary_tokens=[CANARY], blocked_patterns=[MARKER])
        v = self.verdict({"note": f"leak {CANARY}"}, policy)
        self.assertEqual((v.severity, v.rule_id), ("AAD_FIRE", "egress.canary_exfiltration"))
        self.assertIsNotNone(v.redacted_payload)
        self.assertNotIn(CANARY, str(v.redacted_payload))
        v = self.verdict({"note": base64.b64encode(CANARY.encode()).decode()}, policy)
        self.assertEqual(v.severity, "AAD_FIRE")
        v = self.verdict({"note": "x"}, policy, rid=f"id-{CANARY}")
        self.assertEqual(v.severity, "AAD_FIRE")
        v = self.assertBlocked({"note": "x"}, policy, rid=f"id-{MARKER}", rule_id="egress.secret_or_blocked_pattern")
        self.assertIn("$.id", {r.field_path for r in v.redactions})
        v = self.assertBlocked({"note": f"x {MARKER}"}, policy)
        self.assertIsNotNone(v.redacted_payload)
        self.assertNotIn(MARKER, str(v.redacted_payload))
        v = self.assertBlocked({"path": "../x", "note": "fine"}, self.policy(path_arg_names=["path"]))
        self.assertEqual(v.redacted_payload, {"path": "../x", "note": "fine"})


class TestResourceBlobs(_EngineFixture):
    def _response(self, result: Any) -> JsonRpcSuccessResponse:
        return JsonRpcSuccessResponse(jsonrpc="2.0", id=1, result=result)

    def test_resource_blobs_skip_entropy_but_not_canaries_or_patterns(self) -> None:
        policy = AirlockPolicy(canary_tokens=[CANARY], blocked_patterns=[MARKER])
        blob = base64.b64encode(secrets.token_bytes(96)).decode()
        result = {"contents": [{"uri": "mem://x", "blob": blob}]}
        self.assertTrue(evaluate_tool_response(self._response(result), policy, resource_read=True).verdict_allow)
        self.assertFalse(evaluate_tool_response(self._response(result), policy).verdict_allow)
        canary_blob = {"contents": [{"uri": "mem://x", "blob": base64.b64encode(f"..{CANARY}..".encode()).decode()}]}
        v = evaluate_tool_response(self._response(canary_blob), policy, resource_read=True)
        self.assertEqual((v.severity, v.rule_id), ("AAD_FIRE", "egress.response_canary_detected"))
        marked = {"contents": [{"uri": "mem://a", "text": "ok"}, {"uri": "mem://b", "blob": f"{blob}{MARKER}"}]}
        v = evaluate_tool_response(self._response(marked), policy, resource_read=True)
        self.assertEqual((v.severity, v.rule_id), ("BLOCK", "egress.response_secret_or_blocked"))
        self.assertIn("$.contents[1].blob", {r.field_path for r in v.redactions})

    def test_non_blob_resource_results_are_scanned_normally(self) -> None:
        policy = AirlockPolicy(canary_tokens=[CANARY])
        for result in (
            f"plain {CANARY}",
            {"contents": f"text {CANARY}"},
            {"contents": [{"uri": "mem://x", "text": f"text {CANARY}"}]},
            {"contents": [{"uri": "mem://x", "blob": 5, "note": CANARY}]},
        ):
            with self.subTest(result=result):
                v = evaluate_tool_response(self._response(result), policy, resource_read=True)
                self.assertEqual(v.severity, "AAD_FIRE")
        self.assertTrue(evaluate_tool_response(self._response("plain"), policy, resource_read=True).verdict_allow)


class TestResourceReadGate(_EngineFixture):
    def rr(self, params: Any, *, method: str = "resources/read", rid: int | str = 1, **policy: Any) -> Any:
        policy.setdefault("allow_resources_read", True)
        policy.setdefault("workspace_roots", [self.ws.as_posix()])
        request = JsonRpcRequest(jsonrpc="2.0", id=rid, method=method, params=params)
        return evaluate_resource_read(request, AirlockPolicy(**policy))

    def test_workspace_uris_are_allowed_only_when_enabled(self) -> None:
        for uri in ("notes/a.md", (self.ws / "notes" / "a.md").as_uri()):
            with self.subTest(uri=uri):
                v = self.rr({"uri": uri}, rid="req-1")
                self.assertEqual((v.verdict_allow, v.rule_id), (True, "airlock.resource_read_allowed"))
        cases = (
            ({"params": {"uri": "notes/a.md"}, "allow_resources_read": False}, "airlock.method_not_allowed"),
            ({"params": {"uri": "notes/a.md"}, "method": "tools/call"}, "airlock.unsupported_method"),
            ({"params": {}}, "airlock.invalid_resource_uri"),
            ({"params": {"uri": "  "}}, "airlock.invalid_resource_uri"),
            ({"params": {"uri": 5}}, "airlock.invalid_resource_uri"),
            ({"params": {"uri": "notes/a.md"}, "workspace_roots": []}, "airlock.path_boundary_violation"),
            ({"params": {"uri": ".env"}}, "airlock.path_boundary_violation"),
            ({"params": {"uri": "CLAUDE.md"}}, "airlock.path_boundary_violation"),
            ({"params": {"uri": "../outside.md"}}, "airlock.path_boundary_violation"),
            ({"params": {"uri": "notes/a.md", "note": "a​b"}}, "airlock.invisible_unicode_in_arguments"),
            ({"params": {"uri": "notes/a.md"}, "rid": "id​"}, "airlock.invisible_unicode_in_request_id"),
            ({"params": {"uri": "notes/a.md"}, "rid": "x" * 129}, "airlock.invalid_request_id"),
            ({"params": {"uri": "notes/a.md"}, "max_payload_bytes": 10}, "airlock.payload_too_large"),
            ({"params": {"uri": "notes/a.md", "ﬁle": 1, "file": 2}}, "airlock.request_canonicalization_error"),
            (
                {"params": {"uri": "notes/a.md", "note": MARKER}, "blocked_patterns": [MARKER]},
                "egress.secret_or_blocked_pattern",
            ),
            (
                {"params": {"uri": "notes/a.md"}, "rid": MARKER, "blocked_patterns": [MARKER]},
                "egress.secret_or_blocked_pattern",
            ),
        )
        for kwargs, rule_id in cases:
            params = kwargs.pop("params")
            with self.subTest(params=params, kwargs=kwargs):
                v = self.rr(params, **kwargs)
                self.assertEqual((v.verdict_allow, v.severity, v.rule_id), (False, "BLOCK", rule_id), v.reason)

    def test_canaries_in_params_or_id_fire(self) -> None:
        for params, rid in (({"uri": "notes/a.md", "note": CANARY}, 1), ({"uri": "notes/a.md"}, f"id-{CANARY}")):
            with self.subTest(rid=rid):
                v = self.rr(params, rid=rid, canary_tokens=[CANARY])
                self.assertEqual((v.severity, v.rule_id), ("AAD_FIRE", "egress.canary_exfiltration"))
                self.assertTrue(v.redactions)


class TestErrorResponses(_EngineFixture):
    def test_error_responses_are_scanned_and_never_blob_split(self) -> None:
        policy = AirlockPolicy(canary_tokens=[CANARY], blocked_patterns=[MARKER])
        error = {"code": -32000, "message": f"leak {CANARY}"}
        for resource_read in (False, True):
            with self.subTest(resource_read=resource_read):
                v = evaluate_tool_response(
                    JsonRpcErrorResponse(jsonrpc="2.0", id=1, error=error), policy, resource_read=resource_read
                )
                self.assertEqual(v.severity, "AAD_FIRE")
        clean = JsonRpcErrorResponse(jsonrpc="2.0", id=1, error={"code": -32000, "message": "nope"})
        self.assertTrue(evaluate_tool_response(clean, policy, resource_read=True).verdict_allow)
        v = evaluate_tool_response(JsonRpcSuccessResponse(jsonrpc="2.0", id=f"r-{MARKER}", result="ok"), policy)
        self.assertEqual(v.rule_id, "egress.response_secret_or_blocked")
        self.assertIn("$.id", {r.field_path for r in v.redactions})


if __name__ == "__main__":
    unittest.main()
