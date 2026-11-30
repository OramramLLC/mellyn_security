"""Generated security invariants exercised by the same unittest discovery as CI."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import math
import os
import string
import sys
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

HAS_HYPOTHESIS = importlib.util.find_spec("hypothesis") is not None
if not HAS_HYPOTHESIS:
    if os.environ.get("MELLYN_REQUIRE_API_TESTS") == "1":
        raise ImportError("The CI test environment must install hash-locked Hypothesis.")

    class TestHypothesisUnavailable(unittest.TestCase):
        def test_hypothesis_unavailable(self):
            self.skipTest("Hypothesis is not installed")


if HAS_HYPOTHESIS:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

    from hypothesis import given, settings
    from hypothesis import strategies as st

    from mellyn import Authorizer, Decision, RiskTier, TaintSource, ToolCallRequest, parse_policy_dict
    from mellyn.airlock.engine import (
        compute_instructions_pin,
        compute_manifest_pin,
        compute_tool_pin,
        evaluate_tool_call,
        evaluate_tool_response,
        verify_tools_list,
    )
    from mellyn.airlock.models import AirlockPolicy, JsonRpcRequest, JsonRpcSuccessResponse, ToolDefinition
    from mellyn.approvals import (
        BatchConflictError,
        BatchDecisionItem,
        BatchNotFoundError,
        PendingApprovals,
        parse_approval_route,
    )
    from mellyn.approve import validate_approval_url
    from mellyn.audit import AuditLogger, verify_gateway_audit_file
    from mellyn.core.normalize import JsonValue, exact_json_bytes
    from mellyn.core.scan import canary_present, invisible_unicode_tools
    from mellyn.core.strict_input import StrictJsonError, strict_json_loads
    from mellyn.egress.guards import EgressValidator, WorkspacePathGuard
    from mellyn.egress.scanner import scan_payload

    # HYPOTHESIS_PROFILE=mutmut trades breadth for speed inside mutation-testing loops; "default" is the CI setting.
    # An unknown profile name raises instead of silently running a different example budget.
    PROPERTY_EXAMPLES = {"default": 100, "mutmut": 15}
    property_settings = settings(
        derandomize=True,
        deadline=None,
        max_examples=PROPERTY_EXAMPLES[os.environ.get("HYPOTHESIS_PROFILE", "default")],
    )
    text_values = st.text(max_size=24)
    json_values = st.recursive(
        st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | text_values,
        lambda child: st.lists(child, max_size=4) | st.dictionaries(text_values, child, max_size=4),
        max_leaves=12,
    )
    words = st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=12)
    invisible = st.one_of(
        st.characters(categories=("Cf",)),
        st.integers(0xE0000, 0xE007F).map(chr),
        st.integers(0xFE00, 0xFE0F).map(chr),
        st.integers(0xE0100, 0xE01EF).map(chr),
        st.sampled_from(("\u034f", "\u115f", "\u2800")),
    )

    def wire_bytes(value: JsonValue) -> bytes:
        """Encode the peer's wire format independently of Mellyn."""
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

    @st.composite
    def encoded_canaries(draw):
        marker = "fixture-canary:" + draw(st.binary(min_size=1, max_size=10)).hex()
        raw = marker.encode()
        prefix = draw(st.binary(max_size=4))
        percent = "".join(f"%{byte:02X}" for byte in raw)
        sample = draw(
            st.sampled_from(
                (
                    marker,
                    marker[::-1],
                    raw.hex(),
                    raw.hex(":"),
                    percent,
                    quote(percent, safe=""),
                    base64.b64encode(prefix + raw).decode(),
                    base64.urlsafe_b64encode(prefix + raw).decode().rstrip("="),
                    base64.b32encode(prefix + raw).decode(),
                    "".join(f"\\u{byte:04x}" for byte in raw),
                    draw(invisible).join(marker),
                )
            )
        )
        return marker, sample

    class TestWireAndUnicode(unittest.TestCase):
        @property_settings
        @given(
            raw=st.binary(max_size=128),
            value=json_values,
            control=st.integers(0, 31),
            surrogate=st.integers(0xD800, 0xDFFF),
            label=words,
        )
        def test_strict_json_arbitrary_bytes_bom_and_nul_contract(self, raw, value, control, surrogate, label):
            try:
                parsed = strict_json_loads(raw)
            except ValueError:
                pass
            else:
                # This independent UTF-8 encoder refuses non-finite numbers and surrogates anywhere, including keys.
                wire_bytes(parsed)

            wire = wire_bytes(value)
            text = wire.decode()
            escaped = json.dumps(chr(surrogate))
            for invalid in (
                b"\xef\xbb\xbf" + wire,
                "\ufeff" + text,
                b"\xff\xfe" + text.encode("utf-16-le"),
                b"\xfe\xff" + text.encode("utf-16-be"),
                b'["' + label.encode() + bytes([control]) + b'"]',
                ('[{"field":' + escaped + "}]").encode(),
                ("{" + escaped + ":0}").encode(),
                '"' + chr(surrogate) + '"',
            ):
                with self.assertRaises(ValueError):
                    strict_json_loads(invalid)
            self.assertEqual(strict_json_loads(rb'"\ud83d\ude80"'), "\U0001f680")
            self.assertEqual(strict_json_loads(rb'"\\ud800"'), r"\ud800")

            path = "dir-" + label + "/notes.txt"
            url = "https://allowed.example/" + label
            for clean, validate in (
                (path, WorkspacePathGuard(Path.cwd()).validate_path),
                (url, EgressValidator(frozenset({"allowed.example"})).validate_url),
            ):
                self.assertTrue(validate(clean)[0])
                decoded = strict_json_loads(json.dumps(clean)[:-1] + r'\u0000"')
                self.assertEqual(decoded, clean + "\x00")
                allowed, reason = validate(decoded)
                self.assertIs(allowed, False)
                self.assertTrue(reason.strip())

        @property_settings
        @given(json_values)
        def test_exact_json_and_strict_round_trip(self, value):
            wire = wire_bytes(value)
            self.assertEqual(exact_json_bytes(value), wire)
            for document in (wire, wire.decode()):
                # Re-encode so Python's equality between True, 1, and 1.0 cannot hide a type change.
                self.assertEqual(wire_bytes(strict_json_loads(document)), wire)

        @property_settings
        @given(key=text_values, first=json_values, second=json_values, depth=st.integers(0, 6))
        def test_duplicate_keys_at_any_depth(self, key, first, second, depth):
            document = "{" + json.dumps(key) + ":" + json.dumps(first) + "," + json.dumps(key, ensure_ascii=False)
            document += ":" + json.dumps(second) + "}"
            with self.assertRaises(StrictJsonError):
                strict_json_loads(("[" * depth + document + "]" * depth).encode())

        @property_settings
        @given(layers=st.lists(st.booleans(), min_size=1, max_size=128), leaf=text_values)
        def test_depth_counts_containers_and_ignores_string_contents(self, layers, leaf):
            document = json.dumps(leaf + '["\\{]' * 128)
            for array in layers:
                document = "[" + document + "]" if array else '{"v":' + document + "}"
            self.assertEqual(strict_json_loads(document, max_depth=len(layers)), json.loads(document))
            with self.assertRaises(StrictJsonError):
                strict_json_loads(document, max_depth=len(layers) - 1)

        @property_settings
        @given(
            value=json_values, byte=st.integers(0x80, 0xFF), special=st.sampled_from(("NaN", "Infinity", "-Infinity"))
        )
        def test_malformed_json_and_nonfinite_constants(self, value, byte, special):
            wire = wire_bytes(value)
            for malformed in (wire + b"]", b'["' + bytes([byte]) + b'"]', b"[" + wire + b"," + special.encode() + b"]"):
                with self.assertRaises(ValueError):
                    strict_json_loads(malformed)
            with self.assertRaises(ValueError):
                exact_json_bytes([value, float(special)])

        @property_settings
        @given(codepoint=st.integers(0xD800, 0xDFFF), text=text_values)
        def test_exact_json_rejects_lone_surrogates_in_keys_and_values(self, codepoint, text):
            invalid = text + chr(codepoint)
            for payload in ([invalid], {invalid: text}):
                with self.assertRaises(ValueError):
                    exact_json_bytes(payload)

        @property_settings
        @given(exponent=st.integers(0, 600), negative=st.booleans())
        def test_parsed_numbers_remain_finite(self, exponent, negative):
            number = ("-" if negative else "") + f"1e{exponent}"
            try:
                parsed = strict_json_loads(number)
            except ValueError:
                self.assertFalse(math.isfinite(float(number)), "a representable number was rejected")
            else:
                self.assertTrue(math.isfinite(parsed), f"{number} was accepted as a non-finite number")

        @property_settings
        @given(word=words, hidden=invisible, data=st.data())
        def test_normalization_can_only_tighten_a_tool_policy(self, word, hidden, data):
            i = data.draw(st.integers(0, len(word) - 1))
            disguised = word[:i] + chr(ord(word[i]) + 0xFEE0) + word[i + 1 :]
            hidden_word = word[:i] + hidden + word[i:]
            policy = AirlockPolicy(
                allowed_tools=["label"],
                tool_rules={
                    "label": {
                        "name": "label",
                        "arg_regex_rules": {"name": "[a-z]+"},
                        "arg_deny_regex_rules": {"notes": word},
                    }
                },
            )

            def verdict(name, notes):
                req = JsonRpcRequest(
                    jsonrpc="2.0",
                    id=1,
                    method="tools/call",
                    params={"name": "label", "arguments": {"name": name, "notes": notes}},
                )
                result = evaluate_tool_call(req, policy)
                self.assertEqual(
                    result.artifact_sha256, hashlib.sha256(wire_bytes(req.model_dump(mode="json"))).hexdigest()
                )
                return result.verdict_allow

            self.assertTrue(verdict(word, []))
            for variant in (hidden_word, disguised):
                self.assertNotEqual(exact_json_bytes(variant), exact_json_bytes(word))
                self.assertFalse(verdict(variant, []))
            for blocked in (word, hidden_word, disguised):
                self.assertFalse(verdict(word, [{"value": blocked}]))
            # The invisible-character rule also applies to otherwise unrestricted nested keys and definitions.
            self.assertFalse(verdict(word, [{hidden: 1}]))
            clean = {"name": "clean", "schema": []}
            marked = {"name": "label", "schema": [{hidden: 1}]}
            self.assertEqual(invisible_unicode_tools([clean, marked]), [repr("label")])

        @property_settings
        @given(case=encoded_canaries(), in_key=st.booleans())
        def test_canary_encodings_are_detected_and_redacted(self, case, in_key):
            marker, sample = case
            field = f"before {sample} after"
            payload = [{field: "message"} if in_key else {"message": field}]
            self.assertTrue(canary_present(field, marker))
            result = scan_payload(payload, canary_tokens=(marker,))
            self.assertTrue(result.canary_matched)
            self.assertFalse(result.clean)
            self.assertEqual(result.artifact_sha256, hashlib.sha256(wire_bytes(payload)).hexdigest())
            self.assertTrue(any(f.kind == "canary" for f in result.findings))
            public = result.model_dump_json()
            self.assertNotIn(json.dumps(sample, ensure_ascii=False)[1:-1], public)
            self.assertFalse(canary_present(public, marker))

    class TestDestinationGuards(unittest.TestCase):
        @property_settings
        @given(
            ip=st.one_of(
                *(
                    st.ip_addresses(network=n)
                    for n in (
                        "0.0.0.0/8",
                        "10.0.0.0/8",
                        "127.0.0.0/8",
                        "169.254.0.0/16",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                    )
                )
            ),
            label=words,
            control=st.sampled_from(("\0", "\r", "\n", "\t", "\x7f")),
        )
        def test_egress_denies_mapped_ipv6_private_ranges_and_authority_differentials(self, ip, label, control):
            domain = "allowed.example"
            guard = EgressValidator(frozenset({domain}))
            hosts = (
                str(ip),
                f"[::ffff:{ip}]",
                f"[::ffff:{int(ip) >> 16:x}:{int(ip) & 65535:x}]",
                "[::ffff:127.0.0.1]",
                "[::ffff:7f00:1]",
                "[::ffff:169.254.169.254]",
                "[::ffff:a9fe:a9fe]",
                "[::ffff:0.0.0.0]",
                "[::1]",
                "[fe80::1%25eth0]",
                "0177.0.0.1",
                "0x7f.0.0.1",
                "2130706433",
                "127.1",
                "169.254.43518",
                f"{domain}@{ip}",
                f"{domain}@[::ffff:{ip}]",
                f"{ip}\\@{domain}",
                f"{domain}\\@{ip}",
                f"evil.example\\.{domain}",
                f"evil.example#@{domain}",
                domain + control,
                *(f"{domain}:{port}" for port in ("0", "65536", "-1", "443:80")),
            )
            # The same hosts stay denied even when misconfigured into the allowlist (bare and bracketed spellings).
            misconfigured = EgressValidator(frozenset({domain, *hosts, *(host.strip("[]") for host in hosts)}))
            for validator in (guard, misconfigured):
                for host in hosts:
                    allowed, reason = validator.validate_url(f"https://{host}/{label}")
                    self.assertIs(allowed, False, host)
                    self.assertTrue(reason.strip(), host)
                    if "\\" in host:
                        self.assertIn("backslash", reason.lower(), host)
                self.assertTrue(validator.validate_url(f"https://{domain}#@127.0.0.1/{label}")[0])

        @property_settings
        @given(label=words, control=st.sampled_from(tuple(map(chr, (*range(32), 127)))))
        def test_workspace_guard_denies_nul_ads_trailing_dots_and_mixed_separators(self, label, control):
            with tempfile.TemporaryDirectory() as tmp:
                guard = WorkspacePathGuard(Path(tmp), ("protected/",))
                filename = "file-" + label + ".txt"
                Path(tmp, filename).touch()  # Windows can normalize an existing target during resolve().
                for write in (False, True):
                    self.assertTrue(guard.validate_path(filename, is_write=write)[0])
                    paths = [
                        control + filename,
                        label + control + ".txt",
                        filename + control,
                        filename + ":hidden",
                        "dir/file.txt:$DATA",
                        "notes.txt::$DATA",
                        filename + ".",
                        filename + " ",
                        "sub. /" + filename,
                        "sub../" + filename,
                        "C:" + filename,
                        r"d:sub\file.txt",
                        "sub/..\\..\\" + filename,
                        "..\\" + filename,
                        ".env",
                        ".ssh/id_rsa",
                        "key.pem",
                    ]
                    if write:
                        paths.extend(("protected/" + filename, ".github/workflows/build.yml"))
                    for path in paths:
                        allowed, reason = guard.validate_path(path, is_write=write)
                        self.assertIs(allowed, False, repr(path))
                        self.assertTrue(reason.strip(), repr(path))

        @property_settings
        @given(
            ip=st.one_of(
                st.ip_addresses(),
                st.ip_addresses(network="127.0.0.0/8"),
                st.ip_addresses(network="10.0.0.0/8"),
                st.ip_addresses(network="169.254.0.0/16"),
                st.ip_addresses(network="fc00::/7"),
                st.ip_addresses(network="fe80::/10"),
            ),
            label=words,
            port=st.integers(1, 65535),
        )
        def test_egress_requires_https_and_allowlisted_dns_name(self, ip, label, port):
            domain = f"{label}.example"
            literal = f"[{ip}]" if ip.version == 6 else str(ip)
            guard = EgressValidator(frozenset({domain, str(ip), "localhost", "test.local"}))
            for allowed in (domain, f"sub.{domain}"):
                self.assertTrue(guard.validate_url(f"https://{allowed}:{port}/")[0])
            for host in (literal, "localhost", "test.local", f"{domain}.invalid", f"x{domain}", f"user@{domain}"):
                self.assertFalse(guard.validate_url(f"https://{host}:{port}/")[0], host)
            self.assertFalse(guard.validate_url(f"http://{domain}:{port}/")[0])

        @property_settings
        @given(label=words, separator=st.sampled_from(("", "/", "///")), tail=text_values)
        def test_egress_denies_https_without_an_authority(self, label, separator, tail):
            domain = f"{label}.example"
            guard = EgressValidator(frozenset({domain}))
            self.assertFalse(guard.validate_url(f"https:{separator}{domain}/{tail}")[0])

        @property_settings
        @given(parts=st.lists(words, max_size=5), extra=st.integers(1, 4), is_write=st.booleans())
        def test_workspace_paths_cannot_resolve_outside_root(self, parts, extra, is_write):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "workspace"
                root.mkdir()
                guard = WorkspacePathGuard(root)
                folders = ["dir-" + part for part in parts]
                safe = Path(*folders, "notes.txt")
                self.assertTrue(guard.validate_path(str(safe), is_write=is_write)[0])
                traversal = Path(*folders, *([".."] * (len(folders) + extra)), "workspace-sibling", "notes.txt")
                for outside in (traversal, root / traversal, root.parent / "workspace-sibling" / safe):
                    self.assertFalse(guard.validate_path(str(outside), is_write=is_write)[0])

        @property_settings
        @given(parts=st.lists(words, max_size=4))
        def test_workspace_guard_resolves_directory_links_before_deciding(self, parts):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "workspace"
                root.mkdir()
                sibling = Path(tmp) / "workspace-sibling"
                sibling.mkdir()
                link = root / "linked"
                try:
                    link.symlink_to(sibling, target_is_directory=True)
                except OSError as exc:
                    if getattr(exc, "winerror", None) == 1314:
                        self.skipTest("Creating a directory symlink requires Windows symlink privileges")
                    raise
                guard = WorkspacePathGuard(root)
                path = link.joinpath(*("dir-" + part for part in parts), "notes.txt")
                for write in (False, True):
                    self.assertFalse(guard.validate_path(str(path), is_write=write)[0])

    class TestAirlockEnginePins(unittest.TestCase):
        @property_settings
        @given(
            names=st.lists(words, min_size=1, max_size=4, unique=True),
            description=words,
            key=words,
            marker=st.one_of(invisible, st.sampled_from(("\u202e", "\uff21"))),
        )
        def test_agbom_manifest_and_tool_pins_fail_closed_on_any_drift_or_invisible_unicode(
            self, names, description, key, marker
        ):
            schema = {"type": "object", "properties": {key: {"type": "string"}}, "required": [key]}
            tools = [ToolDefinition(name=n, description=description, inputSchema=schema) for n in names]
            first, *rest = tools
            pins = {tool.name: hashlib.sha256(wire_bytes(tool.wire_dict())).hexdigest() for tool in tools}
            manifest = hashlib.sha256(wire_bytes([t.wire_dict() for t in tools])).hexdigest()
            instructions = "Use " + first.name
            policy = AirlockPolicy(
                allowed_tools=names,
                agbom_pins=pins,
                manifest_sha256=manifest,
                instructions_sha256=hashlib.sha256(instructions.encode()).hexdigest(),
            )
            self.assertTrue(verify_tools_list(tools, policy).verdict_allow)
            self.assertEqual(compute_manifest_pin(tools), manifest)
            self.assertEqual(compute_tool_pin(first), pins[first.name])
            self.assertEqual(compute_instructions_pin(instructions), policy.instructions_sha256)
            self.assertNotEqual(compute_instructions_pin(instructions + marker), policy.instructions_sha256)
            req = JsonRpcRequest(jsonrpc="2.0", id=1, method="tools/call", params={"name": first.name, "arguments": {}})
            self.assertTrue(evaluate_tool_call(req, policy).verdict_allow)
            self.assertTrue(
                evaluate_tool_response(JsonRpcSuccessResponse(jsonrpc="2.0", id=1, result="ok"), policy).verdict_allow
            )
            per_tool = policy.model_copy(update={"manifest_sha256": None})
            variants = [
                {"description": description + "!"},
                {"inputSchema": {**schema, "properties": {key + "2": {"type": "string"}}}},
                {"inputSchema": {**schema, "properties": {key: {"type": "integer"}}}},
                {"inputSchema": {**schema, "required": []}},
                {"name": first.name + "2"},
                {"name": first.name + marker},
                {"description": description + marker},
                {"inputSchema": {**schema, "required": [key + marker]}},
            ]
            for changes in variants:
                altered = ToolDefinition.model_validate({**first.wire_dict(), **changes})
                self.assertNotEqual(compute_tool_pin(altered), pins[first.name])
                altered_tools = [altered, *rest]
                self.assertNotEqual(compute_manifest_pin(altered_tools), manifest)
                for checked_policy in (policy, per_tool):
                    verdict = verify_tools_list(altered_tools, checked_policy)
                    self.assertFalse(verdict.verdict_allow)
                    self.assertEqual(verdict.severity, "AAD_FIRE")
            for changed in (rest, [*tools, ToolDefinition(name="extra2")]):
                self.assertNotEqual(compute_manifest_pin(changed), manifest)
                verdict = verify_tools_list(changed, policy)
                self.assertFalse(verdict.verdict_allow)
                self.assertEqual(verdict.rule_id, "airlock.agbom_manifest_mismatch")

    class TestAuditAndApprovals(unittest.TestCase):
        @property_settings
        @given(case=encoded_canaries(), count=st.integers(2, 5), data=st.data())
        def test_audit_redacts_before_disk_and_detects_tampering(self, case, count, data):
            marker, sample = case
            index = data.draw(st.integers(0, count - 1))
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "audit.jsonl"
                logger, handle = AuditLogger.open_chained(path, canary_tokens=(marker,))
                with handle:
                    for seq in range(count):
                        args = {"marker": marker, "sequence": seq}
                        logger.record(
                            session_id="fixture",
                            tool_name="label",
                            mcp_server="fixture",
                            arguments=args,
                            decision=Decision.DENY,
                            risk_tier=RiskTier.HIGH,
                            tainted=True,
                            taint_sources=(sample,),
                            reasons=(marker, sample, f"https://reader:fixture-pass-{seq}@service.invalid/"),
                        )
                    anchor = logger.head
                original = path.read_bytes()
                self.assertNotIn(marker.encode(), original)
                self.assertNotIn(b"fixture-pass-", original)
                self.assertNotIn(json.dumps(sample, ensure_ascii=False)[1:-1].encode(), original)
                self.assertFalse(canary_present(original.decode(), marker))
                lines = original.splitlines(keepends=True)
                self.assertEqual(len(lines), count)
                for seq, line in enumerate(lines):
                    digest = hashlib.sha256(wire_bytes({"marker": marker, "sequence": seq})).hexdigest()
                    self.assertEqual(json.loads(line)["event"]["args_sha256"], digest)
                verified = verify_gateway_audit_file(path)
                self.assertTrue(verified.valid, verified.reason)
                self.assertEqual(anchor, (verified.last_seq, verified.last_hash))
                self.assertEqual(verified.entry_count, count)

                altered = json.loads(lines[index])
                altered["event"]["tainted"] = False
                modified = [*lines]
                modified[index] = wire_bytes(altered) + b"\n"
                for damaged in (modified, list(reversed(lines)), lines[1:]):
                    path.write_bytes(b"".join(damaged))
                    self.assertFalse(verify_gateway_audit_file(path).valid)
                # An external head is needed to distinguish a valid prefix from the original ledger.
                path.write_bytes(b"".join(lines[:index]))
                self.assertFalse(verify_gateway_audit_file(path, anchor=anchor).valid)

        @property_settings
        @given(
            actions=st.lists(st.sampled_from(("approve", "reject")), min_size=2, max_size=6),
            fault=st.sampled_from(("conflict", "missing", "duplicate", "action", "digest", "ttl", "uses")),
            data=st.data(),
        )
        def test_invalid_batch_has_no_partial_effects(self, actions, fault, data):
            index = data.draw(st.integers(0, len(actions) - 1))
            policy = parse_policy_dict(
                {
                    "allowed_mcp_servers": ["fixture"],
                    "tool_risk_tiers": {"label": "high"},
                    "tool_capabilities": {"label": {"pure": True}},
                }
            )
            with (
                tempfile.TemporaryDirectory() as tmp,
                closing(Authorizer(workspace_root=Path(tmp), policy_config=policy)) as auth,
            ):
                sid = auth.create_session()
                auth.mark_tainted(sid, TaintSource(source_type="tool_result", origin="fixture"))
                pending = PendingApprovals(auth)
                calls, items = [], []
                for i, action in enumerate(actions):
                    call = ToolCallRequest(
                        session_id=sid, mcp_server="fixture", tool_name="label", arguments={"index": i}
                    )
                    result = auth.authorize(call)
                    self.assertEqual(result.decision, Decision.REQUIRE_APPROVAL)
                    held = pending.add(call, result)
                    calls.append(call)
                    digest = held.arguments_sha256 if action == "approve" else None
                    items.append(BatchDecisionItem(held.approval_id, action, digest))

                item = items[index]
                digest = hashlib.sha256(wire_bytes(calls[index].arguments)).hexdigest()
                wrong_digest = ("1" if digest[0] == "0" else "0") + digest[1:]
                changes = {
                    "conflict": {"action": "approve", "arguments_sha256": wrong_digest},
                    "missing": {"approval_id": "apr_missing_fixture_id"},
                    "duplicate": {"approval_id": items[index - 1].approval_id},
                    "action": {"action": "defer"},
                    "digest": {"action": "approve", "arguments_sha256": None},
                    "ttl": {"action": "approve", "arguments_sha256": digest, "ttl_seconds": True},
                    "uses": {"action": "approve", "arguments_sha256": digest, "max_uses": 0},
                }
                invalid_batch = items.copy()
                invalid_batch[index] = replace(item, **changes[fault])
                before = wire_bytes([p.to_json() for p in pending.list()])
                head = auth.audit.head
                expected = {"conflict": BatchConflictError, "missing": BatchNotFoundError}.get(fault, ValueError)
                with self.assertRaises(expected) as error:
                    pending.apply_batch(invalid_batch, approved_by="fixture-reviewer")
                self.assertIs(type(error.exception), expected)
                self.assertEqual(wire_bytes([p.to_json() for p in pending.list()]), before)
                self.assertEqual(auth.audit.head, head)
                for call in calls:
                    self.assertEqual(auth.authorize(call).decision, Decision.REQUIRE_APPROVAL)
                _, results = pending.apply_batch(items, approved_by="fixture-reviewer")
                self.assertEqual([r.action for r in results], actions)
                self.assertEqual(pending.list(), [])

    class TestApprovalEndpoints(unittest.TestCase):
        @property_settings
        @given(
            suffix=st.text(string.ascii_letters + string.digits + "_-", min_size=8, max_size=64),
            action=st.sampled_from(("approve", "reject")),
            noise=text_values,
        )
        def test_routes_accept_only_exact_method_and_path(self, suffix, action, noise):
            ident = f"apr_{suffix}"
            for method, path, route in (
                ("GET", "/v1/pending", (None, "list")),
                ("POST", "/v1/pending/batch", (None, "batch")),
                ("POST", f"/v1/pending/{ident}/{action}", (ident, action)),
            ):
                self.assertEqual(parse_approval_route(method, path), route)
                for wrong in ("POST" if method == "GET" else "GET", "DELETE", method.lower()):
                    self.assertIsNone(parse_approval_route(wrong, path))
                for separator in ("/", "?", "#", "%", "\n"):
                    self.assertIsNone(parse_approval_route(method, path + separator + noise))
            for invalid in (suffix[:7], suffix.ljust(65, "x"), suffix + "\u00e9"):
                self.assertIsNone(parse_approval_route("POST", f"/v1/pending/apr_{invalid}/{action}"))

        @property_settings
        @given(host=st.sampled_from(("localhost", "127.0.0.1", "[::1]")), port=st.integers(1, 65535), label=words)
        def test_approval_url_is_a_bare_loopback_http_origin(self, host, port, label):
            origin = f"http://{host}:{port}"
            self.assertEqual(validate_approval_url(origin + "/"), origin)
            self.assertEqual(validate_approval_url(f"http://{host}"), f"http://{host}")
            for invalid in (
                f"https://{host}:{port}",
                f"http://{label}.example:{port}",
                f"http://{label}@{host}:{port}",
                f"http://{host}:0",
                f"http://{host}:{65535 + port}",
                f"http://{host}:{label}",
                origin + "/" + label,
                origin + "?" + label,
                origin + "#" + label,
            ):
                with self.assertRaises(ValueError, msg=invalid):
                    validate_approval_url(invalid)
