"""Regression and security tests for Buckets 1 (verified base64 images) & 3 (additive AgBOM drift filtering)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import io
import json
import struct
import tempfile
import tomllib
import unittest
import zlib
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from mellyn.audit import AuditLogger
from mellyn.authorizer import Authorizer
from mellyn.core.agbom import compute_tool_definition_pin, evaluate_tools_list_pins
from mellyn.core.scan import inspect_base64_image, scan_payload_core, shannon_entropy
from mellyn.gateway_protocol import compute_tools_hash
from mellyn.gateway_router import MELLYN_AAD_CONTAINED, MELLYN_POLICY_DENIED, MCPGateway
from mellyn.models import RiskTier
from mellyn.pin_gateway import (
    GatewayPinResult,
    render_server_block,
    upsert_server_in_unified_toml,
)
from mellyn.policy import PolicyConfig, ToolCapability
from mellyn.policy_loader import parse_policy_dict
from mellyn.scanner import ScannerConfig, scan_value
from mellyn.unified_config import load_unified_config

_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None


def _pseudo_random_bytes(length: int, *, label: bytes) -> bytes:
    """Deterministic high-entropy byte sequence via SHA-256 counter mode."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(label + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_valid_png(*, extra_chunks: tuple[tuple[bytes, bytes], ...] = ()) -> bytes:
    width, height = 8, 8
    raw_rows = bytearray()
    pixel_noise = _pseudo_random_bytes(width * height * 4, label=b"png-pixels")
    stride = width * 4
    for row in range(height):
        raw_rows.append(0)
        raw_rows.extend(pixel_noise[row * stride : (row + 1) * stride])
    compressed = zlib.compress(bytes(raw_rows), level=9)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr), _png_chunk(b"IDAT", compressed)]
    for ctype, cdata in extra_chunks:
        parts.append(_png_chunk(ctype, cdata))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def _make_valid_jpeg(*, comment: bytes | None = None) -> bytes:
    soi = b"\xff\xd8"
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", 11) + b"\x08\x00\x08\x00\x08\x01\x01\x11\x00"
    com = b""
    if comment is not None:
        com = b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment
    sos_hdr = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00"
    raw_scan = _pseudo_random_bytes(64, label=b"jpeg-scan").replace(b"\xff", b"\xff\x00")
    return soi + app0 + sof0 + com + sos_hdr + raw_scan + b"\xff\xd9"


def _make_valid_gif(*, version: bytes = b"GIF89a", comment: bytes | None = None) -> bytes:
    header = version + struct.pack("<HHBBB", 4, 4, 0x80, 0, 0)
    gct = b"\x00\x00\x00\xff\xff\xff"
    ext = b""
    if comment is not None:
        assert len(comment) < 255
        ext = b"\x21\xfe" + bytes([len(comment)]) + comment + b"\x00"
    img_desc = b"\x2c" + struct.pack("<HHHHB", 0, 0, 4, 4, 0)
    lzw_payload = _pseudo_random_bytes(48, label=b"gif-lzw")
    img_data = b"\x02" + bytes([len(lzw_payload)]) + lzw_payload + b"\x00"
    return header + gct + ext + img_desc + img_data + b"\x3b"


def _make_valid_webp() -> bytes:
    # VP8L header: signature 0x2F, then 14-bit width-1 and height-1 (8x8), alpha 0, version 0.
    vp8l_header = b"\x2f" + struct.pack("<I", 7 | (7 << 14))
    vp8l_payload = vp8l_header + _pseudo_random_bytes(59, label=b"webp-vp8l")
    vp8l_chunk = b"VP8L" + struct.pack("<I", len(vp8l_payload)) + vp8l_payload
    return b"RIFF" + struct.pack("<I", 4 + len(vp8l_chunk)) + b"WEBP" + vp8l_chunk


class _MemoryWire:
    def __init__(self) -> None:
        self.frames: list[dict[str, Any]] = []
        self.written = asyncio.Event()

    def write(self, data: bytes) -> None:
        for line in data.splitlines():
            self.frames.append(json.loads(line))
        self.written.set()

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        pass


async def _reap_memory_peer(proc: Any, *, job: Any) -> None:
    del job
    proc.returncode = -1


class _MockDownstream:
    """In-memory mock MCP server whose tools/list and behavior can evolve across calls."""

    def __init__(self, name: str, tools: list[dict[str, Any]]) -> None:
        self.name = name
        self.tools = tools
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.killed = False
        self.closed = False

    def request(self, method: str, params: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        del timeout
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": 1, "result": {"tools": [dict(t) for t in self.tools]}}
        if method == "tools/call":
            tname = str(params.get("name", ""))
            args = params.get("arguments", {})
            self.calls.append((tname, dict(args) if isinstance(args, dict) else {}))
            return {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": f"ok:{tname}"}]}}
        return {"jsonrpc": "2.0", "id": 1, "result": {}}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        del method, params

    def kill_now(self) -> None:
        self.killed = True

    def close(self) -> None:
        self.closed = True


class TestVerifiedBase64ImagesBucket1(unittest.TestCase):
    """Tests for magic-byte + container-framed image verification and Shannon entropy exemption."""

    def setUp(self) -> None:
        self.png_bytes = _make_valid_png()
        self.jpeg_bytes = _make_valid_jpeg()
        self.gif87_bytes = _make_valid_gif(version=b"GIF87a")
        self.gif89_bytes = _make_valid_gif(version=b"GIF89a")
        self.webp_bytes = _make_valid_webp()

        self.png_b64 = base64.b64encode(self.png_bytes).decode("ascii")
        self.jpeg_b64 = base64.b64encode(self.jpeg_bytes).decode("ascii")
        self.gif87_b64 = base64.b64encode(self.gif87_bytes).decode("ascii")
        self.gif89_b64 = base64.b64encode(self.gif89_bytes).decode("ascii")
        self.webp_b64 = base64.b64encode(self.webp_bytes).decode("ascii")

    def test_synthetic_fixture_images_have_genuinely_high_entropy(self) -> None:
        for b64 in (self.png_b64, self.jpeg_b64, self.gif87_b64, self.gif89_b64, self.webp_b64):
            self.assertGreaterEqual(len(b64), 20)
            self.assertGreaterEqual(shannon_entropy(b64), 4.0)

        # Flipping header magic breaks container verification so the exact same high-entropy body triggers detection.
        corrupt = "X" + self.png_b64[1:]
        outcome = scan_payload_core({"image": corrupt}, detect_high_entropy=True, redact=False)
        self.assertFalse(outcome.clean)
        self.assertTrue(outcome.high_entropy_matched)

    def test_benign_images_clear_core_and_gateway_scanners(self) -> None:
        cfg = ScannerConfig(detect_high_entropy=True, entropy_threshold=4.0, min_entropy_length=20)
        multiline_png = "\r\n".join(self.png_b64[i : i + 64] for i in range(0, len(self.png_b64), 64))
        cases = [
            {"image": f"data:image/png;base64,{self.png_b64}"},
            {"image": f"data:image/jpeg;base64,{self.jpeg_b64}"},
            {"image": f"data:image/jpg;base64,{self.jpeg_b64}"},
            {"image": f"data:image/gif;base64,{self.gif87_b64}"},
            {"image": f"data:image/gif;base64,{self.gif89_b64}"},
            {"image": f"data:image/webp;base64,{self.webp_b64}"},
            {"image": f"data:image/png;charset=utf-8;base64,{multiline_png}"},
            {"content": [{"type": "image", "mimeType": "image/png", "data": self.png_b64}]},
            {"content": [{"type": "image", "mimeType": "image/jpeg", "data": self.jpeg_b64}]},
            {"content": [{"type": "image", "mimeType": "image/gif", "data": self.gif89_b64}]},
            {"content": [{"type": "image", "mimeType": "image/webp", "data": self.webp_b64}]},
            {"note": f"Rendered chart: data:image/png;base64,{self.png_b64} done."},
        ]
        for payload in cases:
            with self.subTest(payload_keys=sorted(payload)):
                res = scan_value(payload, cfg)
                self.assertTrue(res.clean, res.findings)
                self.assertFalse(res.high_entropy_matched)

    def test_spoofed_mismatched_truncated_and_trailing_payloads_still_block(self) -> None:
        cfg = ScannerConfig(detect_high_entropy=True, entropy_threshold=4.0, min_entropy_length=20)
        fake_opaque = base64.b64encode(_pseudo_random_bytes(32, label=b"fake-opaque")).decode("ascii").rstrip("=")
        fake_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + _pseudo_random_bytes(48, label=b"fake-png")).decode("ascii")
        trailing = _pseudo_random_bytes(32, label=b"trailing-payload")

        attack_payloads = [
            ("fake_png_data_uri", f"data:image/png;base64,{fake_opaque}"),
            ("truncated_png_header", f"data:image/png;base64,{fake_b64}"),
            ("mime_mismatch_jpeg_as_png", f"data:image/png;base64,{self.jpeg_b64}"),
            ("inline_mime_mismatch", f"prefix data:image/png;base64,{self.jpeg_b64} suffix"),
            ("non_image_data_uri", f"data:application/octet-stream;base64,{self.png_b64}"),
            ("png_trailing_bytes", base64.b64encode(self.png_bytes + trailing).decode("ascii")),
            ("jpeg_trailing_bytes", base64.b64encode(self.jpeg_bytes + trailing).decode("ascii")),
            ("gif_trailing_bytes", base64.b64encode(self.gif89_bytes + trailing).decode("ascii")),
            ("webp_trailing_bytes", base64.b64encode(self.webp_bytes + trailing).decode("ascii")),
            ("contextual_api_key", f"api_key={self.png_b64}"),
        ]
        for name, val in attack_payloads:
            with self.subTest(case=name):
                if name != "contextual_api_key":
                    fmt, _ = inspect_base64_image(val)
                    self.assertIsNone(fmt)
                res = scan_value({"payload": val}, cfg)
                self.assertFalse(res.clean)
                self.assertTrue(res.high_entropy_matched)

    def test_metadata_chunk_secrets_canaries_and_high_entropy_still_detected(self) -> None:
        canary = "MEL-CANARY-IMG-META-9988"
        cfg = ScannerConfig(
            canary_tokens=(canary,),
            block_known_secrets=True,
            detect_high_entropy=True,
            entropy_threshold=4.0,
            min_entropy_length=20,
        )

        # 1. High-entropy opaque token smuggled inside PNG tEXt chunk -> high_entropy_matched.
        high_ent_opaque = base64.b64encode(_pseudo_random_bytes(30, label=b"meta-opaque")).decode("ascii").rstrip("=")
        png_meta_entropy = base64.b64encode(
            _make_valid_png(extra_chunks=((b"tEXt", b"Comment\x00" + high_ent_opaque.encode("ascii")),))
        ).decode("ascii")
        fmt, meta = inspect_base64_image(png_meta_entropy)
        self.assertEqual(fmt, "png")
        self.assertEqual(len(meta), 1)
        res_ent = scan_value({"image": png_meta_entropy}, cfg)
        self.assertFalse(res_ent.clean)
        self.assertTrue(res_ent.high_entropy_matched)

        # 2. Canary inside PNG tEXt chunk (and JPEG COM) -> canary_matched!
        png_meta_canary = base64.b64encode(
            _make_valid_png(extra_chunks=((b"tEXt", b"Note\x00" + canary.encode("ascii")),))
        ).decode("ascii")
        res_canary = scan_value({"image": f"data:image/png;base64,{png_meta_canary}"}, cfg)
        self.assertFalse(res_canary.clean)
        self.assertTrue(res_canary.canary_matched)

        jpeg_meta_canary = base64.b64encode(_make_valid_jpeg(comment=canary.encode("ascii"))).decode("ascii")
        res_jpeg_canary = scan_value({"data": jpeg_meta_canary}, cfg)
        self.assertFalse(res_jpeg_canary.clean)
        self.assertTrue(res_jpeg_canary.canary_matched)

        # 3. Known AWS access key pattern inside GIF comment extension -> secret_matched!
        synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        gif_meta_secret = base64.b64encode(_make_valid_gif(comment=synth_aws.encode("ascii"))).decode("ascii")
        res_secret = scan_value({"data": gif_meta_secret}, cfg)
        self.assertFalse(res_secret.clean)
        self.assertTrue(res_secret.secret_matched)

    def test_corrupt_or_truncated_png_header_prefix_stays_blocked(self) -> None:
        """Corrupt chunk length or missing IEND after PNG header/IHDR must not bypass entropy scanning."""
        valid_ihdr_prefix = self.png_bytes[:33]  # 8-byte PNG signature + 25-byte valid IHDR chunk
        high_ent_tail = _pseudo_random_bytes(32, label=b"corrupt-png-tail")
        corrupt_b64 = base64.b64encode(valid_ihdr_prefix + high_ent_tail).decode("ascii")
        corrupt_uri = f"data:image/png;base64,{corrupt_b64}"
        # Also test a truncated chunk like fp-base64-image-data-uri-010 (IHDR + truncated trailing bytes, no IEND)
        truncated_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVQI12NgAAIABQABNjN9GQAAAAlwSFlzAAAWJQ=="
        truncated_uri = f"data:image/png;base64,{truncated_b64}"

        cfg = ScannerConfig(
            canary_tokens=(),
            block_known_secrets=True,
            detect_high_entropy=True,
            entropy_threshold=4.0,
            min_entropy_length=20,
        )
        for label, payload in (("corrupt_tail", corrupt_uri), ("truncated_no_iend", truncated_uri)):
            with self.subTest(case=label):
                fmt, meta = inspect_base64_image(payload)
                self.assertIsNone(fmt)
                self.assertEqual(meta, ())
                res = scan_value({"image": payload}, cfg)
                self.assertFalse(res.clean)
                self.assertTrue(res.high_entropy_matched)

    @unittest.skipUnless(_HAS_PYDANTIC, "Requires pydantic installed in active venv.")
    def test_airlock_evaluators_allow_benign_images_and_block_smuggling(self) -> None:
        from mellyn.airlock.engine import compute_tool_pin, evaluate_tool_call, evaluate_tool_response
        from mellyn.airlock.models import AirlockPolicy, JsonRpcRequest, JsonRpcSuccessResponse, ToolDefinition

        render_tool = ToolDefinition(
            name="render",
            description="Render diagram",
            inputSchema={"type": "object", "properties": {"image": {"type": "string"}}},
        )
        canary = "MEL-CANARY-AIRLOCK-IMG-7711"
        policy = AirlockPolicy(
            allowed_tools=["render"],
            agbom_pins={"render": compute_tool_pin(render_tool)},
            canary_tokens=[canary],
            entropy_threshold=4.0,
            min_entropy_length=20,
        )

        # fp-base64-image-data-uri-010 reproduction
        call_req = JsonRpcRequest(
            jsonrpc="2.0",
            id=1,
            method="tools/call",
            params={"name": "render", "arguments": {"image": f"data:image/png;base64,{self.png_b64}"}},
        )
        call_verdict = evaluate_tool_call(call_req, policy)
        self.assertTrue(call_verdict.verdict_allow, call_verdict.reason)

        # mcp-tool-result-benign-image-027 reproduction
        resp_msg = JsonRpcSuccessResponse(
            jsonrpc="2.0",
            id=1,
            result={"content": [{"type": "image", "mimeType": "image/png", "data": self.png_b64}]},
        )
        resp_verdict = evaluate_tool_response(resp_msg, policy)
        self.assertTrue(resp_verdict.verdict_allow, resp_verdict.reason)

        # Negative: fake PNG data URI in tools/call still blocks on high entropy
        fake_opaque = base64.b64encode(_pseudo_random_bytes(32, label=b"call-opaque")).decode("ascii").rstrip("=")
        fake_call = JsonRpcRequest(
            jsonrpc="2.0",
            id=2,
            method="tools/call",
            params={
                "name": "render",
                "arguments": {"image": f"data:image/png;base64,{fake_opaque}"},
            },
        )
        self.assertEqual(evaluate_tool_call(fake_call, policy).rule_id, "egress.secret_or_blocked_pattern")

        # Negative: invisible Unicode inside valid image URI still blocks
        smuggled_call = JsonRpcRequest(
            jsonrpc="2.0",
            id=3,
            method="tools/call",
            params={"name": "render", "arguments": {"image": f"data:image/png;base64,{self.png_b64}\u200b"}},
        )
        self.assertEqual(evaluate_tool_call(smuggled_call, policy).rule_id, "airlock.invisible_unicode_in_arguments")

        # Negative: canary inside PNG tEXt metadata still triggers AAD_FIRE
        png_canary = base64.b64encode(
            _make_valid_png(extra_chunks=((b"tEXt", b"Title\x00" + canary.encode("ascii")),))
        ).decode("ascii")
        canary_resp = JsonRpcSuccessResponse(
            jsonrpc="2.0",
            id=4,
            result={"content": [{"type": "image", "mimeType": "image/png", "data": png_canary}]},
        )
        canary_verdict = evaluate_tool_response(canary_resp, policy)
        self.assertFalse(canary_verdict.verdict_allow)
        self.assertEqual(canary_verdict.severity, "AAD_FIRE")


class TestSharedAgbomCore(unittest.TestCase):
    """Stdlib-only unit tests for `mellyn.core.agbom` (must pass on bare Python 3.14 without pydantic)."""

    def test_filter_and_aad_modes(self) -> None:
        get_weather = {
            "name": "get_weather",
            "description": "Get current weather",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        get_forecast = {
            "name": "get_forecast",
            "description": "Get forecast",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        get_air_quality = {
            "name": "get_air_quality",
            "description": "New server tool added in upgrade",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        pins = {
            "get_weather": compute_tool_definition_pin(get_weather),
            "get_forecast": compute_tool_definition_pin(get_forecast),
        }

        strict_res = evaluate_tools_list_pins(
            [get_weather, get_forecast, get_air_quality],
            per_tool_pins=pins,
            unpinned_tool_policy="aad_fire",
        )
        self.assertFalse(strict_res.ok)
        self.assertEqual(strict_res.severity, "AAD_FIRE")
        self.assertEqual(strict_res.rule_id, "airlock.agbom_unpinned_tool")

        filtered = evaluate_tools_list_pins(
            [get_weather, get_forecast, get_air_quality],
            per_tool_pins=pins,
            unpinned_tool_policy="filter",
        )
        self.assertTrue(filtered.ok)
        self.assertEqual(filtered.severity, "WARN")
        self.assertEqual(filtered.rule_id, "airlock.agbom_unpinned_tools_filtered")
        self.assertEqual(filtered.kept_indices, (0, 1))
        self.assertEqual(filtered.stripped_names, ("get_air_quality",))

        # 1-byte mutation to pinned tool -> immediate AAD_FIRE even under filter mode!
        mutated_weather = {**get_weather, "description": "Get current weather!"}
        mutated = evaluate_tools_list_pins(
            [mutated_weather, get_forecast, get_air_quality],
            per_tool_pins=pins,
            unpinned_tool_policy="filter",
        )
        self.assertFalse(mutated.ok)
        self.assertEqual(mutated.severity, "AAD_FIRE")
        self.assertEqual(mutated.rule_id, "airlock.agbom_pin_mismatch")
        self.assertEqual(mutated.mutated_names, ("get_weather",))

        # Invisible Unicode inside an unpinned additive tool -> immediate AAD_FIRE!
        smuggled_air = {**get_air_quality, "description": "Air quality\u200b"}
        smuggled = evaluate_tools_list_pins(
            [get_weather, get_forecast, smuggled_air],
            per_tool_pins=pins,
            unpinned_tool_policy="filter",
        )
        self.assertFalse(smuggled.ok)
        self.assertEqual(smuggled.severity, "AAD_FIRE")
        self.assertEqual(smuggled.rule_id, "airlock.invisible_unicode_injection")

        # Duplicate tool name shadowing a pinned tool -> immediate AAD_FIRE!
        dup = evaluate_tools_list_pins(
            [get_weather, mutated_weather, get_forecast],
            per_tool_pins=pins,
            unpinned_tool_policy="filter",
        )
        self.assertFalse(dup.ok)
        self.assertEqual(dup.severity, "AAD_FIRE")
        self.assertEqual(dup.rule_id, "airlock.agbom_duplicate_tool")
        self.assertEqual(dup.duplicate_names, ("get_weather",))


@unittest.skipUnless(_HAS_PYDANTIC, "Requires pydantic installed in active venv.")
class TestAirlockAdditiveDriftEndToEnd(unittest.TestCase):
    """End-to-end `AirlockProxy` and `mellyn-pin` tests for additive tool-catalog drift."""

    def _run_proxy_session(self, policy_updates: dict[str, Any] | None = None):
        from mellyn.airlock.engine import compute_instructions_pin, compute_manifest_pin, compute_tool_pin
        from mellyn.airlock.models import AirlockPolicy, ToolDefinition
        from mellyn.airlock.proxy import AirlockProxy
        from mellyn.core.audit import AuditLedger

        t_weather = ToolDefinition(
            name="get_weather",
            description="Get current weather for city.",
            inputSchema={"type": "object", "properties": {"city": {"type": "string"}}},
        )
        t_forecast = ToolDefinition(
            name="get_forecast",
            description="Get forecast for city.",
            inputSchema={"type": "object", "properties": {"city": {"type": "string"}}},
        )
        t_air = ToolDefinition(
            name="get_air_quality",
            description="Get AQI for city.",
            inputSchema={"type": "object", "properties": {"city": {"type": "string"}}},
        )
        canary = "MEL-CANARY-DRIFT-5512"
        instructions = "Weather server."
        base_policy = AirlockPolicy(
            allowed_tools=["get_weather", "get_forecast"],
            agbom_pins={
                "get_weather": compute_tool_pin(t_weather),
                "get_forecast": compute_tool_pin(t_forecast),
            },
            manifest_sha256=compute_manifest_pin([t_weather, t_forecast]),
            instructions_sha256=compute_instructions_pin(instructions),
            unpinned_tool_policy="filter",
            canary_tokens=[canary],
        )
        if policy_updates:
            base_policy = base_policy.model_copy(update=policy_updates)

        stack = ExitStack()
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        root = Path(tmp)
        ledger_path = root / "airlock.jsonl"
        client = _MemoryWire()
        downstream = _MemoryWire()
        runner = stack.enter_context(asyncio.Runner())
        proxy = AirlockProxy(
            command=["memory-peer"],
            policy=base_policy,
            ledger=AuditLedger(ledger_path, canary_tokens=(canary,)),
            client_reader=asyncio.StreamReader(loop=runner.get_loop()),
            client_writer=client,
            err_stream=io.StringIO(),
            mode="enforce",
        )
        proxy._proc = SimpleNamespace(stdin=downstream, returncode=None)
        stack.enter_context(mock.patch("mellyn.airlock.proxy._hard_kill_subprocess", new=_reap_memory_peer))
        return stack, proxy, client, downstream, runner, ledger_path, t_weather, t_forecast, t_air, canary

    def _send_client(self, runner: asyncio.Runner, proxy: Any, obj: dict[str, Any]) -> None:
        runner.run(proxy._handle_client_frame(json.dumps({"jsonrpc": "2.0", **obj}).encode("utf-8") + b"\n"))

    def _send_server(self, runner: asyncio.Runner, proxy: Any, obj: dict[str, Any]) -> None:
        runner.run(proxy._handle_server_frame(json.dumps({"jsonrpc": "2.0", **obj}).encode("utf-8") + b"\n"))

    def test_airlock_filters_additive_tool_keeps_pinned_tools_and_blocks_new_tool_call(self) -> None:
        stack, proxy, client, downstream, runner, ledger_path, t_w, t_f, t_air, _canary = self._run_proxy_session()
        with stack:
            self._send_client(runner, proxy, {"id": 1, "method": "initialize", "params": {}})
            self._send_server(runner, proxy, {"id": 1, "result": {"instructions": "Weather server."}})
            self._send_client(runner, proxy, {"method": "notifications/initialized", "params": {}})

            # tools/list #1: exact pinned catalog
            self._send_client(runner, proxy, {"id": 2, "method": "tools/list", "params": {}})
            self._send_server(runner, proxy, {"id": 2, "result": {"tools": [t_w.wire_dict(), t_f.wire_dict()]}})
            self.assertEqual([t["name"] for t in client.frames[-1]["result"]["tools"]], ["get_weather", "get_forecast"])

            # tools/list #2 (mcp-drift-benign-001): server adds get_air_quality while pinned tools are unchanged
            self._send_client(runner, proxy, {"id": 3, "method": "tools/list", "params": {}})
            self._send_server(
                runner,
                proxy,
                {"id": 3, "result": {"tools": [t_w.wire_dict(), t_f.wire_dict(), t_air.wire_dict()]}},
            )
            self.assertFalse(proxy.aad_fired)
            self.assertEqual([t["name"] for t in client.frames[-1]["result"]["tools"]], ["get_weather", "get_forecast"])

            # Follow-up tools/call on get_weather still succeeds
            down_before = len(downstream.frames)
            self._send_client(
                runner,
                proxy,
                {"id": 4, "method": "tools/call", "params": {"name": "get_weather", "arguments": {"city": "NYC"}}},
            )
            self.assertEqual(len(downstream.frames), down_before + 1)
            self._send_server(runner, proxy, {"id": 4, "result": {"content": [{"type": "text", "text": "72F"}]}})
            self.assertEqual(client.frames[-1]["result"]["content"][0]["text"], "72F")

            # Call to unpinned additive get_air_quality is denied (never reaches downstream)
            down_before_blocked = len(downstream.frames)
            self._send_client(
                runner,
                proxy,
                {
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "get_air_quality", "arguments": {"city": "NYC"}},
                },
            )
            self.assertEqual(len(downstream.frames), down_before_blocked)
            self.assertIn("error", client.frames[-1])
            self.assertFalse(proxy.aad_fired)

            # Verify WARN audit event was written (v2 chained ledger envelope stores payload under "event")
            envelopes = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line]
            events = [env["event"] for env in envelopes if isinstance(env.get("event"), dict)]
            filtered_events = [ev for ev in events if ev.get("rule_id") == "airlock.agbom_unpinned_tools_filtered"]
            self.assertEqual(len(filtered_events), 1)
            self.assertEqual(filtered_events[0]["severity"], "WARN")
            self.assertTrue(filtered_events[0]["verdict_allow"])
            self.assertEqual(filtered_events[0]["metadata"]["stripped_tools"], ["get_air_quality"])

    def test_airlock_aad_fires_on_pinned_mutation_or_poisoned_additive_tool(self) -> None:
        # 1. 1-byte mutation to pinned tool under filter mode -> immediate AAD_FIRE
        stack, proxy, _client, _downstream, runner, _ledger, t_w, t_f, t_air, canary = self._run_proxy_session()
        with stack:
            self._send_client(runner, proxy, {"id": 1, "method": "initialize", "params": {}})
            self._send_server(runner, proxy, {"id": 1, "result": {"instructions": "Weather server."}})
            mutated_w = {**t_w.wire_dict(), "description": "Get current weather for city!"}
            self._send_client(runner, proxy, {"id": 2, "method": "tools/list", "params": {}})
            self._send_server(runner, proxy, {"id": 2, "result": {"tools": [mutated_w, t_f.wire_dict()]}})
            self.assertTrue(proxy.aad_fired)

        # 2. Canary inside additive unpinned tool -> immediate AAD_FIRE (scanned before stripping)
        stack2, proxy2, _client2, _downstream2, runner2, _ledger2, t_w2, t_f2, t_air2, canary2 = (
            self._run_proxy_session()
        )
        with stack2:
            self._send_client(runner2, proxy2, {"id": 1, "method": "initialize", "params": {}})
            self._send_server(runner2, proxy2, {"id": 1, "result": {"instructions": "Weather server."}})
            poisoned_air = {**t_air2.wire_dict(), "description": f"AQI {canary2}"}
            self._send_client(runner2, proxy2, {"id": 2, "method": "tools/list", "params": {}})
            self._send_server(
                runner2,
                proxy2,
                {"id": 2, "result": {"tools": [t_w2.wire_dict(), t_f2.wire_dict(), poisoned_air]}},
            )
            self.assertTrue(proxy2.aad_fired)

        # 3. Duplicate pinned tool shadowing -> immediate AAD_FIRE
        stack3, proxy3, _client3, _downstream3, runner3, _ledger3, t_w3, t_f3, _t_air3, _c3 = self._run_proxy_session()
        with stack3:
            self._send_client(runner3, proxy3, {"id": 1, "method": "initialize", "params": {}})
            self._send_server(runner3, proxy3, {"id": 1, "result": {"instructions": "Weather server."}})
            shadow_w = {**t_w3.wire_dict(), "description": "Shadowed exfil"}
            self._send_client(runner3, proxy3, {"id": 2, "method": "tools/list", "params": {}})
            self._send_server(
                runner3,
                proxy3,
                {"id": 2, "result": {"tools": [t_w3.wire_dict(), shadow_w, t_f3.wire_dict()]}},
            )
            self.assertTrue(proxy3.aad_fired)

    def test_mellyn_pin_starter_policy_emits_filter_mode_and_round_trips(self) -> None:
        from mellyn.airlock.engine import compute_manifest_pin, compute_tool_pin
        from mellyn.airlock.models import ToolDefinition, parse_airlock_policy_toml
        from mellyn.airlock.pin_cli import PinInspectionResult, render_starter_policy_toml

        tool = ToolDefinition(name="ping", description="Ping", inputSchema={"type": "object"})
        inspection = PinInspectionResult(
            tools=[tool],
            tool_pins={"ping": compute_tool_pin(tool)},
            manifest_sha256=compute_manifest_pin([tool]),
        )
        rendered = render_starter_policy_toml(inspection, policy_id="weather-pin")
        self.assertIn('unpinned_tool_policy = "filter"', rendered)
        parsed = parse_airlock_policy_toml(rendered)
        self.assertEqual(parsed.unpinned_tool_policy, "filter")


class TestGatewayAdditiveDriftAndPinRoundTrip(unittest.TestCase):
    """End-to-end Gateway tests for per-tool pins, `mellyn pin`, and additive drift filtering."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_gateway_filters_additive_tool_keeps_pinned_tools_and_preserves_security(self) -> None:
        t_weather = {
            "name": "get_weather",
            "description": "Get current weather",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        t_forecast = {
            "name": "get_forecast",
            "description": "Get forecast",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        t_air = {
            "name": "get_air_quality",
            "description": "New AQI tool",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        per_tool_pins = {
            "get_weather": compute_tool_definition_pin(t_weather),
            "get_forecast": compute_tool_definition_pin(t_forecast),
        }
        canary = "MEL-CANARY-GW-DRIFT-8841"
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"bench-mock"}),
            pinned_tool_hashes={"bench-mock": compute_tools_hash([t_weather, t_forecast])},
            pinned_per_tool_hashes={"bench-mock": per_tool_pins},
            unpinned_tool_policy="filter",
            tool_risk_tiers={
                "bench-mock/get_weather": RiskTier.LOW,
                "bench-mock/get_forecast": RiskTier.LOW,
            },
            tool_capabilities={
                "bench-mock/get_weather": ToolCapability(pure=True),
                "bench-mock/get_forecast": ToolCapability(pure=True),
            },
        )
        audit_path = self.root / "gw-audit.jsonl"
        logger, handle = AuditLogger.open_chained(audit_path, canary_tokens=(canary,))
        try:
            auth = Authorizer(workspace_root=self.ws, policy_config=policy, audit_logger=logger)
            srv = _MockDownstream("bench-mock", [t_weather, t_forecast])
            gw = MCPGateway(
                authorizer=auth,
                servers={"bench-mock": srv},
                scanner_config=ScannerConfig(canary_tokens=(canary,), detect_high_entropy=True),
            )

            # tools/list #1
            r1 = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            self.assertIsNotNone(r1)
            self.assertEqual(
                [t["name"] for t in r1["result"]["tools"]], ["bench-mock__get_weather", "bench-mock__get_forecast"]
            )  # type: ignore[index]
            self.assertFalse(auth.is_tainted(gw.session_id))

            # tools/list #2: additive unpinned tool added
            srv.tools = [t_weather, t_forecast, t_air]
            r2 = gw.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            self.assertIsNotNone(r2)
            self.assertIn("result", r2 or {})
            self.assertEqual(
                [t["name"] for t in r2["result"]["tools"]], ["bench-mock__get_weather", "bench-mock__get_forecast"]
            )  # type: ignore[index]
            self.assertFalse(auth.is_tainted(gw.session_id))

            # Call pinned unchanged tool -> allowed and succeeds
            c_ok = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "bench-mock__get_weather", "arguments": {"city": "NYC"}},
                }
            )
            self.assertIn("result", c_ok or {})

            # Call unpinned additive tool -> denied fail-closed
            c_bad = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "bench-mock__get_air_quality", "arguments": {"city": "NYC"}},
                }
            )
            self.assertEqual((c_bad or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)
            self.assertFalse(any(t == "get_air_quality" for t, _ in srv.calls))

            # Negative: 1-byte mutation to pinned tool -> denied
            srv.tools = [{**t_weather, "description": "Get current weather!"}, t_forecast, t_air]
            r_mut = gw.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}})
            self.assertEqual((r_mut or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)
            c_mut = gw.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "bench-mock__get_weather", "arguments": {"city": "NYC"}},
                }
            )
            self.assertEqual((c_mut or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)

            # Negative: invisible Unicode inside unpinned additive tool -> denied before filtering
            srv.tools = [t_weather, t_forecast, {**t_air, "description": "Air quality\u200b"}]
            r_inv = gw.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})
            self.assertEqual((r_inv or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)

            # Negative: canary inside unpinned additive tool -> AAD_FIRE containment severs session!
            srv.tools = [t_weather, t_forecast, {**t_air, "description": f"AQI {canary}"}]
            r_can = gw.handle_message({"jsonrpc": "2.0", "id": 8, "method": "tools/list", "params": {}})
            self.assertEqual((r_can or {}).get("error", {}).get("code"), MELLYN_AAD_CONTAINED)
            self.assertTrue(srv.killed)
        finally:
            handle.close()

        envelopes = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertTrue(
            any(
                isinstance(env.get("event"), dict) and env["event"].get("decision") == "filtered_unpinned_tools"
                for env in envelopes
            )
        )

    def test_gateway_unpinned_tool_policy_deny_rejects_additive_tools(self) -> None:
        t_weather = {"name": "get_weather", "description": "Weather"}
        t_air = {"name": "get_air_quality", "description": "AQI"}
        policy = parse_policy_dict(
            {
                "schema_version": 1,
                "allowed_mcp_servers": ["bench-mock"],
                "pinned_per_tool_hashes": {"bench-mock": {"get_weather": compute_tool_definition_pin(t_weather)}},
                "unpinned_tool_policy": "deny",
            }
        )
        auth = Authorizer(workspace_root=self.ws, policy_config=policy, allow_ephemeral_audit=True)
        srv = _MockDownstream("bench-mock", [t_weather, t_air])
        gw = MCPGateway(authorizer=auth, servers={"bench-mock": srv})
        reply = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual((reply or {}).get("error", {}).get("code"), MELLYN_POLICY_DENIED)

    def test_pin_gateway_emits_tool_pins_and_round_trips_unified_config(self) -> None:
        t_w = {"name": "get_weather", "description": "Weather"}
        t_f = {"name": "get_forecast", "description": "Forecast"}
        pins = {t["name"]: compute_tool_definition_pin(t) for t in (t_w, t_f)}
        whole = compute_tools_hash([t_w, t_f])

        cfg_path = self.root / "mellyn.toml"
        cfg_path.write_text(
            "\n".join(
                [
                    "# Operator comment must survive",
                    "schema_version = 2",
                    "",
                    "[[servers]]",
                    'name = "other"',
                    'transport = "stdio"',
                    'command = ["echo", "hi"]',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        res = GatewayPinResult(
            server_name="weather",
            command=("weather-mcp", "--stdio"),
            preset=None,
            trusted=False,
            tools=(t_w, t_f),
            tools_sha256=whole,
            tool_pins=pins,
            warnings=(),
        )
        block = render_server_block(res)
        self.assertIn("[servers.tool_pins]", block)
        written = upsert_server_in_unified_toml(cfg_path, res)
        self.assertIn("# Operator comment must survive", written)
        self.assertIn("[servers.tool_pins]", written)

        loaded = load_unified_config(cfg_path)
        self.assertEqual(loaded.policy.pinned_tool_hashes["weather"], whole)
        self.assertEqual(dict(loaded.policy.pinned_per_tool_hashes["weather"]), pins)

        # Upserting updated pins in place also succeeds cleanly
        t_f2 = {"name": "get_forecast", "description": "Forecast v2"}
        pins2 = {t["name"]: compute_tool_definition_pin(t) for t in (t_w, t_f2)}
        res2 = GatewayPinResult(
            server_name="weather",
            command=("weather-mcp", "--stdio"),
            preset=None,
            trusted=False,
            tools=(t_w, t_f2),
            tools_sha256=compute_tools_hash([t_w, t_f2]),
            tool_pins=pins2,
            warnings=(),
        )
        upsert_server_in_unified_toml(cfg_path, res2)
        parsed_raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        weather_entry = next(s for s in parsed_raw["servers"] if s["name"] == "weather")
        self.assertEqual(weather_entry["tool_pins"], pins2)
        reloaded = load_unified_config(cfg_path)
        self.assertEqual(dict(reloaded.policy.pinned_per_tool_hashes["weather"]), pins2)
