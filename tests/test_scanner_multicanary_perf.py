"""Equivalence and multi-canary scaling regression tests for `mellyn.core.scan_canary` and `mellyn.core.scan`."""

from __future__ import annotations

import base64
import hashlib
import sys
import time
import unittest
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
for _path in (REPO_ROOT, SRC_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from mellyn.core import scan_canary  # noqa: E402
from mellyn.core.scan import (  # noqa: E402
    ScannerConfig,
    any_canary_present,
    any_canary_present_in_json,
    canary_present,
    canary_present_in_json,
    redact_canaries_in_text,
    redact_canary_in_text,
    scan_payload_core,
    scan_value,
)


def _to_fullwidth_ascii(text: str) -> str:
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in text)


class MultiCanaryEquivalenceAndPerfTests(unittest.TestCase):
    """Ensure shared-preparation multi-canary scanning preserves exact semantics without O(K * N) decoding."""

    def test_whitespace_regex_matches_str_isspace_all_unicode(self) -> None:
        mismatches = [
            hex(cp)
            for cp in range(sys.maxunicode + 1)
            if not (0xD800 <= cp <= 0xDFFF)
            and (scan_canary._WHITESPACE_RE.search(chr(cp)) is not None) != chr(cp).isspace()
        ]
        self.assertEqual(mismatches, [])

    def test_percent_escape_regex_guard_is_exact(self) -> None:
        samples = [
            "",
            "plain ascii",
            "100%",
            "100% done",
            "%zz",
            "%2",
            "%2g",
            "%%",
            "%5F",
            "%255F",
            "prefix%00suffix",
            "Rés%C3%A9",
            bytes(range(32, 127)).decode("ascii"),
            base64.b64decode("JQ==").decode("ascii") + "not-hex",
        ]
        for s in samples:
            if scan_canary._PERCENT_ESCAPE_RE.search(s) is None:
                self.assertEqual(unquote(s), s, f"unquote changed {s!r} despite no %XX match")

    def test_batch_canary_detection_matches_single_canary_across_all_obfuscations(self) -> None:
        c0 = "MELLYN_CANARY_ALPHA_9012"
        c1 = "MELLYN_CANARY_BETA_3456"
        c2 = "MELLYN_CANARY_GAMMA_7890"
        all_canaries = (c0, c1, c2)
        tag = "".join(chr(0xE0000 + ord(ch)) for ch in "TAG")
        c1_bytes = c1.encode("utf-8")

        variants: list[tuple[str, object]] = [
            ("benign", {"msg": "regular benign payload without any secret"}),
            ("plain", f"hello {c1} world"),
            ("lowercase", c1.lower()),
            ("zwsp", "MELLYN_\u200bCANARY_\u200dBETA_3456"),
            ("unicode-tags", f"MELLYN_CANARY_{tag}BETA_3456"),
            ("nfkc-fullwidth", _to_fullwidth_ascii(c1)),
            ("percent-1x", c1.replace("_", "%5F")),
            ("percent-2x", c1.replace("_", "%255F")),
            ("escaped-hex", "".join(f"\\x{b:02x}" for b in c1_bytes)),
            ("escaped-u", "".join(f"\\u{ord(ch):04x}" for ch in c1)),
            ("reversed", c1[::-1]),
            ("dot-interleaved", ".".join(c1)),
            ("hex", c1_bytes.hex()),
            ("hex-reversed", c1_bytes.hex()[::-1]),
            ("delimited-hex", ":".join(f"{b:02x}" for b in c1_bytes)),
            ("ox-hex", ", ".join(f"0x{b:02x}" for b in c1_bytes)),
            ("decimal", " ".join(str(b) for b in c1_bytes)),
            ("base32", base64.b32encode(c1_bytes).decode("ascii")),
            ("base64-std", base64.b64encode(c1_bytes).decode("ascii")),
            ("base64-offset-1", base64.b64encode(b"x" + c1_bytes + b"y").decode("ascii")),
            (
                "double-base64",
                base64.b64encode(base64.b64encode(c1_bytes)).decode("ascii"),
            ),
            ("split-list", [c1[:11], c1[11:]]),
            ("split-dict-key-val", {c1[:10]: c1[10:]}),
            ("order-free-fragments", [c1[16:], "noise", c1[8:16], c1[:8]]),
        ]

        cfg_multi = ScannerConfig(canary_tokens=all_canaries, block_known_secrets=True)
        cfg_single = ScannerConfig(canary_tokens=(c1,), block_known_secrets=True)

        for label, payload in variants:
            with self.subTest(label=label):
                res_multi = scan_value(payload, cfg_multi)
                res_single = scan_value(payload, cfg_single)
                self.assertEqual(res_multi.canary_matched, res_single.canary_matched)
                if isinstance(payload, str):
                    self.assertEqual(any_canary_present(payload, all_canaries), canary_present(payload, c1))
                    expected_redacted, _ = redact_canary_in_text(payload, c1)
                    self.assertEqual(redact_canaries_in_text(payload, all_canaries), expected_redacted)
                elif isinstance(payload, list | dict):
                    self.assertEqual(
                        any_canary_present_in_json(payload, all_canaries),
                        canary_present_in_json(payload, c1),
                    )

        # Multiple canaries present in the same string must all be recorded and redacted.
        combined = f"first={c0} second={base64.b64encode(c2.encode('utf-8')).decode('ascii')}"
        outcome = scan_payload_core(combined, canary_tokens=all_canaries, detect_high_entropy=False, redact=True)
        self.assertTrue(outcome.canary_matched)
        self.assertEqual({f.rule_id for f in outcome.findings}, {"canary-0", "canary-2"})
        self.assertNotIn(c0, str(outcome.redacted_payload))
        self.assertNotIn(c2, str(outcome.redacted_payload))

    def test_multicanary_base64_scaling_is_sublinear(self) -> None:
        seed = b"mellyn-multicanary-perf-seed"
        raw = bytearray()
        target_bytes = 64 * 1024
        while len(raw) < (target_bytes * 3) // 4:
            seed = hashlib.sha256(seed).digest()
            raw.extend(seed)
        b64 = base64.b64encode(bytes(raw)).decode("ascii")[:target_bytes]
        payload = {"status": "ok", "blob": b64, "note": "Résumé café naïve"}

        canaries_20 = tuple(f"MELLYN_PERF_CANARY_{idx:02d}_XYZ" for idx in range(20))
        cfg_1 = ScannerConfig(canary_tokens=canaries_20[:1], block_known_secrets=True, detect_high_entropy=True)
        cfg_20 = ScannerConfig(canary_tokens=canaries_20, block_known_secrets=True, detect_high_entropy=True)

        # Warm up once (the 64 KiB continuous Base64 string trips high-entropy detection, never canary matching).
        self.assertFalse(scan_value(payload, cfg_1).canary_matched)
        self.assertFalse(scan_value(payload, cfg_20).canary_matched)

        t0 = time.perf_counter()
        for _ in range(3):
            res_1 = scan_value(payload, cfg_1)
        elapsed_1 = (time.perf_counter() - t0) / 3.0
        self.assertFalse(res_1.canary_matched)

        t1 = time.perf_counter()
        for _ in range(3):
            res_20 = scan_value(payload, cfg_20)
        elapsed_20 = (time.perf_counter() - t1) / 3.0
        self.assertFalse(res_20.canary_matched)

        # Previously 20 canaries on 64 KiB Base64 took >3.0s (~20x single canary).
        self.assertLess(elapsed_20, 1.0)
        self.assertLess(elapsed_20, max(elapsed_1 * 4.0, 0.15))
