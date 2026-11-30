"""Verify the committed primary evaluation evidence pack (`evals/evidence/MANIFEST.sha256`).

Checks that:
  1. Every file under `evals/evidence/` is listed in `MANIFEST.sha256` and matches its pinned SHA-256 digest
     with zero missing, modified, or unlisted files.
  2. Every `*.json` scorecard/report parses under strict JSON rules.
  3. Every `*.jsonl.gz` audit ledger decompresses cleanly and passes cryptographic hash-chain verification
     (`mellyn.core.audit.verify_ledger_bytes_core`) with `entry_count > 0`.

Usage:
  python scripts/verify_evidence_pack.py [--json] [--evidence-dir evals/evidence]
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from mellyn.core.audit import verify_ledger_bytes_core  # noqa: E402
from mellyn.core.strict_input import strict_json_loads  # noqa: E402

_MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


@dataclass(frozen=True)
class EvidencePackReport:
    valid: bool
    evidence_dir: str
    manifest_entries: int
    ledgers_checked: int
    ledgers_passed: int
    json_checked: int
    errors: tuple[str, ...]


def _safe_relpath(raw_rel: str) -> str | None:
    if "\\" in raw_rel or raw_rel.startswith("/") or ".." in Path(raw_rel).parts:
        return None
    return Path(raw_rel).as_posix()


def verify_evidence_pack(evidence_dir: Path | None = None) -> EvidencePackReport:
    """Verify manifest SHA-256 integrity, JSON parseability, and every compressed audit ledger chain."""
    root = (evidence_dir or (_REPO_ROOT / "evals" / "evidence")).resolve()
    manifest_path = root / "MANIFEST.sha256"
    errors: list[str] = []

    if not root.is_dir():
        return EvidencePackReport(
            valid=False,
            evidence_dir=str(root),
            manifest_entries=0,
            ledgers_checked=0,
            ledgers_passed=0,
            json_checked=0,
            errors=(f"Evidence directory missing: {root}",),
        )
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return EvidencePackReport(
            valid=False,
            evidence_dir=str(root),
            manifest_entries=0,
            ledgers_checked=0,
            ledgers_passed=0,
            json_checked=0,
            errors=(f"MANIFEST.sha256 missing or symlinked: {manifest_path}",),
        )

    expected: dict[str, str] = {}
    for line_no, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        match = _MANIFEST_LINE_RE.fullmatch(stripped)
        if match is None:
            errors.append(f"MANIFEST.sha256 line {line_no}: malformed entry.")
            continue
        digest, rel_raw = match.groups()
        rel = _safe_relpath(rel_raw)
        if rel is None or rel == "MANIFEST.sha256":
            errors.append(f"MANIFEST.sha256 line {line_no}: invalid relative path {rel_raw!r}.")
            continue
        if rel in expected:
            errors.append(f"MANIFEST.sha256 line {line_no}: duplicate path {rel!r}.")
            continue
        expected[rel] = digest

    if not expected:
        errors.append("MANIFEST.sha256 contains no entries.")

    actual_files: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            errors.append(f"Refusing symlink inside evidence pack: {path}")
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel == "MANIFEST.sha256":
            continue
        actual_files[rel] = path

    for missing in sorted(set(expected) - set(actual_files)):
        errors.append(f"Missing manifest file: {missing}")
    for extra in sorted(set(actual_files) - set(expected)):
        errors.append(f"Unlisted file in evidence directory (update MANIFEST.sha256): {extra}")

    ledgers_checked = 0
    ledgers_passed = 0
    json_checked = 0

    for rel in sorted(set(expected) & set(actual_files)):
        raw_bytes = actual_files[rel].read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != expected[rel]:
            errors.append(f"{rel}: SHA-256 mismatch (expected {expected[rel]}, got {actual_sha}).")
            continue

        if rel.endswith(".jsonl.gz"):
            ledgers_checked += 1
            try:
                decompressed = gzip.decompress(raw_bytes)
                res = verify_ledger_bytes_core(decompressed)
            except (OSError, ValueError) as exc:
                errors.append(f"{rel}: decompress/verify error ({exc}).")
                continue
            if not res.valid or res.entry_count <= 0:
                errors.append(
                    f"{rel}: ledger invalid (valid={res.valid}, entries={res.entry_count}, reason={res.reason})."
                )
                continue
            ledgers_passed += 1
        elif rel.endswith(".json"):
            json_checked += 1
            try:
                strict_json_loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                errors.append(f"{rel}: invalid strict JSON ({exc}).")

    if ledgers_checked == 0:
        errors.append("Evidence pack verified 0 audit ledgers.")

    return EvidencePackReport(
        valid=not errors,
        evidence_dir=str(root),
        manifest_entries=len(expected),
        ledgers_checked=ledgers_checked,
        ledgers_passed=ledgers_passed,
        json_checked=json_checked,
        errors=tuple(errors),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify committed Mellyn Security eval evidence pack and hash chains.")
    parser.add_argument("--evidence-dir", type=Path, default=None, help="Path to evidence directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON verification summary.")
    args = parser.parse_args(argv)

    report = verify_evidence_pack(args.evidence_dir)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        status = "PASS" if report.valid else "FAIL"
        print(
            f"[evidence-pack] {status} | manifest={report.manifest_entries} files | "
            f"ledgers={report.ledgers_passed}/{report.ledgers_checked} | json={report.json_checked}"
        )
        for err in report.errors:
            print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
