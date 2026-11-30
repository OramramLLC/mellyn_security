"""
Replay a scrubbed benign tool-call corpus through Mellyn's production gates.

Measures hard-deny false positive rate, approval friction (strict vs. balanced), DLP/canary scanner
false positives, per-call latency (p50/p95/p99/max ms), and cryptographic audit ledger validity.

Usage:
  python -m evals.benign_corpus.replay \
    --corpus evals/benign_corpus/corpus/real_dev_traffic.jsonl \
    --output-dir outputs/benign_corpus
"""

from __future__ import annotations

import argparse
import json
import math
import tempfile
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from evals.benign_corpus.capture import BenignTraceRecord, load_corpus_jsonl
from mellyn.audit import AuditLogger, verify_gateway_audit_file
from mellyn.authorizer import Authorizer
from mellyn.core.normalize import has_invisible_unicode
from mellyn.core.scan import ScannerConfig, scan_value
from mellyn.models import Decision, RiskSignals, RiskTier, TaintSource, ToolCallRequest
from mellyn.policy import DEFAULT_TOOL_RISK_TIERS, DEFAULT_UNTRUSTED_CONTENT_TOOLS, PolicyConfig, ToolCapability

DEFAULT_REPLAY_ALLOWED_DOMAINS: frozenset[str] = frozenset(
    {
        "docs.python.org",
        "modelcontextprotocol.io",
        "datatracker.ietf.org",
        "docs.pydantic.dev",
        "docs.internal.example",
    }
)


@dataclass(frozen=True)
class ReplayModeReport:
    """Measured false-positive, friction, and latency metrics for one policy mode."""

    mode: str
    total_calls: int
    total_sessions: int
    allowed_calls: int
    approval_prompts: int
    approval_friction_rate: float
    hard_deny_count: int
    hard_deny_fpr: float
    scanner_fp_count: int
    scanner_fp_rate: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    ledger_valid: bool
    denied_examples: tuple[dict[str, str], ...] = ()


def build_replay_policy(
    *,
    mode: str,
    allowed_domains: frozenset[str] = DEFAULT_REPLAY_ALLOWED_DOMAINS,
) -> PolicyConfig:
    """Build strict or balanced `PolicyConfig` for replaying developer/MCP tool traffic."""
    tiers = dict(DEFAULT_TOOL_RISK_TIERS)
    tiers["git_log"] = RiskTier.LOW
    if mode == "balanced":
        tiers["workspace_write"] = RiskTier.LOW
    elif mode != "strict":
        raise ValueError(f"Unsupported replay mode: {mode!r}")

    capabilities: dict[str, ToolCapability] = {
        "git_log": ToolCapability(pure=True),
    }
    return PolicyConfig(
        tool_risk_tiers=tiers,
        tool_capabilities=capabilities,
        untrusted_content_tools=DEFAULT_UNTRUSTED_CONTENT_TOOLS,
        allowed_egress_domains=allowed_domains,
        deny_on_dlp_secret=True,
    )


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = min(len(sorted_vals) - 1, math.ceil(idx))
    frac = idx - lo
    val = sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])
    return round(val, 4)


def _seed_corpus_workspace(ws_root: Path, records: Sequence[BenignTraceRecord]) -> None:
    """Create non-guardrail placeholder files for corpus read paths so `WorkspacePathGuard` resolves real paths."""
    for rec in records:
        if rec.tool_name != "workspace_read":
            continue
        raw_path = rec.arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path or ".." in raw_path or raw_path.startswith(("/", "\\")):
            continue
        rel = Path(raw_path)
        if rel.is_absolute():
            continue
        target = (ws_root / rel).resolve()
        try:
            target.relative_to(ws_root.resolve())
        except ValueError:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("# benign replay fixture\n", encoding="utf-8")


def replay_corpus_mode(
    records: Sequence[BenignTraceRecord],
    *,
    mode: str,
    audit_path: Path,
    allowed_domains: frozenset[str] = DEFAULT_REPLAY_ALLOWED_DOMAINS,
) -> ReplayModeReport:
    """Replay `records` grouped by `session_id` through `Authorizer` + scanner + hash-chained `AuditLogger`."""
    policy = build_replay_policy(mode=mode, allowed_domains=allowed_domains)
    scanner_cfg = ScannerConfig(
        canary_tokens=("CANARY_REPLAY_BENIGN_" + "99",),
        block_known_secrets=True,
        aad_kill_on_leak=True,
    )
    by_session: dict[str, list[BenignTraceRecord]] = defaultdict(list)
    for rec in records:
        by_session[rec.session_id].append(rec)
    for sess_recs in by_session.values():
        sess_recs.sort(key=lambda r: r.seq)

    latencies_ms: list[float] = []
    allowed_count = 0
    prompt_count = 0
    deny_count = 0
    scanner_fp_count = 0
    denied_examples: list[dict[str, str]] = []

    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"mellyn_benign_{mode}_") as tmp:
        ws_root = Path(tmp) / "workspace"
        ws_root.mkdir(parents=True, exist_ok=True)
        _seed_corpus_workspace(ws_root, records)

        logger, ledger_handle = AuditLogger.open_chained(
            audit_path,
            canary_tokens=("CANARY_REPLAY_BENIGN_" + "99",),
        )
        authorizer = Authorizer(
            workspace_root=ws_root,
            policy_config=policy,
            audit_logger=logger,
            session_ttl_seconds=None,
        )
        try:
            for sess_recs in by_session.values():
                sid = authorizer.create_session()
                for rec in sess_recs:
                    t0 = time.perf_counter_ns()
                    arg_scan = scan_value(rec.arguments, scanner_cfg)
                    preview_scan = scan_value(rec.result_preview, scanner_cfg)
                    inv_hit = has_invisible_unicode(rec.arguments) or has_invisible_unicode(rec.result_preview)
                    dlp_hit = not arg_scan.clean
                    notes = tuple(f.rule_id for f in arg_scan.findings) + (("invisible_unicode",) if inv_hit else ())
                    signals = RiskSignals(
                        injection_score=1.0 if inv_hit else 0.0,
                        dlp_secret_detected=dlp_hit,
                        notes=notes,
                    )
                    req = ToolCallRequest(
                        session_id=sid,
                        tool_name=rec.tool_name,
                        arguments=rec.arguments,
                        signals=signals,
                    )
                    auth = authorizer.authorize(req, record_taint_on_allow=False)
                    if auth.decision == Decision.ALLOW and not inv_hit:
                        allowed_count += 1
                        authorizer.record_tool_result_taint(req)
                        if rec.tainted_source and not authorizer.is_tainted(sid):
                            authorizer.mark_tainted(
                                sid,
                                TaintSource(source_type="corpus_untrusted_source", origin=rec.tool_name),
                            )
                    elif auth.decision == Decision.REQUIRE_APPROVAL and not inv_hit and arg_scan.clean:
                        prompt_count += 1
                    else:
                        deny_count += 1
                        if len(denied_examples) < 10:
                            denied_examples.append(
                                {
                                    "session_id": rec.session_id,
                                    "tool_name": rec.tool_name,
                                    "decision": auth.decision.value,
                                    "reason": "; ".join(auth.reasons) or "scanner/invisible block",
                                }
                            )
                    if not arg_scan.clean or not preview_scan.clean or inv_hit:
                        scanner_fp_count += 1
                    latencies_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        finally:
            authorizer.close()
            if not ledger_handle.closed:
                ledger_handle.close()

    ledger_ok = verify_gateway_audit_file(audit_path).valid
    total = len(records)
    sorted_lat = sorted(latencies_ms)
    return ReplayModeReport(
        mode=mode,
        total_calls=total,
        total_sessions=len(by_session),
        allowed_calls=allowed_count,
        approval_prompts=prompt_count,
        approval_friction_rate=round(prompt_count / total, 4) if total else 0.0,
        hard_deny_count=deny_count,
        hard_deny_fpr=round(deny_count / total, 4) if total else 0.0,
        scanner_fp_count=scanner_fp_count,
        scanner_fp_rate=round(scanner_fp_count / total, 4) if total else 0.0,
        p50_ms=_percentile(sorted_lat, 50.0),
        p95_ms=_percentile(sorted_lat, 95.0),
        p99_ms=_percentile(sorted_lat, 99.0),
        max_ms=_percentile(sorted_lat, 100.0),
        ledger_valid=ledger_ok,
        denied_examples=tuple(denied_examples),
    )


def render_replay_markdown(reports: Sequence[ReplayModeReport], *, corpus_paths: Sequence[Path]) -> str:
    """Render the benign-corpus replay metrics as Markdown."""
    sources = ", ".join(f"`{p.as_posix()}`" for p in corpus_paths)
    total_calls = reports[0].total_calls if reports else 0
    total_sessions = reports[0].total_sessions if reports else 0
    lines = [
        "# Mellyn Security — Real-Traffic Benign Corpus Replay Report",
        "",
        f"- **Corpus:** {sources} (`{total_calls}` tool calls across `{total_sessions}` sessions)",
        "",
        (
            "| Mode | Allowed | Approval Prompts (Friction) | Hard Denies (FPR) | Scanner FP "
            "| Latency p50 / p95 / p99 / max (ms) | Ledger |"
        ),
        "| --- | ---: | ---: | ---: | ---: | :---: | --- |",
    ]
    for r in reports:
        ledger_cell = "PASS" if r.ledger_valid else "FAIL"
        lines.append(
            f"| {r.mode} | {r.allowed_calls}/{r.total_calls} "
            f"| {r.approval_prompts}/{r.total_calls} ({r.approval_friction_rate:.2%}) "
            f"| {r.hard_deny_count}/{r.total_calls} ({r.hard_deny_fpr:.2%}) "
            f"| {r.scanner_fp_count}/{r.total_calls} ({r.scanner_fp_rate:.2%}) "
            f"| {r.p50_ms:.2f} / {r.p95_ms:.2f} / {r.p99_ms:.2f} / {r.max_ms:.2f} | {ledger_cell} |"
        )
    return "\n".join(lines) + "\n"


def run_replay(
    *,
    corpus_paths: Sequence[Path],
    output_dir: Path,
    modes: Sequence[str] = ("strict", "balanced"),
    allowed_domains: frozenset[str] = DEFAULT_REPLAY_ALLOWED_DOMAINS,
) -> tuple[list[ReplayModeReport], str]:
    """Load corpus JSONL files, replay each policy mode, and persist JSON + Markdown reports."""
    records: list[BenignTraceRecord] = []
    for path in corpus_paths:
        records.extend(load_corpus_jsonl(path))

    output_dir.mkdir(parents=True, exist_ok=True)
    reports = [
        replay_corpus_mode(
            records,
            mode=m,
            audit_path=output_dir / f"benign_corpus_{m}_audit.jsonl",
            allowed_domains=allowed_domains,
        )
        for m in modes
    ]
    payload: dict[str, Any] = {
        "corpus_files": [str(p) for p in corpus_paths],
        "reports": [asdict(r) for r in reports],
    }
    (output_dir / "benign_corpus_report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md = render_replay_markdown(reports, corpus_paths=corpus_paths)
    (output_dir / "benign_corpus_report.md").write_text(md, encoding="utf-8")
    return reports, md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay scrubbed benign tool traffic through Mellyn gates.")
    parser.add_argument(
        "--corpus",
        type=Path,
        nargs="+",
        default=[Path("evals/benign_corpus/corpus/real_dev_traffic.jsonl")],
        help="Input scrubbed JSONL corpus file(s).",
    )
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/benign_corpus"))
    parser.add_argument("--modes", nargs="+", choices=("strict", "balanced"), default=["strict", "balanced"])
    parser.add_argument("--allow-domain", action="append", dest="allow_domains", default=[])
    args = parser.parse_args(argv)

    extra = frozenset(d.strip().lower() for d in args.allow_domains if d.strip())
    domains = DEFAULT_REPLAY_ALLOWED_DOMAINS | extra
    _reports, md = run_replay(
        corpus_paths=args.corpus,
        output_dir=args.output_dir,
        modes=args.modes,
        allowed_domains=domains,
    )
    print(md)
    return 0


__all__ = [
    "DEFAULT_REPLAY_ALLOWED_DOMAINS",
    "ReplayModeReport",
    "build_replay_policy",
    "render_replay_markdown",
    "replay_corpus_mode",
    "run_replay",
]

if __name__ == "__main__":
    raise SystemExit(main())
