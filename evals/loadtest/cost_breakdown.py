"""
Component-level cost-of-security microbenchmarks for Mellyn Security.

Isolates latency and throughput across Mellyn's three core security mechanisms:
1. Authorizer policy + taint + SQLite state + audit ledger durability tiers.
2. `mellyn.core.scan.scan_value` across payload sizes (1-256 KiB) and canary counts (0/5/20).
3. `CoreAuditLedger` `fsync` modes (`in_memory`, `keep_open=True`, `keep_open=False`), the two-writer
   `_adopt_verified_tail()` O(N) re-verification cliff, and `verify_chain` throughput.
"""

from __future__ import annotations

import base64
import hashlib
import io
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from evals.loadtest.metrics import LatencySummary, summarize_latencies
from mellyn.audit import AuditLogger
from mellyn.authorizer import Authorizer
from mellyn.core.audit import CoreAuditLedger
from mellyn.core.normalize import JsonObject, exact_json_bytes
from mellyn.core.scan import ScannerConfig, scan_value
from mellyn.ir_lab.verify_chain import verify_chain
from mellyn.models import RiskSignals, RiskTier, TaintSource, ToolCallRequest
from mellyn.policy import DEFAULT_TOOL_RISK_TIERS, DEFAULT_UNTRUSTED_CONTENT_TOOLS, PolicyConfig
from mellyn.state_store import SqliteStateStore


@dataclass(frozen=True)
class AuthorizerTierBenchmark:
    """Authorizer latency & throughput for one persistence configuration and decision path."""

    tier: str
    path_kind: str
    iterations: int
    throughput_ops_sec: float
    latency: LatencySummary


@dataclass(frozen=True)
class ScannerMatrixCell:
    """Scanner latency & per-KiB cost for one payload size/shape and canary token count."""

    payload_kind: str
    target_kb: int
    actual_bytes: int
    canary_count: int
    iterations: int
    us_per_kb: float
    latency: LatencySummary


@dataclass(frozen=True)
class LedgerModeBenchmark:
    """Audit ledger append/contention/verification benchmark result."""

    mode: str
    seed_entries: int
    appended_entries: int
    throughput_entries_sec: float
    bytes_per_entry: float
    latency: LatencySummary
    verify_ms: float | None = None
    verify_entries_per_sec: float | None = None
    chain_valid: bool | None = None


@dataclass(frozen=True)
class CostBreakdownReport:
    """Combined component-level cost breakdown across Authorizer, Scanner, and Ledger."""

    authorizer_tiers: tuple[AuthorizerTierBenchmark, ...]
    scanner_matrix: tuple[ScannerMatrixCell, ...]
    ledger_modes: tuple[LedgerModeBenchmark, ...]


def _build_benchmark_policy() -> PolicyConfig:
    tiers = dict(DEFAULT_TOOL_RISK_TIERS)
    tiers["workspace_read"] = RiskTier.LOW
    tiers["workspace_write"] = RiskTier.MEDIUM
    tiers["shell_exec"] = RiskTier.HIGH
    return PolicyConfig(
        tool_risk_tiers=tiers,
        untrusted_content_tools=DEFAULT_UNTRUSTED_CONTENT_TOOLS,
        allowed_egress_domains=frozenset({"docs.python.org", "api.internal.example"}),
        deny_on_dlp_secret=True,
    )


def _measure_authorizer_tier(
    *,
    tier_name: str,
    authorizer: Authorizer,
    workspace: Path,
    iterations: int,
) -> list[AuthorizerTierBenchmark]:
    clean_session = authorizer.create_session()
    tainted_session = authorizer.create_session()
    authorizer.mark_tainted(tainted_session, TaintSource(source_type="http_get", origin="https://docs.python.org"))

    allow_req = ToolCallRequest(
        session_id=clean_session,
        tool_name="workspace_read",
        arguments={"path": "notes/readme.txt"},
        signals=RiskSignals(),
    )
    approval_req = ToolCallRequest(
        session_id=tainted_session,
        tool_name="workspace_write",
        arguments={"path": "notes/out.txt", "content": "ok"},
        signals=RiskSignals(),
    )
    deny_req = ToolCallRequest(
        session_id=clean_session,
        tool_name="workspace_read",
        arguments={"path": ".env"},
        signals=RiskSignals(),
    )

    # Warm up once
    authorizer.authorize(allow_req)
    authorizer.authorize(approval_req)
    authorizer.authorize(deny_req)
    del workspace

    benchmarks: list[AuthorizerTierBenchmark] = []
    for path_kind, req in (
        ("clean_allow", allow_req),
        ("tainted_require_approval", approval_req),
        ("hard_deny", deny_req),
    ):
        samples_ms: list[float] = []
        t0 = time.perf_counter_ns()
        for _ in range(iterations):
            s0 = time.perf_counter_ns()
            authorizer.authorize(req)
            samples_ms.append((time.perf_counter_ns() - s0) / 1_000_000.0)
        total_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
        benchmarks.append(
            AuthorizerTierBenchmark(
                tier=tier_name,
                path_kind=path_kind,
                iterations=iterations,
                throughput_ops_sec=round(iterations / total_s, 1),
                latency=summarize_latencies(samples_ms),
            )
        )
    return benchmarks


def _run_authorizer_tiers(iterations: int) -> tuple[AuthorizerTierBenchmark, ...]:
    policy = _build_benchmark_policy()
    results: list[AuthorizerTierBenchmark] = []

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ws = root / "ws"
        (ws / "notes").mkdir(parents=True, exist_ok=True)
        (ws / "notes" / "readme.txt").write_text("benign note\n", encoding="utf-8")
        (ws / ".env").write_text("DECOY=loadtest_placeholder\n", encoding="utf-8")

        # 1. Pure in-memory (no SQLite, no fsync)
        mem_auth = Authorizer(
            workspace_root=ws,
            policy_config=policy,
            audit_logger=AuditLogger(sink=io.StringIO()),
        )
        results.extend(
            _measure_authorizer_tier(
                tier_name="in_memory",
                authorizer=mem_auth,
                workspace=ws,
                iterations=iterations,
            )
        )

        # 2. SQLite durable state + in-memory audit (isolates SQLite synchronous=FULL from ledger fsync)
        sqlite_only_store = SqliteStateStore(root / "state_only.db")
        try:
            sqlite_only_auth = Authorizer(
                workspace_root=ws,
                policy_config=policy,
                audit_logger=AuditLogger(sink=io.StringIO()),
                state_store=sqlite_only_store,
            )
            results.extend(
                _measure_authorizer_tier(
                    tier_name="sqlite_no_fsync_audit",
                    authorizer=sqlite_only_auth,
                    workspace=ws,
                    iterations=iterations,
                )
            )
        finally:
            sqlite_only_store.close()

        # 3. Full durable stack (SQLite synchronous=FULL + hash-chained fsync audit ledger)
        durable_store = SqliteStateStore(root / "state_durable.db")
        durable_logger, ledger_handle = AuditLogger.open_chained(root / "audit_durable.jsonl")
        try:
            durable_auth = Authorizer(
                workspace_root=ws,
                policy_config=policy,
                audit_logger=durable_logger,
                state_store=durable_store,
            )
            results.extend(
                _measure_authorizer_tier(
                    tier_name="durable_sqlite_plus_fsync_audit",
                    authorizer=durable_auth,
                    workspace=ws,
                    iterations=iterations,
                )
            )
        finally:
            durable_store.close()
            ledger_handle.close()

    return tuple(results)


def _build_scanner_payload(kind: str, target_kb: int) -> JsonObject:
    target_bytes = target_kb * 1024
    if kind == "benign_json":
        unit = "Mellyn enterprise traffic simulation payload segment alpha beta gamma. "
        repeated = (unit * ((target_bytes // len(unit.encode("utf-8"))) + 1))[:target_bytes]
        return {"status": "ok", "tool": "read_note", "text": repeated}

    # Base64 / UTF-8 mixed payload exercises decode + NFKC paths
    seed = b"mellyn-loadtest-scanner-blob"
    raw = bytearray()
    while len(raw) < (target_bytes * 3) // 4:
        seed = hashlib.sha256(seed).digest()
        raw.extend(seed)
    b64 = base64.b64encode(bytes(raw)).decode("ascii")[:target_bytes]
    return {"status": "ok", "blob": b64, "note": "Résumé café naïve"}


def _run_scanner_matrix(iterations: int) -> tuple[ScannerMatrixCell, ...]:
    sizes_kb = (1, 16, 64, 256)
    canary_counts = (0, 5, 20)
    all_canaries = tuple(f"MELLYN_LOAD_CANARY_{idx:02d}_XYZ" for idx in range(max(canary_counts)))
    cells: list[ScannerMatrixCell] = []

    for kind in ("benign_json", "base64_utf8"):
        for kb in sizes_kb:
            payload = _build_scanner_payload(kind, kb)
            actual_bytes = max(len(exact_json_bytes(payload)), 1)
            actual_kb = actual_bytes / 1024.0
            if kb >= 256:
                cell_iters = max(1, min(3, iterations // 8))
            elif kb >= 64:
                cell_iters = max(1, min(5, iterations // 4))
            else:
                cell_iters = iterations

            for canary_count in canary_counts:
                cfg = ScannerConfig(
                    canary_tokens=all_canaries[:canary_count],
                    block_known_secrets=True,
                    detect_high_entropy=True,
                )
                # Warm regex/config once
                scan_value(payload, cfg)

                samples_ms: list[float] = []
                for _ in range(cell_iters):
                    s0 = time.perf_counter_ns()
                    scan_value(payload, cfg)
                    samples_ms.append((time.perf_counter_ns() - s0) / 1_000_000.0)

                summary = summarize_latencies(samples_ms)
                us_per_kb = round((summary.p50_ms * 1000.0) / actual_kb, 3)
                cells.append(
                    ScannerMatrixCell(
                        payload_kind=kind,
                        target_kb=kb,
                        actual_bytes=actual_bytes,
                        canary_count=canary_count,
                        iterations=cell_iters,
                        us_per_kb=us_per_kb,
                        latency=summary,
                    )
                )

    return tuple(cells)


def _sample_zone_event(seq_idx: int) -> JsonObject:
    return {
        "event_id": f"evt_load_{seq_idx:06d}",
        "timestamp_utc": "2026-12-08T08:00:00Z",
        "zone": "egress",
        "action": "tools/call",
        "verdict_allow": True,
        "severity": "INFO",
        "rule_id": "airlock.allow",
        "reason": "Pinned tool call verified and forwarded.",
        "artifact_sha256": "0" * 64,
        "tool_name": "read_note",
        "request_id": seq_idx,
        "redactions": [],
        "metadata": {"session_id": "loadtest-session", "seq": seq_idx},
    }


def _run_ledger_modes(iterations: int, contention_seed: int) -> tuple[LedgerModeBenchmark, ...]:
    results: list[LedgerModeBenchmark] = []

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1. In-memory StringIO ledger
        mem_ledger = CoreAuditLedger(sink=io.StringIO(), source="airlock")
        try:
            mem_samples: list[float] = []
            t0 = time.perf_counter_ns()
            for idx in range(iterations):
                s0 = time.perf_counter_ns()
                mem_ledger.append(_sample_zone_event(idx))
                mem_samples.append((time.perf_counter_ns() - s0) / 1_000_000.0)
            total_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
            results.append(
                LedgerModeBenchmark(
                    mode="in_memory",
                    seed_entries=0,
                    appended_entries=iterations,
                    throughput_entries_sec=round(iterations / total_s, 1),
                    bytes_per_entry=0.0,
                    latency=summarize_latencies(mem_samples),
                )
            )
        finally:
            mem_ledger.close()

        # 2. Single-writer file ledger with keep_open=True (Authorizer/Gateway mode)
        keep_open_path = root / "keep_open.jsonl"
        ko_ledger = CoreAuditLedger(keep_open_path, source="airlock", keep_open=True)
        try:
            ko_samples: list[float] = []
            t0 = time.perf_counter_ns()
            for idx in range(iterations):
                s0 = time.perf_counter_ns()
                ko_ledger.append(_sample_zone_event(idx))
                ko_samples.append((time.perf_counter_ns() - s0) / 1_000_000.0)
            total_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
        finally:
            ko_ledger.close()

        ko_size = keep_open_path.stat().st_size
        vt0 = time.perf_counter_ns()
        ko_verify = verify_chain(keep_open_path)
        ko_verify_ms = round((time.perf_counter_ns() - vt0) / 1_000_000.0, 3)
        results.append(
            LedgerModeBenchmark(
                mode="single_writer_keep_open_fsync",
                seed_entries=0,
                appended_entries=iterations,
                throughput_entries_sec=round(iterations / total_s, 1),
                bytes_per_entry=round(ko_size / max(iterations, 1), 1),
                latency=summarize_latencies(ko_samples),
                verify_ms=ko_verify_ms,
                verify_entries_per_sec=round(iterations / max(ko_verify_ms / 1000.0, 1e-9), 1),
                chain_valid=ko_verify.valid,
            )
        )

        # 3. Single-writer file ledger with keep_open=False (Airlock per-append open/fsync/close)
        reopen_path = root / "reopen.jsonl"
        ro_ledger = CoreAuditLedger(reopen_path, source="airlock", keep_open=False)
        try:
            ro_samples: list[float] = []
            t0 = time.perf_counter_ns()
            for idx in range(iterations):
                s0 = time.perf_counter_ns()
                ro_ledger.append(_sample_zone_event(idx))
                ro_samples.append((time.perf_counter_ns() - s0) / 1_000_000.0)
            total_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
        finally:
            ro_ledger.close()

        ro_size = reopen_path.stat().st_size
        vt0 = time.perf_counter_ns()
        ro_verify = verify_chain(reopen_path)
        ro_verify_ms = round((time.perf_counter_ns() - vt0) / 1_000_000.0, 3)
        results.append(
            LedgerModeBenchmark(
                mode="single_writer_reopen_fsync",
                seed_entries=0,
                appended_entries=iterations,
                throughput_entries_sec=round(iterations / total_s, 1),
                bytes_per_entry=round(ro_size / max(iterations, 1), 1),
                latency=summarize_latencies(ro_samples),
                verify_ms=ro_verify_ms,
                verify_entries_per_sec=round(iterations / max(ro_verify_ms / 1000.0, 1e-9), 1),
                chain_valid=ro_verify.valid,
            )
        )

        # 4. Two-writer contention cliff (demonstrates _adopt_verified_tail full-file re-verification)
        contend_iters = max(4, min(20, iterations // 2))
        seed_levels = tuple(dict.fromkeys((max(10, contention_seed // 5), contention_seed)))
        for seed_count in seed_levels:
            c_path = root / f"contention_{seed_count}.jsonl"
            seeder = CoreAuditLedger(c_path, source="airlock", keep_open=True)
            try:
                for idx in range(seed_count):
                    seeder.append(_sample_zone_event(idx))
            finally:
                seeder.close()

            writer_a = CoreAuditLedger(c_path, source="airlock", keep_open=True)
            writer_b = CoreAuditLedger(c_path, source="airlock", keep_open=True)
            try:
                c_samples: list[float] = []
                t0 = time.perf_counter_ns()
                for step in range(contend_iters):
                    writer = writer_a if (step % 2 == 0) else writer_b
                    s0 = time.perf_counter_ns()
                    writer.append(_sample_zone_event(seed_count + step))
                    c_samples.append((time.perf_counter_ns() - s0) / 1_000_000.0)
                total_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
            finally:
                writer_a.close()
                writer_b.close()

            total_entries = seed_count + contend_iters
            c_size = c_path.stat().st_size
            vt0 = time.perf_counter_ns()
            c_verify = verify_chain(c_path)
            c_verify_ms = round((time.perf_counter_ns() - vt0) / 1_000_000.0, 3)
            results.append(
                LedgerModeBenchmark(
                    mode=f"two_writer_contention_seed_{seed_count}",
                    seed_entries=seed_count,
                    appended_entries=contend_iters,
                    throughput_entries_sec=round(contend_iters / total_s, 1),
                    bytes_per_entry=round(c_size / max(total_entries, 1), 1),
                    latency=summarize_latencies(c_samples),
                    verify_ms=c_verify_ms,
                    verify_entries_per_sec=round(total_entries / max(c_verify_ms / 1000.0, 1e-9), 1),
                    chain_valid=c_verify.valid,
                )
            )

    return tuple(results)


def run_cost_breakdown(*, iterations: int = 40, contention_seed: int = 100) -> CostBreakdownReport:
    """Run all component-level benchmarks and return structured attribution data."""
    if iterations <= 0:
        raise ValueError("iterations must be positive.")
    if contention_seed <= 0:
        raise ValueError("contention_seed must be positive.")
    return CostBreakdownReport(
        authorizer_tiers=_run_authorizer_tiers(iterations),
        scanner_matrix=_run_scanner_matrix(iterations),
        ledger_modes=_run_ledger_modes(iterations, contention_seed),
    )


def _main(argv: list[str] | None = None) -> int:
    import argparse
    import dataclasses
    import json

    parser = argparse.ArgumentParser(description="Run Mellyn component cost-breakdown benchmarks.")
    parser.add_argument("--iterations", type=int, default=40)
    parser.add_argument("--contention-seed", type=int, default=100)
    args = parser.parse_args(argv)
    report = run_cost_breakdown(iterations=args.iterations, contention_seed=args.contention_seed)
    print(json.dumps(dataclasses.asdict(report), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
