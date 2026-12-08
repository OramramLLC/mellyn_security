"""
Unified CLI runner and report generator for Mellyn's enterprise load & cost-of-security suite.

Usage:
  python -m evals.loadtest.run_loadtest --preset quick --output-dir outputs/loadtest
  python -m evals.loadtest.run_loadtest --preset standard --output-dir outputs/loadtest
  python -m evals.loadtest.run_loadtest --preset enterprise --output-dir outputs/loadtest
"""

from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any

from evals.loadtest.metrics import host_environment_info

PRESETS: dict[str, dict[str, Any]] = {
    "quick": {
        "breakdown_iterations": 40,
        "contention_seed": 100,
        "http_concurrencies": (1, 4, 12),
        "http_requests_per_worker": 15,
        "airlock_concurrency": 4,
        "airlock_calls_per_session": 15,
        "airlock_aad_sessions": 1,
    },
    "standard": {
        "breakdown_iterations": 100,
        "contention_seed": 300,
        "http_concurrencies": (1, 4, 16, 32),
        "http_requests_per_worker": 25,
        "airlock_concurrency": 8,
        "airlock_calls_per_session": 30,
        "airlock_aad_sessions": 1,
    },
    "enterprise": {
        "breakdown_iterations": 200,
        "contention_seed": 1000,
        "http_concurrencies": (1, 8, 32, 64),
        "http_requests_per_worker": 50,
        "airlock_concurrency": 20,
        "airlock_calls_per_session": 50,
        "airlock_aad_sessions": 2,
    },
}


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render structured JSON benchmark output into an executive-ready Markdown report."""
    env = report.get("environment", {})
    lines: list[str] = [
        "# Mellyn Security — Load & Cost-of-Security Report",
        "",
        f"- **Preset:** `{report.get('preset', 'custom')}`",
        f"- **Timestamp (UTC):** `{env.get('timestamp_utc', '')}`",
        f"- **Platform:** `{env.get('platform', '')}` "
        f"(`{env.get('cpu_count', '')}` CPUs, Python `{env.get('python_version', '')}`)",
        f"- **Measurement Note:** {env.get('caveat', '')}",
        "",
    ]

    breakdown = report.get("cost_breakdown")
    if isinstance(breakdown, dict):
        lines.extend(
            [
                "## 1. Component Cost Breakdown (`Authorizer` + `CoreAuditLedger` + `scan_value`)",
                "",
                "### 1.1 Authorizer Decision Cost by Persistence Tier",
                "",
                "| Persistence Tier | Path | Iterations | Throughput (ops/s) "
                "| p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in breakdown.get("authorizer_tiers", []):
            lat = row["latency"]
            lines.append(
                f"| `{row['tier']}` | `{row['path_kind']}` | {row['iterations']} | "
                f"{row['throughput_ops_sec']} | {lat['p50_ms']} | {lat['p95_ms']} | {lat['p99_ms']} | {lat['max_ms']} |"
            )

        lines.extend(
            [
                "",
                "### 1.2 Payload Scanner Scaling (`mellyn.core.scan.scan_value`)",
                "",
                "| Payload Kind | Size (KiB) | Canaries | p50 (ms) | p99 (ms) | Cost (µs/KiB) |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for cell in breakdown.get("scanner_matrix", []):
            lat = cell["latency"]
            lines.append(
                f"| `{cell['payload_kind']}` | {cell['target_kb']} | {cell['canary_count']} | "
                f"{lat['p50_ms']} | {lat['p99_ms']} | {cell['us_per_kb']} |"
            )

        lines.extend(
            [
                "",
                "### 1.3 Audit Ledger `fsync` & Cross-Process Contention Cliff",
                "",
                "| Ledger Mode | Seed Entries | Appended | Throughput (entries/s) "
                "| p50 (ms) | p99 (ms) | Bytes/Entry | Verify (entries/s) | Chain Valid |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for row in breakdown.get("ledger_modes", []):
            lat = row["latency"]
            veps = row["verify_entries_per_sec"] if row.get("verify_entries_per_sec") is not None else "—"
            valid = "PASS" if row.get("chain_valid") is True else ("FAIL" if row.get("chain_valid") is False else "—")
            lines.append(
                f"| `{row['mode']}` | {row['seed_entries']} | {row['appended_entries']} | "
                f"{row['throughput_entries_sec']} | {lat['p50_ms']} | {lat['p99_ms']} | "
                f"{row['bytes_per_entry']} | {veps} | {valid} |"
            )
        lines.append("")

    http_steps = report.get("http_steps")
    if isinstance(http_steps, list) and http_steps:
        lines.extend(
            [
                "## 2. Authorizer HTTP Control Plane (`mellyn.api` + Uvicorn)",
                "",
                "| Persistence | Concurrency | HTTP Reqs | RPS | p50 (ms) | p95 (ms) | p99 (ms) "
                "| Allow / Approval / Deny | Errors / 429 | RSS (MiB) | Ledger Bytes/Entry "
                "| State DB (KiB) | Chain Valid |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | --- |",
            ]
        )
        for step in http_steps:
            lat = step["latency"]
            decisions = f"{step['allow_count']} / {step['require_approval_count']} / {step['deny_count']}"
            errs = f"{step['error_count']} / {step['rate_limited_429_count']}"
            db_kb = round(step["state_db_bytes"] / 1024.0, 1)
            valid = "PASS" if step.get("chain_valid") is True else ("FAIL" if step.get("chain_valid") is False else "—")
            lines.append(
                f"| `{step['persistence_mode']}` | {step['concurrency']} | {step['total_http_requests']} | "
                f"{step['achieved_rps']} | {lat['p50_ms']} | {lat['p95_ms']} | {lat['p99_ms']} | "
                f"{decisions} | {errs} | {step['rss_mb']} | {step['bytes_per_entry']} | {db_kb} | {valid} |"
            )
        lines.append("")

    fleet = report.get("airlock_fleet")
    if isinstance(fleet, dict):
        direct = fleet["direct"]
        airlock = fleet["airlock"]
        lines.extend(
            [
                "## 3. Airlock Stdio Fleet (`Direct MCP` vs. `Mellyn Airlock`)",
                "",
                f"- **Simulated downstream delay:** `{fleet['delay_ms']} ms` per tool call",
                f"- **Added steady-state call overhead:** `+{fleet['added_call_p50_ms']} ms` "
                f"(`+{fleet['p50_overhead_pct']}%` at p50), "
                f"`+{fleet['added_call_p95_ms']} ms` at p95, `+{fleet['added_call_p99_ms']} ms` at p99",
                f"- **Added handshake overhead (p50):** `+{fleet['added_handshake_p50_ms']} ms`",
                f"- **Concurrent AAD Containment:** "
                f"`{fleet['aad_contained_count']}/{fleet['aad_sessions_requested']}` contained, "
                f"`{fleet['sibling_error_count']}` sibling session errors, "
                f"`{fleet['raw_canary_leak_count']}` raw canary leaks",
                "",
                "| Mode | Sessions | Total Calls | Fleet Calls/s | Handshake p50 (ms) "
                "| Call p50 (ms) | Call p95 (ms) | Call p99 (ms) | Errors | Ledgers Valid | Verify (entries/s) |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
            ]
        )
        for row in (direct, airlock):
            hs = row["handshake_latency"]
            cl = row["call_latency"]
            ledgers = f"{row['valid_ledger_count']}/{row['ledger_count']}" if row["ledger_count"] else "—"
            lines.append(
                f"| `{row['mode']}` | {row['concurrency']} | {row['total_calls']} | "
                f"{row['aggregate_calls_per_sec']} | {hs['p50_ms']} | {cl['p50_ms']} | "
                f"{cl['p95_ms']} | {cl['p99_ms']} | "
                f"{row['error_count']} | {ledgers} | {row['verify_entries_per_sec']} |"
            )
        lines.append("")

    return "\n".join(lines)


def run_suite(
    *,
    preset: str = "quick",
    suites: tuple[str, ...] = ("breakdown", "http", "airlock"),
    output_dir: Path | None = None,
    base_url: str | None = None,
    delay_ms: float = 0.0,
) -> dict[str, Any]:
    """Execute selected load-test suites, return report dict, and optionally persist JSON + Markdown."""
    if preset not in PRESETS:
        raise ValueError(f"Unsupported preset {preset!r}; expected one of {sorted(PRESETS)}.")
    cfg = PRESETS[preset]

    report: dict[str, Any] = {
        "preset": preset,
        "environment": host_environment_info(),
    }

    if "breakdown" in suites:
        from evals.loadtest.cost_breakdown import run_cost_breakdown

        cb = run_cost_breakdown(
            iterations=int(cfg["breakdown_iterations"]),
            contention_seed=int(cfg["contention_seed"]),
        )
        report["cost_breakdown"] = dataclasses.asdict(cb)

    if "http" in suites:
        from evals.loadtest.http_load import run_http_sweep

        steps = run_http_sweep(
            concurrencies=tuple(cfg["http_concurrencies"]),
            requests_per_worker=int(cfg["http_requests_per_worker"]),
            modes=("in_memory", "durable"),
            base_url=base_url,
        )
        report["http_steps"] = [dataclasses.asdict(step) for step in steps]

    if "airlock" in suites:
        from evals.loadtest.airlock_fleet import run_airlock_fleet

        fleet = run_airlock_fleet(
            concurrency=int(cfg["airlock_concurrency"]),
            calls_per_session=int(cfg["airlock_calls_per_session"]),
            delay_ms=delay_ms,
            aad_sessions=int(cfg["airlock_aad_sessions"]),
        )
        report["airlock_fleet"] = dataclasses.asdict(fleet)

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "loadtest_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (output_dir / "LOADTEST_REPORT.md").write_text(render_markdown_report(report) + "\n", encoding="utf-8")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mellyn Security enterprise load & cost-of-security benchmark.")
    parser.add_argument("--preset", choices=tuple(PRESETS), default="quick", help="Workload size preset.")
    parser.add_argument(
        "--suites",
        nargs="+",
        choices=("breakdown", "http", "airlock"),
        default=["breakdown", "http", "airlock"],
        help="Suites to run.",
    )
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/loadtest"), help="Report output directory.")
    parser.add_argument("--base-url", default=None, help="Optional external Authorizer HTTP URL.")
    parser.add_argument("--delay-ms", type=float, default=0.0, help="Simulated downstream MCP tool latency (ms).")
    args = parser.parse_args(argv)

    report = run_suite(
        preset=args.preset,
        suites=tuple(args.suites),
        output_dir=args.output_dir,
        base_url=args.base_url,
        delay_ms=args.delay_ms,
    )
    print(f"Mellyn loadtest ({args.preset}) complete -> {args.output_dir / 'LOADTEST_REPORT.md'}")
    if "http_steps" in report:
        for step in report["http_steps"]:
            print(
                f"  HTTP [{step['persistence_mode']:9s}] c={step['concurrency']:2d}: "
                f"{step['achieved_rps']:6.1f} rps | p50={step['latency']['p50_ms']:6.2f}ms | "
                f"p99={step['latency']['p99_ms']:6.2f}ms | errors={step['error_count']}"
            )
    if "airlock_fleet" in report:
        fl = report["airlock_fleet"]
        print(
            f"  Airlock Fleet (c={fl['airlock']['concurrency']}): "
            f"direct p50={fl['direct']['call_latency']['p50_ms']:.2f}ms -> "
            f"airlock p50={fl['airlock']['call_latency']['p50_ms']:.2f}ms "
            f"(+{fl['added_call_p50_ms']:.2f}ms) | "
            f"AAD={fl['aad_contained_count']}/{fl['aad_sessions_requested']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
