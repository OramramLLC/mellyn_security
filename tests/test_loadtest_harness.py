"""Unit and smoke tests for `evals/loadtest/` (bare-venv and Windows-sandbox safe)."""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
for _path in (REPO_ROOT, SRC_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from evals.loadtest import metrics, mock_mcp_server  # noqa: E402
from evals.loadtest.run_loadtest import render_markdown_report  # noqa: E402

HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None
HAS_API_STACK = all(importlib.util.find_spec(mod) is not None for mod in ("pydantic", "fastapi", "uvicorn", "httpx"))


class LoadtestCoreTests(unittest.TestCase):
    """Tests that run cleanly in bare environments without optional dependencies."""

    def test_metrics_summary_and_env(self) -> None:
        empty = metrics.summarize_latencies([])
        self.assertEqual(empty.count, 0)
        self.assertEqual(empty.p50_ms, 0.0)

        single = metrics.summarize_latencies([4.2])
        self.assertEqual(single.count, 1)
        self.assertEqual(single.p50_ms, 4.2)
        self.assertEqual(single.p99_ms, 4.2)

        summary = metrics.summarize_latencies([10.0, 1.0, 5.0, 2.0, 8.0])
        self.assertEqual(summary.count, 5)
        self.assertEqual(summary.min_ms, 1.0)
        self.assertEqual(summary.p50_ms, 5.0)
        self.assertEqual(summary.max_ms, 10.0)

        env = metrics.host_environment_info()
        self.assertIn("python_version", env)
        self.assertIn("cpu_count", env)
        self.assertGreaterEqual(int(env["cpu_count"]), 1)
        self.assertGreaterEqual(metrics.current_rss_mb(), 0.0)

    def test_mock_mcp_server_in_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "notes").mkdir()
            (ws / "notes" / "hello.txt").write_text("hello loadtest", encoding="utf-8")

            self.assertIsNone(
                mock_mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}, ws)
            )
            init_reply = mock_mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                ws,
            )
            self.assertIsNotNone(init_reply)
            self.assertEqual(init_reply["result"]["protocolVersion"], mock_mcp_server.PROTOCOL_VERSION)  # type: ignore[index]

            list_reply = mock_mcp_server.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                ws,
            )
            names = [item["name"] for item in list_reply["result"]["tools"]]  # type: ignore[index]
            self.assertEqual(names, ["ping_work", "read_note", "echo_blob"])

            ping_reply = mock_mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "ping_work", "arguments": {"seq": 7}},
                },
                ws,
            )
            self.assertFalse(ping_reply["result"]["isError"])  # type: ignore[index]

            read_reply = mock_mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "read_note", "arguments": {"path": "notes/hello.txt"}},
                },
                ws,
            )
            self.assertEqual(read_reply["result"]["content"][0]["text"], "hello loadtest")  # type: ignore[index]

            blob_reply = mock_mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "echo_blob", "arguments": {"message": "pfx:", "response_bytes": 512}},
                },
                ws,
            )
            self.assertEqual(len(blob_reply["result"]["content"][0]["text"]), 512)  # type: ignore[index]

            clamped_reply = mock_mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "echo_blob", "arguments": {"message": "pfx:", "response_bytes": 999_999}},
                },
                ws,
            )
            self.assertEqual(
                len(clamped_reply["result"]["content"][0]["text"]),  # type: ignore[index]
                mock_mcp_server.MAX_ECHO_BLOB_BYTES,
            )

    def test_report_markdown_rendering(self) -> None:
        sample = {
            "preset": "quick",
            "environment": {
                "timestamp_utc": "2026-12-08T08:00:00Z",
                "platform": "test-os",
                "cpu_count": 4,
                "python_version": "3.12.10",
                "caveat": "test caveat",
            },
            "cost_breakdown": {
                "authorizer_tiers": [
                    {
                        "tier": "durable_sqlite_plus_fsync_audit",
                        "path_kind": "clean_allow",
                        "iterations": 3,
                        "throughput_ops_sec": 120.0,
                        "latency": {
                            "count": 3,
                            "min_ms": 5.0,
                            "p50_ms": 8.0,
                            "p95_ms": 9.0,
                            "p99_ms": 9.5,
                            "max_ms": 10.0,
                            "mean_ms": 8.0,
                        },
                    }
                ],
                "scanner_matrix": [
                    {
                        "payload_kind": "benign_json",
                        "target_kb": 16,
                        "actual_bytes": 16384,
                        "canary_count": 5,
                        "iterations": 3,
                        "us_per_kb": 12.5,
                        "latency": {
                            "count": 3,
                            "min_ms": 0.1,
                            "p50_ms": 0.2,
                            "p95_ms": 0.3,
                            "p99_ms": 0.3,
                            "max_ms": 0.3,
                            "mean_ms": 0.2,
                        },
                    }
                ],
                "ledger_modes": [
                    {
                        "mode": "single_writer_keep_open_fsync",
                        "seed_entries": 0,
                        "appended_entries": 3,
                        "throughput_entries_sec": 200.0,
                        "bytes_per_entry": 420.0,
                        "latency": {
                            "count": 3,
                            "min_ms": 3.0,
                            "p50_ms": 5.0,
                            "p95_ms": 6.0,
                            "p99_ms": 6.0,
                            "max_ms": 6.0,
                            "mean_ms": 5.0,
                        },
                        "verify_ms": 1.2,
                        "verify_entries_per_sec": 2500.0,
                        "chain_valid": True,
                    }
                ],
            },
        }
        md = render_markdown_report(sample)
        self.assertIn("Component Cost Breakdown", md)
        self.assertIn("durable_sqlite_plus_fsync_audit", md)
        self.assertIn("PASS", md)
        json.dumps(sample)


@unittest.skipUnless(HAS_PYDANTIC, "pydantic not installed")
class LoadtestRuntimeTests(unittest.TestCase):
    """Smoke tests exercising live cost breakdown and Airlock fleet runner."""

    def test_cost_breakdown_runs_and_verifies_ledger(self) -> None:
        from evals.loadtest.cost_breakdown import run_cost_breakdown

        report = run_cost_breakdown(iterations=3, contention_seed=10)
        as_dict = dataclasses.asdict(report)
        self.assertEqual(len(as_dict["authorizer_tiers"]), 9)
        self.assertGreater(len(as_dict["scanner_matrix"]), 0)
        self.assertGreaterEqual(len(as_dict["ledger_modes"]), 4)
        for row in report.ledger_modes:
            if row.chain_valid is not None:
                self.assertTrue(row.chain_valid)
                self.assertGreater(row.verify_entries_per_sec or 0.0, 0.0)

    def test_airlock_fleet_direct_vs_airlock_and_aad(self) -> None:
        from evals.loadtest.airlock_fleet import run_airlock_fleet

        report = run_airlock_fleet(concurrency=2, calls_per_session=4, delay_ms=0.0, aad_sessions=1)
        self.assertEqual(report.direct.total_calls, 8)
        self.assertEqual(report.airlock.total_calls, 8)
        self.assertEqual(report.direct.error_count, 0)
        self.assertEqual(report.airlock.error_count, 0)
        self.assertEqual(report.sibling_error_count, 0)
        self.assertEqual(report.aad_contained_count, 1)
        self.assertEqual(report.raw_canary_leak_count, 0)
        self.assertEqual(report.airlock.valid_ledger_count, report.airlock.ledger_count)
        self.assertGreater(report.airlock.total_audit_entries, 0)


@unittest.skipUnless(HAS_API_STACK, "fastapi/uvicorn/httpx not installed")
class LoadtestHttpTests(unittest.TestCase):
    """Smoke tests exercising embedded Uvicorn Authorizer HTTP load sweeps."""

    def test_http_load_durable_and_in_memory(self) -> None:
        from evals.loadtest.http_load import run_http_load_step

        mem = run_http_load_step(concurrency=2, requests_per_worker=10, persistence_mode="in_memory")
        self.assertEqual(mem.error_count, 0)
        self.assertEqual(mem.rate_limited_429_count, 0)
        self.assertGreater(mem.allow_count, 0)
        self.assertGreater(mem.require_approval_count, 0)
        self.assertGreater(mem.deny_count, 0)

        durable = run_http_load_step(concurrency=2, requests_per_worker=10, persistence_mode="durable")
        self.assertEqual(durable.error_count, 0)
        self.assertEqual(durable.rate_limited_429_count, 0)
        self.assertTrue(durable.chain_valid)
        self.assertGreater(durable.ledger_bytes, 0)
        self.assertGreater(durable.state_db_bytes, 0)
        self.assertGreater(durable.ledger_entries, 0)
