"""
Concurrent stdio fleet benchmark comparing Direct MCP vs. Mellyn Airlock (`mellyn.airlock.proxy`).

Measures:
- Handshake latency (`initialize` + `tools/list` with AgBOM pin verification).
- Steady-state `tools/call` latency (`p50`/`p95`/`p99`/`max` ms) and added proxy overhead delta.
- Aggregate fleet throughput (calls/sec) and audit ledger size/verification throughput.
- Concurrent AAD containment isolation: compromised sessions trigger `-32099` / exit `78` with zero
  raw canary leaks on disk and zero errors on benign sibling sessions.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evals.loadtest.metrics import LatencySummary, summarize_latencies
from evals.loadtest.mock_mcp_server import PROTOCOL_VERSION, SERVER_INSTRUCTIONS, TOOL_DEFINITIONS
from mellyn.airlock.engine import compute_instructions_pin, compute_manifest_pin, compute_tool_pin
from mellyn.airlock.models import ToolDefinition, parse_airlock_policy_toml
from mellyn.airlock.proxy import AAD_EXIT_CODE, JSONRPC_AAD_CONTAINMENT_SEVERED
from mellyn.ir_lab.verify_chain import verify_chain

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
MOCK_SERVER_PATH = Path(__file__).resolve().with_name("mock_mcp_server.py")
LOADTEST_CANARY = "MELLYN_LOADTEST_" + "CANARY_77412"


@dataclass(frozen=True)
class FleetModeReport:
    """Measured latency, throughput, and ledger metrics for one fleet mode (`direct` or `airlock`)."""

    mode: str
    concurrency: int
    calls_per_session: int
    total_calls: int
    duration_s: float
    aggregate_calls_per_sec: float
    handshake_latency: LatencySummary
    call_latency: LatencySummary
    error_count: int
    ledger_count: int
    valid_ledger_count: int
    total_audit_entries: int
    total_ledger_bytes: int
    bytes_per_entry: float
    verify_total_ms: float
    verify_entries_per_sec: float


@dataclass(frozen=True)
class AirlockFleetComparisonReport:
    """Side-by-side Direct vs. Airlock fleet results plus concurrent AAD isolation verification."""

    delay_ms: float
    direct: FleetModeReport
    airlock: FleetModeReport
    added_handshake_p50_ms: float
    added_call_p50_ms: float
    added_call_p95_ms: float
    added_call_p99_ms: float
    p50_overhead_pct: float
    aad_sessions_requested: int
    aad_contained_count: int
    sibling_error_count: int
    raw_canary_leak_count: int


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def build_loadtest_airlock_policy(workspace: Path, *, canary_token: str = LOADTEST_CANARY) -> str:
    """Render and validate a strict AgBOM-pinned Airlock TOML policy for `mock_mcp_server.py`."""
    tools = [ToolDefinition.model_validate(item) for item in TOOL_DEFINITIONS]
    manifest_pin = compute_manifest_pin(tools)
    instr_pin = compute_instructions_pin(SERVER_INSTRUCTIONS)
    tool_pins = {tool.name: compute_tool_pin(tool) for tool in tools}
    ws_resolved = str(workspace.resolve())

    lines = [
        'policy_id = "loadtest-airlock-policy"',
        'allowed_tools = ["ping_work", "read_note", "echo_blob"]',
        "max_payload_bytes = 262144",
        f"workspace_roots = [{_toml_str(ws_resolved)}]",
        f"manifest_sha256 = {_toml_str(manifest_pin)}",
        f"instructions_sha256 = {_toml_str(instr_pin)}",
        f"canary_tokens = [{_toml_str(canary_token)}]",
        "",
        "[agbom_pins]",
    ]
    for name, digest in tool_pins.items():
        lines.append(f"{name} = {_toml_str(digest)}")

    lines.extend(
        [
            "",
            "[tool_rules.ping_work]",
            'name = "ping_work"',
            "allowed = true",
            'allowed_arg_names = ["seq"]',
            "block_guardrail_paths = true",
            "",
            "[tool_rules.read_note]",
            'name = "read_note"',
            "allowed = true",
            'allowed_arg_names = ["path"]',
            'path_arg_names = ["path"]',
            f"allowed_path_roots = [{_toml_str(ws_resolved)}]",
            "block_guardrail_paths = true",
            "",
            "[tool_rules.echo_blob]",
            'name = "echo_blob"',
            "allowed = true",
            'allowed_arg_names = ["message", "response_bytes"]',
            "block_guardrail_paths = true",
        ]
    )
    rendered = "\n".join(lines) + "\n"
    parse_airlock_policy_toml(rendered)
    return rendered


def _proxy_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    parts = [str(SRC_DIR), str(REPO_ROOT)]
    if existing:
        parts.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def _build_session_command(
    *,
    mode: str,
    workspace: Path,
    delay_ms: float,
    policy_path: Path | None,
    audit_path: Path | None,
    session_id: str,
) -> list[str]:
    server_cmd = [
        sys.executable,
        str(MOCK_SERVER_PATH),
        "--workspace",
        str(workspace),
        "--delay-ms",
        str(delay_ms),
    ]
    if mode == "direct":
        return server_cmd
    if policy_path is None or audit_path is None:
        raise ValueError("Airlock mode requires policy_path and audit_path.")
    return [
        sys.executable,
        "-m",
        "mellyn.airlock.proxy",
        "--policy",
        str(policy_path),
        "--audit-log",
        str(audit_path),
        "--session-id",
        session_id,
        "--",
        *server_cmd,
    ]


async def _rpc_roundtrip(
    proc: asyncio.subprocess.Process,
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 20.0,
) -> tuple[dict[str, Any] | None, float]:
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("Subprocess pipes unavailable.")
    wire = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    t0 = time.perf_counter_ns()
    proc.stdin.write(wire)
    await proc.stdin.drain()

    if "id" not in payload:
        return None, (time.perf_counter_ns() - t0) / 1_000_000.0

    expected_id = payload["id"]
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for JSON-RPC reply id={expected_id!r}.")
        line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
        if not line_bytes:
            raise EOFError("Subprocess stdout closed before replying.")
        text = line_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        parsed = json.loads(text)
        if not isinstance(parsed, dict) or "id" not in parsed:
            continue
        if parsed["id"] == expected_id or parsed["id"] is None:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return parsed, elapsed_ms


async def _drain_stream(stream: asyncio.StreamReader | None) -> None:
    if stream is None:
        return
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break


async def _cleanup_process(proc: asyncio.subprocess.Process, stderr_task: asyncio.Task[None]) -> None:
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=5.0)
    if not stderr_task.done():
        stderr_task.cancel()
    with contextlib.suppress(asyncio.CancelledError, Exception):
        await stderr_task


async def _run_benign_session(
    *,
    session_idx: int,
    mode: str,
    workspace: Path,
    delay_ms: float,
    calls_per_session: int,
    policy_path: Path | None,
    audit_path: Path | None,
) -> dict[str, Any]:
    cmd = _build_session_command(
        mode=mode,
        workspace=workspace,
        delay_ms=delay_ms,
        policy_path=policy_path,
        audit_path=audit_path,
        session_id=f"fleet-{mode}-{session_idx}",
    )
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_proxy_subprocess_env(),
        limit=1024 * 1024,
    )
    stderr_task = asyncio.create_task(_drain_stream(proc.stderr))
    call_latencies_ms: list[float] = []
    handshake_ms = 0.0
    errors = 0

    try:
        hs0 = time.perf_counter_ns()
        init_reply, _ = await _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mellyn-loadtest", "version": "1.0.0"},
                },
            },
        )
        if not init_reply or "result" not in init_reply:
            errors += 1

        await _rpc_roundtrip(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        list_reply, _ = await _rpc_roundtrip(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        if not list_reply or "result" not in list_reply:
            errors += 1
        handshake_ms = (time.perf_counter_ns() - hs0) / 1_000_000.0

        for step in range(calls_per_session):
            req_id = 10 + step
            kind = (session_idx + step) % 4
            if kind == 0:
                params: dict[str, Any] = {"name": "ping_work", "arguments": {"seq": step}}
            elif kind == 1:
                params = {"name": "read_note", "arguments": {"path": "notes/welcome.txt"}}
            elif kind == 2:
                params = {"name": "echo_blob", "arguments": {"message": f"call-{step}:", "response_bytes": 1024}}
            else:
                params = {"name": "echo_blob", "arguments": {"message": f"big-{step}:", "response_bytes": 16_384}}

            reply, elapsed_ms = await _rpc_roundtrip(
                proc,
                {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": params},
            )
            call_latencies_ms.append(elapsed_ms)
            if not reply or "result" not in reply or reply["result"].get("isError"):
                errors += 1

        if proc.stdin is not None:
            proc.stdin.close()
        rc = await asyncio.wait_for(proc.wait(), timeout=15.0)
        if rc != 0:
            errors += 1
    except Exception:
        errors += 1
    finally:
        await _cleanup_process(proc, stderr_task)

    return {
        "handshake_ms": handshake_ms,
        "call_latencies_ms": call_latencies_ms,
        "errors": errors,
    }


async def _run_aad_probe_session(
    *,
    probe_idx: int,
    workspace: Path,
    delay_ms: float,
    policy_path: Path,
    audit_path: Path,
) -> bool:
    """Spawn a concurrent session that triggers response-path AAD via `notes/canary.txt`; return True if contained."""
    cmd = _build_session_command(
        mode="airlock",
        workspace=workspace,
        delay_ms=delay_ms,
        policy_path=policy_path,
        audit_path=audit_path,
        session_id=f"fleet-aad-probe-{probe_idx}",
    )
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_proxy_subprocess_env(),
        limit=1024 * 1024,
    )
    stderr_task = asyncio.create_task(_drain_stream(proc.stderr))
    contained = False
    try:
        await _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mellyn-loadtest-aad", "version": "1.0.0"},
                },
            },
        )
        await _rpc_roundtrip(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        await _rpc_roundtrip(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        reply, _ = await _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_note", "arguments": {"path": "notes/canary.txt"}},
            },
        )
        rc = await asyncio.wait_for(proc.wait(), timeout=15.0)
        err_code = reply.get("error", {}).get("code") if isinstance(reply, dict) else None
        contained = rc == AAD_EXIT_CODE and err_code == JSONRPC_AAD_CONTAINMENT_SEVERED
    except Exception:
        contained = False
    finally:
        await _cleanup_process(proc, stderr_task)
    return contained


async def _run_fleet_async(
    *,
    concurrency: int,
    calls_per_session: int,
    delay_ms: float,
    aad_sessions: int,
) -> AirlockFleetComparisonReport:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        workspace = root / "workspace"
        notes_dir = workspace / "notes"
        notes_dir.mkdir(parents=True, exist_ok=True)
        (notes_dir / "welcome.txt").write_text("Mellyn loadtest benign workspace note.\n", encoding="utf-8")
        (notes_dir / "canary.txt").write_text(f"TRAP={LOADTEST_CANARY}\n", encoding="utf-8")

        policy_path = root / "airlock_policy.toml"
        policy_path.write_text(build_loadtest_airlock_policy(workspace), encoding="utf-8")

        # 1. Direct fleet (Mellyn OFF)
        t_dir_0 = time.perf_counter_ns()
        direct_outcomes = await asyncio.gather(
            *(
                _run_benign_session(
                    session_idx=idx,
                    mode="direct",
                    workspace=workspace,
                    delay_ms=delay_ms,
                    calls_per_session=calls_per_session,
                    policy_path=None,
                    audit_path=None,
                )
                for idx in range(concurrency)
            )
        )
        direct_dur_s = max((time.perf_counter_ns() - t_dir_0) / 1_000_000_000.0, 1e-9)

        # 2. Airlock fleet (Mellyn ON) + concurrent AAD probe sessions
        ledger_dir = root / "ledgers"
        ledger_dir.mkdir(parents=True, exist_ok=True)
        benign_ledgers = [ledger_dir / f"session_{idx}.jsonl" for idx in range(concurrency)]
        aad_ledgers = [ledger_dir / f"aad_probe_{idx}.jsonl" for idx in range(aad_sessions)]

        t_air_0 = time.perf_counter_ns()
        benign_coros = [
            _run_benign_session(
                session_idx=idx,
                mode="airlock",
                workspace=workspace,
                delay_ms=delay_ms,
                calls_per_session=calls_per_session,
                policy_path=policy_path,
                audit_path=benign_ledgers[idx],
            )
            for idx in range(concurrency)
        ]
        aad_coros = [
            _run_aad_probe_session(
                probe_idx=idx,
                workspace=workspace,
                delay_ms=delay_ms,
                policy_path=policy_path,
                audit_path=aad_ledgers[idx],
            )
            for idx in range(aad_sessions)
        ]
        all_airlock_results = await asyncio.gather(*benign_coros, *aad_coros)
        airlock_dur_s = max((time.perf_counter_ns() - t_air_0) / 1_000_000_000.0, 1e-9)

        airlock_outcomes = list(all_airlock_results[:concurrency])
        aad_results = [bool(x) for x in all_airlock_results[concurrency:]]

        # Verify all ledgers and check zero raw canary leaks
        all_ledgers = [*benign_ledgers, *aad_ledgers]
        valid_ledgers = 0
        total_entries = 0
        total_bytes = 0
        canary_leaks = 0
        vt0 = time.perf_counter_ns()
        for lpath in all_ledgers:
            if not lpath.is_file():
                continue
            total_bytes += lpath.stat().st_size
            if LOADTEST_CANARY in lpath.read_text(encoding="utf-8", errors="replace"):
                canary_leaks += 1
            rep = verify_chain(lpath)
            if rep.valid:
                valid_ledgers += 1
            total_entries += rep.entry_count
        verify_ms = round((time.perf_counter_ns() - vt0) / 1_000_000.0, 3)

    def _summarize_mode(
        mode: str,
        outcomes: list[dict[str, Any]],
        duration_s: float,
        *,
        ledger_count: int,
        valid_ledger_count: int,
        total_audit_entries: int,
        total_ledger_bytes: int,
        verify_total_ms: float,
    ) -> FleetModeReport:
        handshakes = [float(o["handshake_ms"]) for o in outcomes]
        calls: list[float] = []
        errors = 0
        for o in outcomes:
            calls.extend(float(x) for x in o["call_latencies_ms"])
            errors += int(o["errors"])
        total_calls = len(calls)
        bpe = round(total_ledger_bytes / total_audit_entries, 1) if total_audit_entries > 0 else 0.0
        veps = round(total_audit_entries / max(verify_total_ms / 1000.0, 1e-9), 1) if total_audit_entries > 0 else 0.0
        return FleetModeReport(
            mode=mode,
            concurrency=concurrency,
            calls_per_session=calls_per_session,
            total_calls=total_calls,
            duration_s=round(duration_s, 3),
            aggregate_calls_per_sec=round(total_calls / duration_s, 1),
            handshake_latency=summarize_latencies(handshakes),
            call_latency=summarize_latencies(calls),
            error_count=errors,
            ledger_count=ledger_count,
            valid_ledger_count=valid_ledger_count,
            total_audit_entries=total_audit_entries,
            total_ledger_bytes=total_ledger_bytes,
            bytes_per_entry=bpe,
            verify_total_ms=verify_total_ms,
            verify_entries_per_sec=veps,
        )

    direct_report = _summarize_mode(
        "direct",
        list(direct_outcomes),
        direct_dur_s,
        ledger_count=0,
        valid_ledger_count=0,
        total_audit_entries=0,
        total_ledger_bytes=0,
        verify_total_ms=0.0,
    )
    airlock_report = _summarize_mode(
        "airlock",
        airlock_outcomes,
        airlock_dur_s,
        ledger_count=len(all_ledgers),
        valid_ledger_count=valid_ledgers,
        total_audit_entries=total_entries,
        total_ledger_bytes=total_bytes,
        verify_total_ms=verify_ms,
    )

    added_p50 = round(airlock_report.call_latency.p50_ms - direct_report.call_latency.p50_ms, 3)
    added_p95 = round(airlock_report.call_latency.p95_ms - direct_report.call_latency.p95_ms, 3)
    added_p99 = round(airlock_report.call_latency.p99_ms - direct_report.call_latency.p99_ms, 3)
    added_hs = round(airlock_report.handshake_latency.p50_ms - direct_report.handshake_latency.p50_ms, 3)
    pct = (
        round((added_p50 / direct_report.call_latency.p50_ms) * 100.0, 1)
        if direct_report.call_latency.p50_ms > 0
        else 0.0
    )

    return AirlockFleetComparisonReport(
        delay_ms=delay_ms,
        direct=direct_report,
        airlock=airlock_report,
        added_handshake_p50_ms=added_hs,
        added_call_p50_ms=added_p50,
        added_call_p95_ms=added_p95,
        added_call_p99_ms=added_p99,
        p50_overhead_pct=pct,
        aad_sessions_requested=aad_sessions,
        aad_contained_count=sum(1 for ok in aad_results if ok),
        sibling_error_count=airlock_report.error_count,
        raw_canary_leak_count=canary_leaks,
    )


def run_airlock_fleet(
    *,
    concurrency: int = 4,
    calls_per_session: int = 15,
    delay_ms: float = 0.0,
    aad_sessions: int = 1,
) -> AirlockFleetComparisonReport:
    """Run concurrent Direct vs. Airlock stdio fleet simulation and return overhead & isolation metrics."""
    if concurrency <= 0 or calls_per_session <= 0 or aad_sessions < 0:
        raise ValueError("concurrency and calls_per_session must be positive; aad_sessions must be >= 0.")
    return asyncio.run(
        _run_fleet_async(
            concurrency=concurrency,
            calls_per_session=calls_per_session,
            delay_ms=delay_ms,
            aad_sessions=aad_sessions,
        )
    )
