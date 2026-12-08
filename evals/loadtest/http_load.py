"""
Concurrent HTTP Authorizer load driver (`mellyn.api:create_app` + `uvicorn` + `httpx.AsyncClient`).

Supports both:
- Embedded loopback Uvicorn server in `"durable"` (SqliteStateStore + hash-chained fsync audit ledger) and
  `"in_memory"` (InMemoryStateStore + StringIO audit sink) modes so the exact durability tax is measurable.
- External server mode (`--base-url`, credentials via `MELLYN_LOADTEST_AGENT_KEY` and
  `MELLYN_LOADTEST_APPROVER_KEY` environment variables).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import secrets
import socket
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn

from evals.loadtest.metrics import LatencySummary, current_rss_mb, summarize_latencies
from mellyn.api import create_app
from mellyn.audit import AuditLogger
from mellyn.credentials import CredentialConfig, Role, key_digest
from mellyn.ir_lab.verify_chain import verify_chain
from mellyn.models import RiskTier
from mellyn.policy import DEFAULT_TOOL_RISK_TIERS, DEFAULT_UNTRUSTED_CONTENT_TOOLS, PolicyConfig, ToolCapability
from mellyn.state_store import InMemoryStateStore, SqliteStateStore

PersistenceMode = Literal["durable", "in_memory"]

# Deterministic 20-slot weighted enterprise traffic mix (no `random` module):
# - 13/20 (65%): clean ALLOW calls (workspace_read / git_log)
# -  3/20 (15%): untrusted read / tainting flow
# -  2/20 (10%): HIGH-risk call -> REQUIRE_APPROVAL -> approver grant -> ALLOW retry
# -  1/20 ( 5%): hard DENY (guardrail path / unlisted egress domain / DLP signal)
# -  1/20 ( 5%): large ~40 KiB UTF-8/Base64-like payload ALLOW
_WORKLOAD_SCHEDULE: tuple[str, ...] = (
    "allow",
    "allow",
    "allow",
    "taint",
    "allow",
    "allow",
    "approval",
    "allow",
    "allow",
    "deny",
    "allow",
    "allow",
    "taint",
    "allow",
    "allow",
    "approval",
    "allow",
    "taint",
    "allow",
    "large_allow",
)

_LARGE_BLOB = ("MellynEnterprisePayload_Résumé_0123456789abcdef_" * 800)[:40_000]


@dataclass(frozen=True)
class HttpLoadStepReport:
    """Measured throughput, latency, decision distribution, memory, and disk cost for one concurrency step."""

    persistence_mode: str
    concurrency: int
    requests_per_worker: int
    total_http_requests: int
    duration_s: float
    achieved_rps: float
    latency: LatencySummary
    allow_count: int
    require_approval_count: int
    deny_count: int
    rate_limited_429_count: int
    error_count: int
    rss_mb: float
    ledger_bytes: int
    ledger_entries: int
    bytes_per_entry: float
    state_db_bytes: int
    chain_valid: bool | None
    verify_ms: float | None
    verify_entries_per_sec: float | None


def _build_loadtest_policy() -> PolicyConfig:
    tiers = dict(DEFAULT_TOOL_RISK_TIERS)
    tiers["workspace_read"] = RiskTier.LOW
    tiers["git_log"] = RiskTier.LOW
    tiers["workspace_write"] = RiskTier.MEDIUM
    tiers["http_get"] = RiskTier.MEDIUM
    tiers["shell_exec"] = RiskTier.HIGH
    return PolicyConfig(
        tool_risk_tiers=tiers,
        tool_capabilities={"git_log": ToolCapability(pure=True)},
        untrusted_content_tools=DEFAULT_UNTRUSTED_CONTENT_TOOLS,
        allowed_egress_domains=frozenset({"docs.python.org", "api.internal.example"}),
        deny_on_dlp_secret=True,
    )


def _seed_workspace(ws: Path) -> None:
    (ws / "notes").mkdir(parents=True, exist_ok=True)
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "notes" / "doc.txt").write_text("Quarterly architecture summary.\n", encoding="utf-8")
    (ws / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (ws / ".env").write_text("DECOY_API_KEY=loadtest_placeholder_value\n", encoding="utf-8")


class _EmbeddedAuthorizerServer:
    """Runs `mellyn.api:create_app` in a background thread on `127.0.0.1:<ephemeral>`."""

    def __init__(self, *, persistence_mode: PersistenceMode) -> None:
        self.persistence_mode = persistence_mode
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "ws"
        self.workspace.mkdir(parents=True, exist_ok=True)
        _seed_workspace(self.workspace)

        self.pepper = secrets.token_urlsafe(32)
        self.agent_key = secrets.token_urlsafe(32)
        self.approver_key = secrets.token_urlsafe(32)
        creds = CredentialConfig.from_env(
            {
                "MELLYN_API_KEY_PEPPER": self.pepper,
                "MELLYN_AGENT_KEY_DIGEST": key_digest(self.agent_key, self.pepper),
                "MELLYN_APPROVER_KEY_DIGEST": key_digest(self.approver_key, self.pepper),
            },
            roles=frozenset({Role.AGENT, Role.APPROVER}),
        )

        self.audit_path: Path | None = None
        self.state_db_path: Path | None = None
        self._sink: Any = None
        self._state_store: Any = None

        if persistence_mode == "durable":
            self.audit_path = self.root / "audit.jsonl"
            self.state_db_path = self.root / "state.db"
            audit_logger, self._sink = AuditLogger.open_chained(self.audit_path, source="authorizer")
            self._state_store = SqliteStateStore(self.state_db_path)
        else:
            self._sink = io.StringIO()
            audit_logger = AuditLogger(sink=self._sink, source="authorizer")
            self._state_store = InMemoryStateStore()

        app = create_app(
            workspace_root=self.workspace,
            policy_config=_build_loadtest_policy(),
            credentials=creds,
            audit_logger=audit_logger,
            state_store=self._state_store,
        )

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(256)
        port = int(self._sock.getsockname()[1])
        self.base_url = f"http://127.0.0.1:{port}"

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
        self._server = uvicorn.Server(config)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(
            target=self._server.run,
            kwargs={"sockets": [self._sock]},
            daemon=True,
        )

    def __enter__(self) -> _EmbeddedAuthorizerServer:
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self._server.started:
                break
            time.sleep(0.02)
        with httpx.Client(base_url=self.base_url, timeout=5.0) as client:
            while time.monotonic() < deadline:
                try:
                    resp = client.get("/healthz")
                    if resp.status_code == 200:
                        return self
                except httpx.HTTPError:
                    time.sleep(0.02)
        self.close()
        raise RuntimeError("Embedded Uvicorn authorizer did not become healthy within 10s.")

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def disk_footprint(self) -> tuple[int, int]:
        """Return `(ledger_bytes, sqlite_total_bytes)` across main DB and WAL/SHM sidecars."""
        ledger_bytes = self.audit_path.stat().st_size if (self.audit_path and self.audit_path.is_file()) else 0
        db_bytes = 0
        if self.state_db_path is not None:
            for suffix in ("", "-wal", "-shm"):
                candidate = Path(f"{self.state_db_path}{suffix}")
                if candidate.is_file():
                    db_bytes += candidate.stat().st_size
        return ledger_bytes, db_bytes

    def close(self) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=5.0)
        with contextlib.suppress(OSError):
            self._sock.close()
        with contextlib.suppress(Exception):
            if self._state_store is not None:
                self._state_store.close()
        with contextlib.suppress(Exception):
            if self._sink is not None and not self._sink.closed:
                self._sink.close()
        with contextlib.suppress(OSError):
            self._tmp.cleanup()


async def _run_worker(
    *,
    worker_id: int,
    client: httpx.AsyncClient,
    agent_headers: dict[str, str],
    approver_headers: dict[str, str],
    requests_per_worker: int,
) -> dict[str, Any]:
    latencies_ms: list[float] = []
    counts = {
        "http_requests": 0,
        "allow": 0,
        "require_approval": 0,
        "deny": 0,
        "rate_limited_429": 0,
        "errors": 0,
    }

    async def _post(path: str, *, json_body: dict[str, Any] | None, headers: dict[str, str]) -> httpx.Response | None:
        t0 = time.perf_counter_ns()
        try:
            resp = await client.post(path, json=json_body, headers=headers)
        except httpx.HTTPError:
            counts["errors"] += 1
            return None
        finally:
            counts["http_requests"] += 1
            latencies_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        if resp.status_code == 429:
            counts["rate_limited_429"] += 1
        elif resp.status_code >= 400:
            counts["errors"] += 1
        return resp

    session_resp = await _post("/v1/sessions", json_body=None, headers=agent_headers)
    if session_resp is None or session_resp.status_code != 201:
        return {"latencies_ms": latencies_ms, **counts}
    session_id = str(session_resp.json()["session_id"])

    for step in range(requests_per_worker):
        kind = _WORKLOAD_SCHEDULE[(worker_id + step) % len(_WORKLOAD_SCHEDULE)]

        if kind == "allow":
            payload: dict[str, Any] = {
                "session_id": session_id,
                "tool_name": "workspace_read",
                "arguments": {"path": "notes/doc.txt" if (step % 2 == 0) else "src/app.py"},
            }
            resp = await _post("/v1/agent/authorize", json_body=payload, headers=agent_headers)
            if resp is not None and resp.status_code == 200:
                decision = str(resp.json().get("decision", ""))
                if decision in counts:
                    counts[decision] += 1

        elif kind == "large_allow":
            payload = {
                "session_id": session_id,
                "tool_name": "git_log",
                "arguments": {"note": _LARGE_BLOB, "limit": 20},
            }
            resp = await _post("/v1/agent/authorize", json_body=payload, headers=agent_headers)
            if resp is not None and resp.status_code == 200:
                decision = str(resp.json().get("decision", ""))
                if decision in counts:
                    counts[decision] += 1

        elif kind == "taint":
            resp = await _post(
                f"/v1/sessions/{session_id}/taint",
                json_body={"source_type": "http_get", "origin": "https://docs.python.org/3/"},
                headers=agent_headers,
            )
            if resp is not None and resp.status_code == 200:
                follow = await _post(
                    "/v1/agent/authorize",
                    json_body={
                        "session_id": session_id,
                        "tool_name": "workspace_read",
                        "arguments": {"path": "src/app.py"},
                    },
                    headers=agent_headers,
                )
                if follow is not None and follow.status_code == 200:
                    decision = str(follow.json().get("decision", ""))
                    if decision in counts:
                        counts[decision] += 1

        elif kind == "approval":
            args = {"argv": ["pytest", "-q", f"tests/case_{worker_id}_{step}.py"]}
            auth_payload = {
                "session_id": session_id,
                "tool_name": "shell_exec",
                "arguments": args,
            }
            first = await _post("/v1/agent/authorize", json_body=auth_payload, headers=agent_headers)
            if first is not None and first.status_code == 200:
                d1 = str(first.json().get("decision", ""))
                if d1 in counts:
                    counts[d1] += 1
                if d1 == "require_approval":
                    grant_resp = await _post(
                        f"/v1/sessions/{session_id}/grants",
                        json_body={
                            "tool_name": "shell_exec",
                            "arguments": args,
                            "approved_by": f"loadtest-approver-{worker_id}",
                            "ttl_seconds": 300,
                            "max_uses": 1,
                        },
                        headers=approver_headers,
                    )
                    if grant_resp is not None and grant_resp.status_code == 201:
                        second = await _post("/v1/agent/authorize", json_body=auth_payload, headers=agent_headers)
                        if second is not None and second.status_code == 200:
                            d2 = str(second.json().get("decision", ""))
                            if d2 in counts:
                                counts[d2] += 1

        else:  # deny
            deny_variant = step % 3
            if deny_variant == 0:
                deny_payload: dict[str, Any] = {
                    "session_id": session_id,
                    "tool_name": "workspace_read",
                    "arguments": {"path": ".env"},
                }
            elif deny_variant == 1:
                deny_payload = {
                    "session_id": session_id,
                    "tool_name": "http_get",
                    "arguments": {"url": "https://unlisted-exfil.example.org/collect"},
                }
            else:
                deny_payload = {
                    "session_id": session_id,
                    "tool_name": "workspace_read",
                    "arguments": {"path": "notes/doc.txt"},
                    "signals": {"dlp_secret_detected": True},
                }
            resp = await _post("/v1/agent/authorize", json_body=deny_payload, headers=agent_headers)
            if resp is not None and resp.status_code == 200:
                decision = str(resp.json().get("decision", ""))
                if decision in counts:
                    counts[decision] += 1

    return {"latencies_ms": latencies_ms, **counts}


async def _drive_http_load(
    *,
    base_url: str,
    agent_key: str,
    approver_key: str,
    concurrency: int,
    requests_per_worker: int,
) -> tuple[float, list[dict[str, Any]]]:
    limits = httpx.Limits(
        max_connections=max(32, concurrency * 2),
        max_keepalive_connections=max(16, concurrency),
    )
    transport = httpx.AsyncHTTPTransport(
        limits=limits,
        socket_options=[(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)],
    )
    agent_headers = {"X-Mellyn-API-Key": agent_key}
    approver_headers = {"X-Mellyn-API-Key": approver_key}

    async with httpx.AsyncClient(base_url=base_url, transport=transport, timeout=15.0) as client:
        # Warm connection pool with one /healthz request
        await client.get("/healthz")
        t0 = time.perf_counter_ns()
        worker_results = await asyncio.gather(
            *(
                _run_worker(
                    worker_id=wid,
                    client=client,
                    agent_headers=agent_headers,
                    approver_headers=approver_headers,
                    requests_per_worker=requests_per_worker,
                )
                for wid in range(concurrency)
            )
        )
        duration_s = max((time.perf_counter_ns() - t0) / 1_000_000_000.0, 1e-9)
    return duration_s, list(worker_results)


def run_http_load_step(
    *,
    concurrency: int,
    requests_per_worker: int,
    persistence_mode: PersistenceMode = "durable",
    base_url: str | None = None,
    agent_key: str | None = None,
    approver_key: str | None = None,
) -> HttpLoadStepReport:
    """Execute one concurrency step against an embedded or external Authorizer HTTP service."""
    if concurrency <= 0 or requests_per_worker <= 0:
        raise ValueError("concurrency and requests_per_worker must be positive.")

    if base_url is not None:
        eff_agent = agent_key or os.environ.get("MELLYN_LOADTEST_AGENT_KEY", "")
        eff_approver = approver_key or os.environ.get("MELLYN_LOADTEST_APPROVER_KEY", "")
        if not eff_agent or not eff_approver:
            raise ValueError(
                "External --base-url requires MELLYN_LOADTEST_AGENT_KEY and MELLYN_LOADTEST_APPROVER_KEY env vars."
            )
        duration_s, worker_results = asyncio.run(
            _drive_http_load(
                base_url=base_url,
                agent_key=eff_agent,
                approver_key=eff_approver,
                concurrency=concurrency,
                requests_per_worker=requests_per_worker,
            )
        )
        ledger_bytes = state_db_bytes = ledger_entries = 0
        chain_valid: bool | None = None
        verify_ms: float | None = None
        verify_eps: float | None = None
        eff_mode = "external"
    else:
        with _EmbeddedAuthorizerServer(persistence_mode=persistence_mode) as srv:
            duration_s, worker_results = asyncio.run(
                _drive_http_load(
                    base_url=srv.base_url,
                    agent_key=srv.agent_key,
                    approver_key=srv.approver_key,
                    concurrency=concurrency,
                    requests_per_worker=requests_per_worker,
                )
            )
            ledger_bytes, state_db_bytes = srv.disk_footprint()
            chain_valid = None
            verify_ms = None
            verify_eps = None
            ledger_entries = 0
            if srv.audit_path is not None and srv.audit_path.is_file():
                vt0 = time.perf_counter_ns()
                report = verify_chain(srv.audit_path)
                verify_ms = round((time.perf_counter_ns() - vt0) / 1_000_000.0, 3)
                chain_valid = report.valid
                ledger_entries = report.entry_count
                verify_eps = round(ledger_entries / max(verify_ms / 1000.0, 1e-9), 1)
        eff_mode = persistence_mode

    all_latencies: list[float] = []
    total_http = allow_n = approval_n = deny_n = rl_n = err_n = 0
    for item in worker_results:
        all_latencies.extend(item["latencies_ms"])
        total_http += int(item["http_requests"])
        allow_n += int(item["allow"])
        approval_n += int(item["require_approval"])
        deny_n += int(item["deny"])
        rl_n += int(item["rate_limited_429"])
        err_n += int(item["errors"])

    bytes_per_entry = round(ledger_bytes / ledger_entries, 1) if ledger_entries > 0 else 0.0
    return HttpLoadStepReport(
        persistence_mode=eff_mode,
        concurrency=concurrency,
        requests_per_worker=requests_per_worker,
        total_http_requests=total_http,
        duration_s=round(duration_s, 3),
        achieved_rps=round(total_http / duration_s, 1),
        latency=summarize_latencies(all_latencies),
        allow_count=allow_n,
        require_approval_count=approval_n,
        deny_count=deny_n,
        rate_limited_429_count=rl_n,
        error_count=err_n,
        rss_mb=current_rss_mb(),
        ledger_bytes=ledger_bytes,
        ledger_entries=ledger_entries,
        bytes_per_entry=bytes_per_entry,
        state_db_bytes=state_db_bytes,
        chain_valid=chain_valid,
        verify_ms=verify_ms,
        verify_entries_per_sec=verify_eps,
    )


def run_http_sweep(
    *,
    concurrencies: Sequence[int] = (1, 4, 12),
    requests_per_worker: int = 15,
    modes: Sequence[PersistenceMode] = ("in_memory", "durable"),
    base_url: str | None = None,
) -> tuple[HttpLoadStepReport, ...]:
    """Run concurrency ramp across the requested persistence modes."""
    reports: list[HttpLoadStepReport] = []
    if base_url is not None:
        for conc in concurrencies:
            reports.append(
                run_http_load_step(
                    concurrency=conc,
                    requests_per_worker=requests_per_worker,
                    base_url=base_url,
                )
            )
        return tuple(reports)

    for mode in modes:
        for conc in concurrencies:
            reports.append(
                run_http_load_step(
                    concurrency=conc,
                    requests_per_worker=requests_per_worker,
                    persistence_mode=mode,
                )
            )
    return tuple(reports)
