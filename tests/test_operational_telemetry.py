"""Tests for redaction-safe stdlib operational telemetry (`mellyn.telemetry`) and `GET /v1/metrics`."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import secrets
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn.telemetry import (  # noqa: E402
    DECISION_LABELS,
    LATENCY_BUCKETS_MS,
    REJECTION_REASONS,
    RISK_TIER_LABELS,
    AuthorizerTelemetry,
    render_prometheus,
    snapshot_to_json,
)

HAS_FASTAPI = all(importlib.util.find_spec(name) is not None for name in ("fastapi", "httpx"))


class TestTelemetryCollectorAndFormatters(unittest.TestCase):
    """Pure-stdlib tests for closed-enum counters, cumulative histograms, and formatters."""

    def test_closed_enum_counters_ignore_unknown_strings_without_leaking(self) -> None:
        collector = AuthorizerTelemetry()
        collector.record_decision("allow", "low")
        collector.record_decision("require_approval", "high")
        collector.record_decision("deny", "critical")
        collector.record_session_created()
        collector.record_taint()
        collector.record_grant_issued()
        collector.record_rejection("agent_queue_full")

        # Adversarial / untrusted strings must never create new metric keys or appear in serialized output.
        for bad_a, bad_b in (
            ("MEL_CANARY_LEAK_12345", "low"),
            ("allow", "custom_tier_secret"),
            ("ghp_" + secrets.token_hex(16), "ses_evil"),
        ):
            collector.record_decision(bad_a, bad_b)
        collector.record_rejection("arbitrary_session_id_attack")

        snap = collector.snapshot(
            agent_in_flight=3,
            max_agent_in_flight=64,
            approver_in_flight=1,
            max_approver_in_flight=16,
            active_sessions=42,
            max_sessions=10_000,
            ledger_segment_index=2,
            ledger_rotations=1,
        )
        json_payload = snapshot_to_json(snap)
        prom_text = render_prometheus(snap)
        serialized = json.dumps(json_payload) + "\n" + prom_text

        for forbidden in ("MEL_CANARY_LEAK_12345", "custom_tier_secret", "ghp_", "ses_evil", "arbitrary_session_id"):
            self.assertNotIn(forbidden, serialized)

        decisions: Any = json_payload["counters"]
        self.assertEqual(decisions["decisions"]["allow"]["low"], 1)
        self.assertEqual(decisions["decisions"]["require_approval"]["high"], 1)
        self.assertEqual(decisions["decisions"]["deny"]["critical"], 1)
        total_decisions = sum(decisions["decisions"][d][t] for d in DECISION_LABELS for t in RISK_TIER_LABELS)
        self.assertEqual(total_decisions, 3)
        self.assertEqual(decisions["rejections"]["agent_queue_full"], 1)
        self.assertEqual(sum(decisions["rejections"][r] for r in REJECTION_REASONS), 1)
        self.assertEqual(decisions["sessions_created"], 1)
        self.assertEqual(decisions["taints_recorded"], 1)
        self.assertEqual(decisions["grants_issued"], 1)
        self.assertEqual(decisions["ledger_rotations"], 1)

    def test_histogram_cumulative_buckets_and_nonfinite_guards(self) -> None:
        collector = AuthorizerTelemetry()
        for sample in (0.1, 1.0, 12.0, 10_000.0, -5.0):
            collector.observe_authorize_ms(sample)
        # Non-finite and bool values must be safely ignored.
        for bad in (float("nan"), float("inf"), float("-inf"), True, False):
            collector.observe_authorize_ms(bad)

        snap = collector.snapshot(
            agent_in_flight=0,
            max_agent_in_flight=64,
            approver_in_flight=0,
            max_approver_in_flight=16,
            active_sessions=None,
            max_sessions=10_000,
            ledger_segment_index=0,
            ledger_rotations=0,
        )
        hist = snap.authorize_duration_ms
        self.assertEqual(hist.count, 5)
        # -5.0 clamped to 0.0 -> falls in <=0.25 with 0.1
        self.assertAlmostEqual(hist.sum_ms, 10_013.1, places=5)
        bucket_map = dict(hist.buckets)
        self.assertEqual(bucket_map["0.25"], 2)
        self.assertEqual(bucket_map["1"], 3)
        self.assertEqual(bucket_map["25"], 4)
        self.assertEqual(bucket_map["5000"], 4)
        self.assertEqual(bucket_map["+Inf"], 5)
        self.assertEqual(len(hist.buckets), len(LATENCY_BUCKETS_MS) + 1)

        prom = render_prometheus(snap)
        self.assertTrue(prom.endswith("\n"))
        self.assertIn("# TYPE mellyn_authorize_duration_ms histogram", prom)
        self.assertIn('mellyn_authorize_duration_ms_bucket{le="+Inf"} 5', prom)
        self.assertIn("mellyn_authorize_duration_ms_count 5", prom)
        # active_sessions omitted when backend doesn't provide cached_session_count
        self.assertNotIn("mellyn_active_sessions ", prom)


def _make_credentials() -> tuple[Any, dict[str, str], dict[str, str]]:
    from mellyn.credentials import CredentialConfig, key_digest

    pepper = secrets.token_urlsafe(32)
    agent_key = secrets.token_urlsafe(32)
    approver_key = secrets.token_urlsafe(32)
    creds = CredentialConfig.from_env(
        {
            "MELLYN_API_KEY_PEPPER": pepper,
            "MELLYN_AGENT_KEY_DIGEST": key_digest(agent_key, pepper),
            "MELLYN_APPROVER_KEY_DIGEST": key_digest(approver_key, pepper),
        }
    )
    return creds, {"X-Mellyn-API-Key": agent_key}, {"X-Mellyn-API-Key": approver_key}


@unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
class TestApiOperationalTelemetry(unittest.TestCase):
    """HTTP `/v1/metrics` authentication, format negotiation, non-blocking scrapes, and zero-leak guarantees."""

    def test_metrics_requires_approver_and_negotiates_json_and_prometheus(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app

        with tempfile.TemporaryDirectory() as tmp:
            app_no_creds = create_app(Path(tmp))
            with TestClient(app_no_creds) as unconf:
                self.assertEqual(unconf.get("/v1/metrics").status_code, 503)

            creds, agent_hdr, approver_hdr = _make_credentials()
            app = create_app(Path(tmp), credentials=creds)
            with TestClient(app) as client:
                self.assertEqual(client.get("/v1/metrics").status_code, 401)
                self.assertEqual(client.get("/v1/metrics", headers=agent_hdr).status_code, 403)
                self.assertEqual(client.get("/v1/metrics", headers={"X-Mellyn-API-Key": "wrong"}).status_code, 403)

                default_resp = client.get("/v1/metrics", headers=approver_hdr)
                self.assertEqual(default_resp.status_code, 200)
                self.assertIn("application/json", default_resp.headers["content-type"])
                payload = default_resp.json()
                self.assertEqual(payload["schema_version"], 1)
                self.assertEqual(payload["counters"]["rejections"]["auth_missing"], 1)
                self.assertEqual(payload["counters"]["rejections"]["auth_forbidden"], 2)

                prom_q = client.get("/v1/metrics?format=prometheus", headers=approver_hdr)
                self.assertEqual(prom_q.status_code, 200)
                self.assertTrue(prom_q.headers["content-type"].startswith("text/plain"))
                self.assertIn('mellyn_rejections_total{reason="auth_missing"} 1', prom_q.text)

                prom_hdr = client.get("/v1/metrics", headers={**approver_hdr, "Accept": "text/plain"})
                self.assertEqual(prom_hdr.status_code, 200)
                self.assertTrue(prom_hdr.headers["content-type"].startswith("text/plain"))

                both_hdr = client.get("/v1/metrics", headers={**approver_hdr, "Accept": "text/plain, application/json"})
                self.assertEqual(both_hdr.status_code, 200)
                self.assertIn("application/json", both_hdr.headers["content-type"])

                bad_fmt = client.get("/v1/metrics?format=xml", headers=approver_hdr)
                self.assertEqual(bad_fmt.status_code, 422)

    def test_durable_metrics_accuracy_rotation_and_zero_secret_or_canary_leakage(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app
        from mellyn.audit import AuditLogger
        from mellyn.state_store import SqliteStateStore

        canary = "MEL_CANARY_METRICS_LEAK_GUARD_" + secrets.token_hex(4)
        secret_tok = "ghp_" + secrets.token_hex(18)
        sensitive_origin = f"https://evil.example/?tok={canary}&pat={secret_tok}"
        sensitive_tool = "super_secret_tool_xyz"
        sensitive_approver = "reviewer-secret-id@example.com"

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            audit_path = Path(tmp) / "audit.jsonl"
            state_db = Path(tmp) / "state.db"
            logger, ledger_handle = AuditLogger.open_chained(
                audit_path,
                canary_tokens=(canary,),
                source="authorizer",
                exclusive_writer=True,
                max_segment_entries=2,
            )
            store = SqliteStateStore(state_db)
            creds, agent_hdr, approver_hdr = _make_credentials()
            app = create_app(
                ws,
                credentials=creds,
                audit_logger=logger,
                state_store=store,
                _owned_sink=ledger_handle,
                _owned_state_store=store,
            )
            # Verify counters, latency histograms, rotation, and zero secret/canary leakage end-to-end.
            with TestClient(app) as client:
                # 1. Create sessions + taint + authorize (allow, require_approval, deny) + grant
                sid = client.post("/v1/sessions", headers=agent_hdr).json()["session_id"]
                self.assertEqual(
                    client.post(
                        f"/v1/sessions/{sid}/taint",
                        headers=agent_hdr,
                        json={"source_type": "web_page", "origin": sensitive_origin},
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/v1/agent/authorize",
                        headers=agent_hdr,
                        json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                    ).json()["decision"],
                    "allow",
                )
                self.assertEqual(
                    client.post(
                        "/v1/agent/authorize",
                        headers=agent_hdr,
                        json={"session_id": sid, "tool_name": "git_push", "arguments": {"branch": "feat/x"}},
                    ).json()["decision"],
                    "require_approval",
                )
                self.assertEqual(
                    client.post(
                        "/v1/agent/authorize",
                        headers=agent_hdr,
                        json={
                            "session_id": sid,
                            "tool_name": sensitive_tool,
                            "mcp_server": "unknown_mcp",
                            "arguments": {"body": canary},
                        },
                    ).json()["decision"],
                    "deny",
                )
                self.assertEqual(
                    client.post(
                        f"/v1/sessions/{sid}/grants",
                        headers=approver_hdr,
                        json={
                            "tool_name": "git_push",
                            "arguments": {"branch": "feat/x"},
                            "approved_by": sensitive_approver,
                        },
                    ).status_code,
                    201,
                )

                json_resp = client.get("/v1/metrics", headers=approver_hdr)
                self.assertEqual(json_resp.status_code, 200)
                data = json_resp.json()
                prom_resp = client.get("/v1/metrics?format=prometheus", headers=approver_hdr)
                self.assertEqual(prom_resp.status_code, 200)

                combined_metrics = json_resp.text + "\n" + prom_resp.text
                for forbidden in (
                    canary,
                    secret_tok,
                    "evil.example",
                    sensitive_tool,
                    "unknown_mcp",
                    sensitive_approver,
                    sid,
                    "feat/x",
                    "git_status",
                    "git_push",
                ):
                    self.assertNotIn(forbidden, combined_metrics)

                self.assertEqual(data["gauges"]["active_sessions"], 1)
                self.assertGreaterEqual(data["gauges"]["ledger_segment_index"], 2)
                self.assertEqual(data["counters"]["sessions_created"], 1)
                self.assertEqual(data["counters"]["taints_recorded"], 1)
                self.assertEqual(data["counters"]["grants_issued"], 1)
                self.assertGreaterEqual(data["counters"]["ledger_rotations"], 1)
                self.assertEqual(data["counters"]["decisions"]["allow"]["low"], 1)
                self.assertEqual(data["counters"]["decisions"]["require_approval"]["high"], 1)
                self.assertEqual(sum(data["counters"]["decisions"]["deny"].values()), 1)
                self.assertGreaterEqual(data["histograms_ms"]["authorize_duration"]["count"], 3)
                self.assertGreaterEqual(data["histograms_ms"]["queue_wait"]["count"], 5)
                self.assertGreaterEqual(data["histograms_ms"]["ledger_append"]["count"], 4)

    def test_session_limit_and_state_store_error_rejections_recorded(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app
        from mellyn.state_store import InMemoryStateStore, SessionLimitError, StateStoreError

        class _FailingStore(InMemoryStateStore):
            def __init__(self) -> None:
                super().__init__()
                self.raise_store_error = False

            def create_session(
                self,
                session_id: str,
                *,
                now: datetime,
                session_ttl_seconds: int | None,
                max_sessions: int,
            ) -> None:
                if self.raise_store_error:
                    raise StateStoreError("simulated state store failure")
                super().create_session(
                    session_id,
                    now=now,
                    session_ttl_seconds=session_ttl_seconds,
                    max_sessions=1,
                )

            def has_session(
                self,
                session_id: str,
                *,
                now: datetime,
                session_ttl_seconds: int | None,
            ) -> bool:
                if self.raise_store_error:
                    raise StateStoreError("simulated read failure")
                return super().has_session(session_id, now=now, session_ttl_seconds=session_ttl_seconds)

        _unused_limit_exc = SessionLimitError  # keep explicit import verified cleanly
        del _unused_limit_exc

        creds, agent_hdr, approver_hdr = _make_credentials()
        store = _FailingStore()
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp), credentials=creds, state_store=store)
            with TestClient(app) as client:
                self.assertEqual(client.post("/v1/sessions", headers=agent_hdr).status_code, 201)
                self.assertEqual(client.post("/v1/sessions", headers=agent_hdr).status_code, 429)

                store.raise_store_error = True
                self.assertEqual(client.post("/v1/sessions", headers=agent_hdr).status_code, 503)

                metrics = client.get("/v1/metrics", headers=approver_hdr).json()
                self.assertEqual(metrics["counters"]["rejections"]["session_limit"], 1)
                self.assertEqual(metrics["counters"]["rejections"]["state_store_unavailable"], 1)

    def test_metrics_scrapes_without_blocking_when_agent_queue_is_saturated(self) -> None:
        import httpx

        from mellyn.api import create_app
        from mellyn.state_store import InMemoryStateStore

        entered = threading.Event()
        release = threading.Event()

        class _BlockingCreateStore(InMemoryStateStore):
            def create_session(
                self,
                session_id: str,
                *,
                now: datetime,
                session_ttl_seconds: int | None,
                max_sessions: int,
            ) -> None:
                entered.set()
                release.wait(timeout=5.0)
                super().create_session(
                    session_id,
                    now=now,
                    session_ttl_seconds=session_ttl_seconds,
                    max_sessions=max_sessions,
                )

        creds, agent_hdr, approver_hdr = _make_credentials()

        async def _scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(
                    Path(tmp),
                    credentials=creds,
                    state_store=_BlockingCreateStore(),
                    max_agent_in_flight=1,
                    max_approver_in_flight=2,
                    queue_timeout_seconds=5.0,
                )
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    pending = asyncio.create_task(client.post("/v1/sessions", headers=agent_hdr))
                    for _ in range(100):
                        if entered.is_set():
                            break
                        await asyncio.sleep(0.01)
                    self.assertTrue(entered.is_set())

                    # Second concurrent agent call hits the queue cap -> 429 (`agent_queue_full`).
                    saturated = await client.post("/v1/sessions", headers=agent_hdr)
                    self.assertEqual(saturated.status_code, 429)

                    # Approver `/v1/metrics` must respond promptly without waiting on the blocked worker!
                    scrape = await asyncio.wait_for(
                        client.get("/v1/metrics", headers=approver_hdr),
                        timeout=1.0,
                    )
                    self.assertEqual(scrape.status_code, 200)
                    metrics = scrape.json()
                    self.assertEqual(metrics["gauges"]["agent_in_flight"], 1)
                    self.assertEqual(metrics["counters"]["rejections"]["agent_queue_full"], 1)

                    release.set()
                    created = await asyncio.wait_for(pending, timeout=2.0)
                    self.assertEqual(created.status_code, 201)

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
