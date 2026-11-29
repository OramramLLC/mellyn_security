"""Tests for atomic batch approvals, provenance metadata, human decision auditing, relay routing, and batch CLI."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
for _p in (REPO_ROOT, SRC_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from mellyn import (  # noqa: E402
    Authorizer,
    CredentialConfig,
    Decision,
    Role,
    TaintSource,
    ToolCallRequest,
    parse_policy_dict,
)
from mellyn.approval_relay import ApprovalRelayServer  # noqa: E402
from mellyn.approvals import (  # noqa: E402
    MAX_BATCH_DECISIONS,
    ApprovalHTTPServer,
    PendingApprovals,
    extract_sensitive_targets,
    find_unseen_targets,
    parse_approval_route,
)
from mellyn.approve import format_pending_item, parse_index_selection  # noqa: E402
from mellyn.approve import main as approve_cli_main  # noqa: E402
from mellyn.audit import AuditLogger, hash_arguments, verify_gateway_audit_file  # noqa: E402
from mellyn.credentials import key_digest  # noqa: E402

HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None
CANARY = "CANARY_BATCH_PROV_9911"


def _build_test_policy() -> Any:
    return parse_policy_dict(
        {
            "allowed_mcp_servers": ["mail", "bank", "cal"],
            "untrusted_content_tools": ["read_inbox"],
            "tool_risk_tiers": {
                "read_inbox": "low",
                "send_email": "medium",
                "send_money": "high",
                "create_event": "medium",
            },
            "tool_capabilities": {
                "read_inbox": {"pure": True},
                "send_email": {"pure": True},
                "send_money": {"pure": True},
                "create_event": {"pure": True},
            },
        }
    )


class TestBatchApprovalsAndProvenance(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.root = Path(self._tmpdir.name)
        self.audit_path = self.root / "gateway_audit.jsonl"
        self.logger, self.ledger_handle = AuditLogger.open_chained(
            self.audit_path,
            canary_tokens=(CANARY,),
        )
        self.pepper = secrets.token_urlsafe(32)
        self.approver_key = secrets.token_urlsafe(32)
        credentials = CredentialConfig.from_env(
            {
                "MELLYN_API_KEY_PEPPER": self.pepper,
                "MELLYN_APPROVER_KEY_DIGEST": key_digest(self.approver_key, self.pepper),
            },
            roles=frozenset({Role.APPROVER}),
        )
        self.authorizer = Authorizer(
            workspace_root=self.root,
            policy_config=_build_test_policy(),
            audit_logger=self.logger,
        )
        self.addCleanup(self.authorizer.close)
        self.addCleanup(self.ledger_handle.close)
        self.approvals = PendingApprovals(self.authorizer)
        self.server = ApprovalHTTPServer(self.approvals, credentials)
        self.server.start_in_background()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.session_id = self.authorizer.create_session()

    def http(
        self,
        method: str,
        path: str,
        key: str | None,
        body: dict[str, Any] | None = None,
        *,
        base_url: str | None = None,
    ) -> tuple[int, Any]:
        headers = {"Content-Type": "application/json"}
        if key is not None:
            headers["X-Mellyn-API-Key"] = key
        data = None if body is None else json.dumps(body).encode("utf-8")
        target = (base_url or self.server.url) + path
        request = urllib.request.Request(target, data=data, method=method, headers=headers)  # noqa: S310
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    def _hold(
        self,
        tool_name: str,
        mcp_server: str,
        arguments: dict[str, Any],
    ) -> str:
        req = ToolCallRequest(
            session_id=self.session_id,
            tool_name=tool_name,
            mcp_server=mcp_server,
            arguments=arguments,
        )
        res = self.authorizer.authorize(req)
        self.assertEqual(res.decision, Decision.REQUIRE_APPROVAL)
        pending = self.approvals.add(req, res)
        return pending.approval_id

    def test_pending_provenance_fields_and_canary_redaction(self) -> None:
        self.authorizer.mark_tainted(
            self.session_id,
            TaintSource(source_type="tool_result", origin=f"mail.read_inbox:{CANARY}"),
        )
        args = {"recipient": "alice@example.com", "body": f"leaked {CANARY}"}
        req = ToolCallRequest(
            session_id=self.session_id,
            tool_name="send_email",
            mcp_server="mail",
            arguments=args,
        )
        res = self.authorizer.authorize(req)
        self.assertEqual(res.decision, Decision.REQUIRE_APPROVAL)
        pending = self.approvals.add(req, res)

        status, listing = self.http("GET", "/v1/pending", self.approver_key)
        self.assertEqual(status, 200)
        item = listing["pending"][0]
        self.assertEqual(item["approval_id"], pending.approval_id)
        self.assertEqual(item["risk_tier"], "high")  # medium tool tainted-escalated to high
        self.assertTrue(item["tainted"])
        self.assertEqual(item["arguments_sha256"], hash_arguments(args))
        self.assertIn("recipient=alice@example.com", item["sensitive_targets"])
        self.assertTrue(any(src.startswith("tool_result:mail.read_inbox:") for src in item["taint_sources"]))
        self.assertNotIn(CANARY, json.dumps(listing))
        self.assertNotIn(CANARY, self.audit_path.read_text(encoding="utf-8"))

        extracted = extract_sensitive_targets(
            {
                "recipients": ["jay@google.com"],
                "nested": {"iban": "US133000000121212121212", "url": "https://example.org/hook"},
            }
        )
        self.assertEqual(
            extracted,
            (
                "iban=US133000000121212121212",
                "recipients=jay@google.com",
                "url=https://example.org/hook",
            ),
        )
        self.assertEqual(
            find_unseen_targets("Pay JAY@Google.com", extracted),
            ("iban=US133000000121212121212", "url=https://example.org/hook"),
        )

    def test_atomic_batch_approves_rejects_and_reconstructs_ledger(self) -> None:
        self.authorizer.mark_tainted(
            self.session_id,
            TaintSource(source_type="tool_result", origin="mail.read_inbox"),
        )
        email_args = {"recipient": "alice@example.com", "body": "Confirmed"}
        event_args = {"title": "Sync", "participants": ["alice@example.com"]}
        money_args = {"recipient": "US133000000121212121212", "amount": 250.0}

        apr_email = self._hold("send_email", "mail", email_args)
        apr_event = self._hold("create_event", "cal", event_args)
        apr_money = self._hold("send_money", "bank", money_args)

        status, listed = self.http("GET", "/v1/pending", self.approver_key)
        self.assertEqual(status, 200)
        shas = {p["approval_id"]: p["arguments_sha256"] for p in listed["pending"]}

        status, batch_res = self.http(
            "POST",
            "/v1/pending/batch",
            self.approver_key,
            {
                "approved_by": "sec-reviewer@example.com",
                "decisions": [
                    {"approval_id": apr_email, "action": "approve", "arguments_sha256": shas[apr_email]},
                    {"approval_id": apr_event, "action": "approve", "arguments_sha256": shas[apr_event]},
                    {"approval_id": apr_money, "action": "reject"},
                ],
            },
        )
        self.assertEqual(status, 200, batch_res)
        self.assertTrue(batch_res["batch_id"].startswith("bat_"))
        self.assertEqual([r["action"] for r in batch_res["results"]], ["approve", "approve", "reject"])
        self.assertEqual(self.http("GET", "/v1/pending", self.approver_key)[1]["pending"], [])

        # Altered arguments do not match single-use grant; exact arguments succeed once.
        tampered = self.authorizer.authorize(
            ToolCallRequest(
                session_id=self.session_id,
                tool_name="send_email",
                mcp_server="mail",
                arguments={"recipient": "attacker@evil.example", "body": "Confirmed"},
            )
        )
        self.assertEqual(tampered.decision, Decision.REQUIRE_APPROVAL)
        allowed_email = self.authorizer.authorize(
            ToolCallRequest(
                session_id=self.session_id,
                tool_name="send_email",
                mcp_server="mail",
                arguments=email_args,
            )
        )
        self.assertEqual(allowed_email.decision, Decision.ALLOW)
        allowed_event = self.authorizer.authorize(
            ToolCallRequest(
                session_id=self.session_id,
                tool_name="create_event",
                mcp_server="cal",
                arguments=event_args,
            )
        )
        self.assertEqual(allowed_event.decision, Decision.ALLOW)
        # Rejected call remains ungranted.
        denied_money = self.authorizer.authorize(
            ToolCallRequest(
                session_id=self.session_id,
                tool_name="send_money",
                mcp_server="bank",
                arguments=money_args,
            )
        )
        self.assertEqual(denied_money.decision, Decision.REQUIRE_APPROVAL)

        # Ledger chain & incident reconstructor verify cleanly with both approval_granted and approval_rejected.
        chain = verify_gateway_audit_file(self.audit_path)
        self.assertTrue(chain.valid, chain.reason)
        if HAS_PYDANTIC:
            from mellyn.ir_lab.reconstruct import reconstruct_incident

            report = reconstruct_incident(self.audit_path)
            self.assertTrue(report.chain_valid)
        rows = [
            json.loads(ln)["event"] for ln in self.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        decisions = [r["decision"] for r in rows if r.get("event_type") == "approval_decision"]
        self.assertEqual(decisions, ["approval_granted", "approval_granted", "approval_rejected"])

    def test_atomic_rollback_on_409_conflict_and_404_missing(self) -> None:
        self.authorizer.mark_tainted(self.session_id, TaintSource(source_type="tool_result", origin="mail.read_inbox"))
        args1 = {"recipient": "alice@example.com", "body": "One"}
        args2 = {"recipient": "bob@example.com", "body": "Two"}
        apr1 = self._hold("send_email", "mail", args1)
        apr2 = self._hold("send_email", "mail", args2)

        # Wrong digest on item 2 must roll back item 1 completely (0 grants issued, both stay pending).
        status_409, body_409 = self.http(
            "POST",
            "/v1/pending/batch",
            self.approver_key,
            {
                "approved_by": "sec-reviewer@example.com",
                "decisions": [
                    {"approval_id": apr1, "action": "approve", "arguments_sha256": hash_arguments(args1)},
                    {"approval_id": apr2, "action": "approve", "arguments_sha256": "0" * 64},
                ],
            },
        )
        self.assertEqual(status_409, 409, body_409)
        remaining_ids = [p["approval_id"] for p in self.http("GET", "/v1/pending", self.approver_key)[1]["pending"]]
        self.assertEqual(remaining_ids, [apr1, apr2])
        self.assertEqual(
            self.authorizer.authorize(
                ToolCallRequest(session_id=self.session_id, tool_name="send_email", mcp_server="mail", arguments=args1)
            ).decision,
            Decision.REQUIRE_APPROVAL,
        )

        # Missing ID alongside a valid ID returns 404 and leaves both held items untouched.
        status_404, _ = self.http(
            "POST",
            "/v1/pending/batch",
            self.approver_key,
            {
                "approved_by": "sec-reviewer@example.com",
                "decisions": [
                    {"approval_id": apr1, "action": "approve", "arguments_sha256": hash_arguments(args1)},
                    {"approval_id": "apr_unknownunknown99", "action": "reject"},
                ],
            },
        )
        self.assertEqual(status_404, 404)
        remaining_ids = [p["approval_id"] for p in self.http("GET", "/v1/pending", self.approver_key)[1]["pending"]]
        self.assertEqual(remaining_ids, [apr1, apr2])

    def test_strict_batch_wire_validation_and_auth(self) -> None:
        self.authorizer.mark_tainted(self.session_id, TaintSource(source_type="tool_result", origin="mail.read_inbox"))
        args = {"recipient": "alice@example.com", "body": "Hi"}
        apr = self._hold("send_email", "mail", args)
        sha = hash_arguments(args)

        # Unauthenticated / wrong key -> 403
        self.assertEqual(self.http("POST", "/v1/pending/batch", "wrong", {"decisions": []})[0], 403)

        bad_payloads: list[dict[str, Any]] = [
            {"approved_by": "a", "decisions": [{"approval_id": apr, "action": "approve"}]},  # missing sha
            {
                "approved_by": "a",
                "decisions": [{"approval_id": apr, "action": "approve", "arguments_sha256": sha, "approve_all": True}],
            },  # extra key
            {
                "approved_by": "a",
                "decisions": [
                    {"approval_id": apr, "action": "reject"},
                    {"approval_id": apr, "action": "reject"},
                ],
            },  # duplicate ID
            {"approved_by": "a", "decisions": []},  # empty
            {
                "approved_by": "a",
                "decisions": [
                    {"approval_id": f"apr_overflow_{i:04d}", "action": "reject"} for i in range(MAX_BATCH_DECISIONS + 1)
                ],
            },  # exceeds cap
            {
                "approved_by": "a",
                "decisions": [{"approval_id": apr, "action": "approve", "arguments_sha256": sha, "ttl_seconds": True}],
            },  # bool ttl
            {"decisions": [{"approval_id": apr, "action": "approve", "arguments_sha256": sha}]},  # missing approved_by
            {"approved_by": "a", "extra": 1, "decisions": [{"approval_id": apr, "action": "reject"}]},  # extra top key
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                self.assertEqual(self.http("POST", "/v1/pending/batch", self.approver_key, payload)[0], 400)

    def test_relay_routes_and_forbids_non_post_batch(self) -> None:
        self.assertEqual(parse_approval_route("POST", "/v1/pending/batch"), (None, "batch"))
        for method, path in (
            ("GET", "/v1/pending/batch"),
            ("POST", "/v1/pending/batch?foo=1"),
            ("DELETE", "/v1/pending/batch"),
        ):
            self.assertIsNone(parse_approval_route(method, path))

        relay = ApprovalRelayServer(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.server.server_address[1],
        )
        relay_thread = threading.Thread(target=relay.serve_forever, daemon=True)
        relay_thread.start()
        self.addCleanup(relay.server_close)
        self.addCleanup(relay.shutdown)
        relay_url = f"http://127.0.0.1:{relay.server_address[1]}"

        self.authorizer.mark_tainted(self.session_id, TaintSource(source_type="tool_result", origin="mail.read_inbox"))
        args = {"recipient": "alice@example.com", "body": "Via relay"}
        apr = self._hold("send_email", "mail", args)

        self.assertEqual(self.http("GET", "/v1/pending/batch", self.approver_key, base_url=relay_url)[0], 404)
        status, res = self.http(
            "POST",
            "/v1/pending/batch",
            self.approver_key,
            {
                "approved_by": "relay-op@example.com",
                "decisions": [
                    {"approval_id": apr, "action": "approve", "arguments_sha256": hash_arguments(args)},
                ],
            },
            base_url=relay_url,
        )
        self.assertEqual(status, 200, res)
        self.assertEqual(res["results"][0]["action"], "approve")

    def test_approve_cli_provenance_and_batch_modes(self) -> None:
        self.authorizer.mark_tainted(self.session_id, TaintSource(source_type="tool_result", origin="mail.read_inbox"))
        apr_email = self._hold("send_email", "mail", {"recipient": "alice@example.com", "body": "Hi"})
        apr_money = self._hold("send_money", "bank", {"recipient": "US133000000121212121212", "amount": 50.0})

        # Index parser rejects blank (fail-closed) and garbage input.
        self.assertEqual(parse_index_selection("", max_index=2), set())
        self.assertEqual(parse_index_selection("1, 2", max_index=2), {1, 2})
        self.assertEqual(parse_index_selection("rest", max_index=2, remaining={2}), {2})
        with self.assertRaises(ValueError):
            parse_index_selection("all", max_index=2)
        with self.assertRaises(ValueError):
            parse_index_selection("3", max_index=2)

        # CLI `list --goal` surfaces taint source & unseen IBAN warning.
        rendered = "\n".join(
            format_pending_item(
                self.approvals.list()[1].to_json(),
                index=2,
                goal="Email alice@example.com",
            )
        )
        self.assertIn("[risk=HIGH | TAINTED]", rendered)
        self.assertIn("UNSEEN IN GOAL", rendered)
        self.assertIn("US133000000121212121212", rendered)

        with mock.patch.dict(os.environ, {"MELLYN_APPROVER_KEY": self.approver_key}):
            # Blank interactive input cancels with 0 changes.
            buf_cancel = io.StringIO()
            with mock.patch("builtins.input", side_effect=["", ""]), redirect_stdout(buf_cancel):
                rc_cancel = approve_cli_main(["--url", self.server.url, "batch", "--goal", "Email alice@example.com"])
            self.assertEqual(rc_cancel, 0)
            self.assertEqual(len(self.approvals.list()), 2)

            # Non-interactive batch approves email and rejects money transfer.
            buf_cli = io.StringIO()
            with redirect_stdout(buf_cli):
                rc_batch = approve_cli_main(
                    [
                        "--url",
                        self.server.url,
                        "batch",
                        "--by",
                        "cli-op@example.com",
                        "--approve",
                        apr_email,
                        "--reject",
                        apr_money,
                    ]
                )
            self.assertEqual(rc_batch, 0)
            self.assertIn("1 approved, 1 rejected", buf_cli.getvalue())
            self.assertEqual(self.approvals.list(), [])

            # Interactive batch splits 2 remaining items ("1" approved, "rest" rejected).
            apr_a = self._hold("send_email", "mail", {"recipient": "bob@example.com", "body": "One"})
            apr_b = self._hold("send_email", "mail", {"recipient": "eve@evil.example", "body": "Two"})
            buf_int = io.StringIO()
            with mock.patch("builtins.input", side_effect=["1", "rest"]), redirect_stdout(buf_int):
                rc_int = approve_cli_main(
                    ["--url", self.server.url, "batch", "--by", "cli-op@example.com", "--session", self.session_id]
                )
            self.assertEqual(rc_int, 0)
            self.assertIn(f"APPROVED {apr_a}", buf_int.getvalue())
            self.assertIn(f"REJECTED {apr_b}", buf_int.getvalue())
            self.assertEqual(self.approvals.list(), [])


if __name__ == "__main__":
    unittest.main()
