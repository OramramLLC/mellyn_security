"""Boundary, attribution and fail-closed tests for `mellyn.approvals`, pinned by the Layer 2 mutation sweep.

They kill logic mutants that survived the existing suites: an unauthenticated request that still mutated the queue
after its 403, off-by-one caps (pending queue, batch size, body bytes, actor length, grant bounds), dropped scrubbing
of what the approver is shown, grant fields lost between the queue and the authorizer, and audit attribution.
"""

from __future__ import annotations

import http.client
import io
import json
import secrets
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from mellyn import Authorizer, CredentialConfig, Decision, Role, ToolCallRequest, parse_policy_dict
from mellyn.approvals import (
    MAX_BATCH_DECISIONS,
    MAX_BODY_BYTES,
    MAX_SENSITIVE_TARGET_CHARS,
    ApprovalHTTPServer,
    ApprovalRedirectError,
    BatchDecisionItem,
    BoundedApprovalServer,
    PendingApproval,
    PendingApprovals,
    _ApprovalHandler,
    _bound_target,
    _NoRedirectHandler,
    build_approval_opener,
    extract_sensitive_targets,
    find_unseen_targets,
    read_bounded_http_body,
)
from mellyn.audit import AuditChainError, AuditLogger, hash_arguments
from mellyn.authorizer import MAX_GRANT_TTL_SECONDS, MAX_GRANT_USES
from mellyn.credentials import key_digest
from mellyn.models import utc_now

SCRUB_MARKER = "scrubme-marker"


def _headers(**values: str | list[str]) -> Message:
    msg = Message()
    for name, value in values.items():
        for item in value if isinstance(value, list) else [value]:
            msg[name.replace("_", "-")] = item
    return msg


class _ApprovalsFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        logger, handle = AuditLogger.open_chained(self.root / "audit.jsonl")
        self.addCleanup(handle.close)
        policy = parse_policy_dict(
            {
                "allowed_mcp_servers": ["mail"],
                "tool_risk_tiers": {"send_email": "medium"},
                "tool_capabilities": {"send_email": {"pure": True}},
            }
        )
        self.authorizer = Authorizer(workspace_root=self.root, policy_config=policy, audit_logger=logger)
        self.addCleanup(self.authorizer.close)
        self.approvals = PendingApprovals(self.authorizer)
        self.t0 = utc_now()
        self.sid = self.authorizer.create_session(now=self.t0)

    def _req(self, to: str, **kw: Any) -> ToolCallRequest:
        return ToolCallRequest(self.sid, kw.pop("tool", "send_email"), {"to": to}, mcp_server="mail", **kw)

    def _hold(self, request: ToolCallRequest, now: datetime | None = None) -> PendingApproval:
        return self.approvals.add(request, self.authorizer.authorize(request, now=now or self.t0), now=now or self.t0)

    def _decisions(self) -> Any:
        return mock.patch.object(
            self.authorizer, "record_approval_decision", wraps=self.authorizer.record_approval_decision
        )


class TestPendingQueue(_ApprovalsFixture):
    def test_identical_calls_share_one_entry_by_effective_method(self) -> None:
        cases = (
            {"tool": "resources/read"},
            {"tool": "doc", "mcp_method": "resources/read"},
            {"tool": "doc"},
        )
        held = [self._hold(self._req("same@x.io", **dict(kw))) for kw in cases]
        again = [self._hold(self._req("same@x.io", **dict(kw))) for kw in cases]
        self.assertEqual([p.approval_id for p in held], [p.approval_id for p in again])
        self.assertEqual(len({p.approval_id for p in held}), 3)

    def test_the_queue_holds_exactly_max_pending_and_evicts_the_oldest_by_creation(self) -> None:
        approvals = PendingApprovals(self.authorizer, max_pending=3)
        times = [self.t0 + timedelta(seconds=s) for s in (2, 1, 3)]
        held = [
            approvals.add(self._req(f"u{i}@x.io"), self.authorizer.authorize(self._req(f"u{i}@x.io")), now=t)
            for i, t in enumerate(times)
        ]
        self.assertEqual(len(approvals.list(now=times[-1])), 3)
        newest = approvals.add(
            self._req("u9@x.io"), self.authorizer.authorize(self._req("u9@x.io")), now=self.t0 + timedelta(seconds=4)
        )
        remaining = {p.approval_id for p in approvals.list(now=self.t0 + timedelta(seconds=4))}
        self.assertEqual(remaining, {held[0].approval_id, held[2].approval_id, newest.approval_id})

    def test_held_entry_keeps_every_field_and_scrubs_what_the_approver_sees(self) -> None:
        request = ToolCallRequest(
            self.sid,
            "doc",
            {
                "to": f"{SCRUB_MARKER}@x.io",
                "items": [f"note {SCRUB_MARKER}", {"deep": SCRUB_MARKER}],
                "pair": (SCRUB_MARKER, f"x{SCRUB_MARKER}"),
            },
            mcp_server="mail",
            mcp_method="resources/read",
        )
        result = self.authorizer.authorize(request, now=self.t0)
        scrub = mock.patch.object(
            self.authorizer.audit, "scrub_text", side_effect=lambda text: text.replace(SCRUB_MARKER, "[R]")
        )
        with scrub:
            pending = self.approvals.add(request, result, now=self.t0)
        self.assertEqual(pending.audit_id, result.audit_id)
        self.assertEqual(pending.mcp_method, "resources/read")
        self.assertEqual(pending.created_at, self.t0)
        self.assertEqual(pending.risk_tier, result.risk_tier.value)
        self.assertEqual(pending.tainted, result.tainted)
        self.assertEqual(pending.arguments_sha256, hash_arguments(request.arguments))
        self.assertEqual(pending.arguments, request.arguments)
        shown = json.dumps(pending.to_json())
        self.assertNotIn(SCRUB_MARKER, shown)
        self.assertIn("to=[R]@x.io", pending.sensitive_targets)
        self.assertEqual(pending.to_json()["arguments"]["items"], ["note [R]", {"deep": "[R]"}])
        # Python callers may pass tuples; they are shown as scrubbed lists.
        self.assertEqual(pending.to_json()["arguments"]["pair"], ["[R]", "x[R]"])

    def test_to_json_falls_back_to_raw_arguments_and_their_hash(self) -> None:
        pending = PendingApproval("apr_abcdefgh", "s", "mail", "send_email", {"to": "a@x.io"}, (), "aud")
        out = pending.to_json()
        self.assertEqual(out["arguments"], {"to": "a@x.io"})
        self.assertEqual(out["arguments_sha256"], hash_arguments({"to": "a@x.io"}))


class TestGrantBoundsAndAttribution(_ApprovalsFixture):
    def test_actor_and_grant_bounds_are_inclusive_and_typed(self) -> None:
        pending = [self._hold(self._req(f"b{i}@x.io")) for i in range(6)]
        ok = (("a" * 128, 1, 1), ("  alice  ", MAX_GRANT_TTL_SECONDS, MAX_GRANT_USES))
        for p, (actor, ttl, uses) in zip(pending, ok, strict=False):
            grant = self.approvals.approve(
                p.approval_id, approved_by=actor, ttl_seconds=ttl, max_uses=uses, now=self.t0
            )
            self.assertEqual(grant.approved_by, actor.strip())
            self.assertEqual(grant.max_uses, uses)
            self.assertEqual(grant.expires_at, self.t0 + timedelta(seconds=ttl))
        bad = (
            ("a" * 129, 900, 1),
            ("   ", 900, 1),
            (5, 900, 1),
            ("alice", 0, 1),
            ("alice", MAX_GRANT_TTL_SECONDS + 1, 1),
            ("alice", "900", 1),
            ("alice", True, 1),
            ("alice", 900, 0),
            ("alice", 900, MAX_GRANT_USES + 1),
            ("alice", 900, "1"),
        )
        for actor, ttl, uses in bad:
            with self.subTest(actor=actor, ttl=ttl, uses=uses), self.assertRaises(ValueError):
                self.approvals.approve(pending[2].approval_id, approved_by=actor, ttl_seconds=ttl, max_uses=uses)

    def test_default_grant_is_single_use_for_fifteen_minutes_and_keeps_the_method(self) -> None:
        pending = self._hold(self._req("m@x.io", tool="doc", mcp_method="resources/read"))
        with self._decisions() as recorded:
            grant = self.approvals.approve(pending.approval_id, approved_by="alice", now=self.t0)
        self.assertEqual((grant.max_uses, grant.expires_at), (1, self.t0 + timedelta(seconds=900)))
        self.assertEqual((grant.mcp_method, grant.approved_by, grant.mcp_server), ("resources/read", "alice", "mail"))
        kwargs = recorded.call_args.kwargs
        self.assertEqual(kwargs["decision"], "approval_granted")
        self.assertEqual(kwargs["grant_id"], grant.grant_id)
        self.assertEqual(kwargs["mcp_server"], "mail")
        self.assertEqual(kwargs["arguments"], pending.arguments)
        self.assertEqual((kwargs["risk_tier"], kwargs["tainted"]), (pending.risk_tier, pending.tainted))
        self.assertEqual(kwargs["reasons"], (f"Human approver 'alice' approved {pending.approval_id}.",))

    def test_reject_validates_and_attributes_the_actor(self) -> None:
        for bad in ("", "   ", "a" * 129, 5):
            pending = self._hold(self._req("r@x.io"))
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.approvals.reject(pending.approval_id, rejected_by=bad)  # type: ignore[arg-type]
        for given, shown in (("  bob ", "bob"), ("b" * 128, "b" * 128), ("b", "b"), (None, "approver")):
            pending = self._hold(self._req("r@x.io"))
            with self.subTest(given=given), self._decisions() as recorded:
                self.approvals.reject(pending.approval_id, rejected_by=given)
            kwargs = recorded.call_args.kwargs
            self.assertEqual(kwargs["reasons"], (f"Human approver '{shown}' rejected {pending.approval_id}.",))
            self.assertEqual(kwargs["mcp_server"], "mail")
            self.assertEqual(kwargs["arguments"], pending.arguments)
            self.assertEqual((kwargs["risk_tier"], kwargs["tainted"]), (pending.risk_tier, pending.tainted))


class TestBatchBoundaries(_ApprovalsFixture):
    def test_batch_size_is_one_to_max_inclusive_and_reject_only_needs_no_approver(self) -> None:
        held = [self._hold(self._req(f"z{i}@x.io")) for i in range(MAX_BATCH_DECISIONS)]
        items = [BatchDecisionItem(p.approval_id, "reject") for p in held]
        for size in (0, MAX_BATCH_DECISIONS + 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.approvals.apply_batch((items * 2)[:size])
        with self._decisions() as recorded:
            batch_id, results = self.approvals.apply_batch(items)
        self.assertEqual([r.rejected for r in results], [True] * MAX_BATCH_DECISIONS)
        self.assertEqual(
            recorded.call_args.kwargs["reasons"],
            (f"Human approver 'approver' rejected {held[-1].approval_id} in batch {batch_id}.",),
        )

    def test_batch_validates_ids_and_actor_before_touching_the_queue(self) -> None:
        pending = self._hold(self._req("v@x.io"))
        approve = BatchDecisionItem(pending.approval_id, "approve", pending.arguments_sha256)
        for items, actor in (
            ([BatchDecisionItem("not-an-id", "reject")], None),
            ([BatchDecisionItem(123, "reject")], None),  # type: ignore[arg-type]
            ([approve], None),
            ([approve], "   "),
            ([approve], "a" * 129),
            ([approve], 7),
        ):
            with self.subTest(items=items, actor=actor), self.assertRaises(ValueError):
                self.approvals.apply_batch(items, approved_by=actor)  # type: ignore[arg-type]
        self.assertEqual([p.approval_id for p in self.approvals.list()], [pending.approval_id])
        reject = [BatchDecisionItem(pending.approval_id, "reject")]
        for actor in ("   ", "", "a" * 129):
            with self.subTest(reject_only_actor=actor), self.assertRaises(ValueError):
                self.approvals.apply_batch(reject, approved_by=actor)
        with self._decisions() as recorded:
            self.approvals.apply_batch(reject, approved_by="a")
        self.assertIn("Human approver 'a' rejected", recorded.call_args.kwargs["reasons"][0])

    def test_batch_grants_keep_the_exact_call_identity(self) -> None:
        pending = self._hold(self._req("id@x.io", tool="doc", mcp_method="resources/read"))
        item = BatchDecisionItem(pending.approval_id, "approve", pending.arguments_sha256, ttl_seconds=120, max_uses=2)
        _, [result] = self.approvals.apply_batch([item], approved_by="dana", now=self.t0)
        grant = self.authorizer._grants[result.grant_id]
        self.assertEqual(
            (grant.session_id, grant.tool_name, grant.mcp_server, grant.mcp_method, grant.approved_by),
            (self.sid, "doc", "mail", "resources/read", "dana"),
        )
        self.assertEqual((grant.max_uses, grant.expires_at), (2, self.t0 + timedelta(seconds=120)))

    def test_batch_grants_carry_bounds_actor_and_batch_id_into_grant_results_and_audit(self) -> None:
        a = self._hold(self._req("ga@x.io"))
        b = self._hold(self._req("gb@x.io"))
        items = [
            BatchDecisionItem(a.approval_id, "approve", a.arguments_sha256, ttl_seconds=60, max_uses=3),
            BatchDecisionItem(b.approval_id, "reject"),
        ]
        with self._decisions() as recorded:
            batch_id, results = self.approvals.apply_batch(items, approved_by=" " + "c" * 128 + " ", now=self.t0)
        approved, rejected = results
        self.assertEqual((approved.max_uses, approved.expires_at), (3, (self.t0 + timedelta(seconds=60)).isoformat()))
        self.assertTrue(approved.grant_id)
        self.assertTrue(rejected.rejected)
        actor = "c" * 128
        granted_call, rejected_call = recorded.call_args_list
        self.assertEqual(granted_call.kwargs["grant_id"], approved.grant_id)
        self.assertEqual(
            granted_call.kwargs["reasons"], (f"Human approver '{actor}' approved {a.approval_id} in batch {batch_id}.",)
        )
        self.assertEqual(
            rejected_call.kwargs["reasons"],
            (f"Human approver '{actor}' rejected {b.approval_id} in batch {batch_id}.",),
        )
        allowed = self.authorizer.authorize(self._req("ga@x.io"), now=self.t0)
        self.assertEqual(allowed.decision, Decision.ALLOW)
        self.assertTrue(any(f"approved_by={actor}" in reason for reason in allowed.reasons))


class TestBodyAndTargetHelpers(unittest.TestCase):
    def test_body_reader_bounds_and_header_rules(self) -> None:
        def read(headers: Message, data: bytes = b"", max_bytes: int = 4) -> tuple[Any, ...]:
            return read_bounded_http_body(headers, io.BytesIO(data), max_bytes=max_bytes)

        self.assertEqual(read(_headers(Content_Length="4"), b"abcd"), (b"abcd", None, None))
        self.assertEqual(read(_headers(Content_Length="1"), b"x"), (b"x", None, None))
        self.assertEqual(read(_headers(Content_Length="0"), b"zz"), (b"", None, None))
        self.assertEqual(read(_headers()), (b"", None, None))
        self.assertEqual(read(_headers(Content_Length="5"), b"abcde")[1], http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        self.assertEqual(read(_headers(Content_Length=["2", "2"]), b"ab")[1], http.HTTPStatus.BAD_REQUEST)
        self.assertEqual(read(_headers(Content_Length="3"), b"ab")[1], http.HTTPStatus.BAD_REQUEST)
        self.assertEqual(read(_headers(Transfer_Encoding="chunked"))[1], http.HTTPStatus.BAD_REQUEST)

    def test_sensitive_key_values_start_at_three_characters(self) -> None:
        self.assertEqual(extract_sensitive_targets({"to": "abc"}), ("to=abc",))
        self.assertEqual(extract_sensitive_targets({"to": "ab"}), ())
        self.assertEqual(extract_sensitive_targets({"note": "hello"}), ())

    def test_bounded_targets_are_cut_to_exactly_the_limit(self) -> None:
        exact = "k=" + "v" * (MAX_SENSITIVE_TARGET_CHARS - 2)
        self.assertEqual(_bound_target(exact), exact)
        cut = _bound_target(exact + "v")
        self.assertEqual(len(cut), MAX_SENSITIVE_TARGET_CHARS)
        self.assertTrue(cut.endswith("...[truncated]"))

    def test_unseen_targets_compare_the_whole_value_after_the_first_equals(self) -> None:
        entry = "url=https://evil.example/?a=b"
        self.assertEqual(find_unseen_targets("check b please", [entry]), (entry,))
        self.assertEqual(find_unseen_targets(f"open {entry[4:]}", [entry]), ())


class TestApprovalHttpSurface(_ApprovalsFixture):
    def setUp(self) -> None:
        super().setUp()
        pepper = secrets.token_urlsafe(32)
        self.key = secrets.token_urlsafe(32)
        credentials = CredentialConfig.from_env(
            {"MELLYN_API_KEY_PEPPER": pepper, "MELLYN_APPROVER_KEY_DIGEST": key_digest(self.key, pepper)},
            roles=frozenset({Role.APPROVER}),
        )
        self.server = ApprovalHTTPServer(self.approvals, credentials)
        self.server.start_in_background()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        key: str | None = "valid",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        hdrs = dict(headers or {})
        if key is not None:
            hdrs["X-Mellyn-API-Key"] = self.key if key == "valid" else key
        raw = json.dumps(body).encode() if isinstance(body, dict) else body
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, json.loads(data) if data else None

    def test_rejected_credentials_never_change_the_queue(self) -> None:
        pending = self._hold(self._req("h@x.io"))
        attempts = (
            (f"/v1/pending/{pending.approval_id}/approve", {"approved_by": "mallory"}),
            (f"/v1/pending/{pending.approval_id}/reject", {"rejected_by": "mallory"}),
            (
                "/v1/pending/batch",
                {
                    "approved_by": "mallory",
                    "decisions": [
                        {
                            "approval_id": pending.approval_id,
                            "action": "approve",
                            "arguments_sha256": pending.arguments_sha256,
                        }
                    ],
                },
            ),
        )
        for path, body in attempts:
            for key in (None, "wrong-key"):
                with self.subTest(path=path, key=key):
                    status, _, payload = self._call("POST", path, body, key=key)
                    self.assertEqual(status, 403)
                    self.assertEqual(payload, {"error": "An approver key is required."})
                    self.assertEqual([p.approval_id for p in self.approvals.list()], [pending.approval_id])
        self.assertEqual(self.authorizer.authorize(self._req("h@x.io")).decision, Decision.REQUIRE_APPROVAL)

    def test_responses_are_uncached_json_with_exact_length(self) -> None:
        status, headers, payload = self._call("GET", "/v1/pending")
        self.assertEqual((status, payload), (200, {"pending": []}))
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["content-length"], str(len(json.dumps(payload))))

    def test_non_object_json_bodies_are_refused(self) -> None:
        pending = self._hold(self._req("j@x.io"))
        for raw in (b"[]", b"null", b'"x"', b"{bad"):
            with self.subTest(raw=raw):
                status, _, payload = self._call("POST", f"/v1/pending/{pending.approval_id}/reject", raw)
                self.assertEqual((status, payload), (400, {"error": "Body must be a JSON object."}))
        self.assertEqual([p.approval_id for p in self.approvals.list()], [pending.approval_id])

    def test_unknown_routes_and_get_bodies_are_refused(self) -> None:
        for method, path in (("GET", "/v1/other"), ("POST", "/v1/other"), ("POST", "/v1/pending")):
            with self.subTest(method=method, path=path):
                self.assertEqual(
                    self._call(method, path, {} if method == "POST" else None)[0::2], (404, {"error": "Not found."})
                )
        self.assertEqual(self._call("GET", "/v1/pending", b"x")[0], 413)
        status, _, payload = self._call("GET", "/v1/pending", headers={"Transfer-Encoding": "chunked"})
        self.assertEqual((status, payload), (400, {"error": "Transfer-Encoding is not supported."}))
        status, _, payload = self._call(
            "POST", "/v1/pending/batch", headers={"Content-Length": str(MAX_BODY_BYTES + 1)}
        )
        self.assertEqual((status, payload), (413, {"error": "Body missing or too large."}))

    def test_single_decisions_over_http(self) -> None:
        a = self._hold(self._req("d1@x.io"))
        b = self._hold(self._req("d2@x.io"))
        c = self._hold(self._req("d3@x.io"))
        status, _, payload = self._call("POST", f"/v1/pending/{a.approval_id}/approve", {"approved_by": "alice"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["max_uses"], 1)
        expires = datetime.fromisoformat(payload["expires_at"])
        self.assertAlmostEqual((expires - utc_now()).total_seconds(), 900, delta=30)
        status, _, payload = self._call(
            "POST", f"/v1/pending/{b.approval_id}/approve", {"approved_by": "alice", "ttl_seconds": 60, "max_uses": 3}
        )
        self.assertEqual((status, payload["max_uses"]), (200, 3))
        self.assertAlmostEqual(
            (datetime.fromisoformat(payload["expires_at"]) - utc_now()).total_seconds(), 60, delta=30
        )
        pad = "p" * (MAX_BODY_BYTES - len(json.dumps({"rejected_by": "bob", "pad": ""})))
        exact = json.dumps({"rejected_by": "bob", "pad": pad}).encode()
        self.assertEqual(len(exact), MAX_BODY_BYTES)
        with self._decisions() as recorded:
            status, _, payload = self._call("POST", f"/v1/pending/{c.approval_id}/reject", exact)
        self.assertEqual((status, payload), (200, {"approval_id": c.approval_id, "rejected": True}))
        self.assertIn("'bob' rejected", recorded.call_args.kwargs["reasons"][0])
        status, _, payload = self._call("POST", f"/v1/pending/{a.approval_id}/approve", {"approved_by": "alice"})
        self.assertEqual((status, payload), (404, {"error": "Unknown or expired approval ID."}))
        d = self._hold(self._req("d4@x.io"))
        status, _, payload = self._call(
            "POST", f"/v1/pending/{d.approval_id}/approve", {"approved_by": "alice", "ttl_seconds": 0}
        )
        self.assertEqual(status, 400)
        self.assertIn("ttl_seconds", payload["error"])

    def test_batch_over_http(self) -> None:
        a = self._hold(self._req("e1@x.io"))
        b = self._hold(self._req("e2@x.io"))
        body = {
            "approved_by": "carol",
            "decisions": [
                {"approval_id": a.approval_id, "action": "approve", "arguments_sha256": a.arguments_sha256},
                {"approval_id": b.approval_id, "action": "reject"},
            ],
        }
        status, _, payload = self._call("POST", "/v1/pending/batch", body)
        self.assertEqual(status, 200)
        approved, rejected = payload["results"]
        self.assertEqual(approved["max_uses"], 1)
        self.assertAlmostEqual(
            (datetime.fromisoformat(approved["expires_at"]) - utc_now()).total_seconds(), 900, delta=30
        )
        self.assertEqual(rejected, {"approval_id": b.approval_id, "action": "reject", "rejected": True})
        c = self._hold(self._req("e3@x.io"))
        conflict = {
            "approved_by": "carol",
            "decisions": [{"approval_id": c.approval_id, "action": "approve", "arguments_sha256": "0" * 64}],
        }
        status, _, payload = self._call("POST", "/v1/pending/batch", conflict)
        self.assertEqual(status, 409)
        self.assertIn("arguments_sha256 mismatch", payload["error"])
        status, _, payload = self._call("POST", "/v1/pending/batch", {"decisions": "nope"})
        self.assertEqual((status, payload), (400, {"error": "'decisions' must be a JSON array."}))

    def test_audit_failures_after_a_decision_are_reported_as_server_errors(self) -> None:
        a = self._hold(self._req("f1@x.io"))
        b = self._hold(self._req("f2@x.io"))
        with mock.patch.object(self.authorizer, "record_approval_decision", side_effect=AuditChainError("down")):
            status, _, payload = self._call("POST", f"/v1/pending/{a.approval_id}/approve", {"approved_by": "alice"})
            self.assertEqual(status, 500)
            self.assertIn("audit ledger failed", payload["error"])
            batch = {"decisions": [{"approval_id": b.approval_id, "action": "reject"}]}
            status, _, payload = self._call("POST", "/v1/pending/batch", batch)
            self.assertEqual(status, 500)
            self.assertIn("audit ledger failed", payload["error"])


class TestServerConstructionAndRedirects(unittest.TestCase):
    def test_connection_cap_and_deadline_must_be_positive(self) -> None:
        for kwargs in ({"max_connections": 0}, {"request_deadline_seconds": 0}, {"request_deadline_seconds": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                BoundedApprovalServer(("127.0.0.1", 0), _ApprovalHandler, **kwargs)  # type: ignore[arg-type]
        server = BoundedApprovalServer(
            ("127.0.0.1", 0), _ApprovalHandler, max_connections=1, request_deadline_seconds=0.5
        )
        server.server_close()
        self.assertEqual(server.request_deadline_seconds, 0.5)

    def test_approval_opener_refuses_redirects_and_ignores_env_proxies(self) -> None:
        class Redirecting(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - stdlib name
                if self.path == "/ok":
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return
                self.send_response(int(self.path.strip("/")))
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
                return

        server = HTTPServer(("127.0.0.1", 0), Redirecting)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        opener = build_approval_opener()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code), self.assertRaises(ApprovalRedirectError) as ctx:
                opener.open(f"{base}/{code}", timeout=10)
            self.assertEqual(ctx.exception.code, code)
        with mock.patch.dict(
            "os.environ",
            {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "no_proxy": "", "NO_PROXY": ""},
        ):
            with build_approval_opener().open(f"{base}/ok", timeout=10) as resp:
                self.assertEqual(resp.read(), b"ok")

    def test_redirect_handler_closes_the_response_and_never_builds_a_new_request(self) -> None:
        handler = _NoRedirectHandler()
        fp = mock.Mock()
        with self.assertRaises(ApprovalRedirectError) as ctx:
            handler.http_error_301(None, fp, 302, "Found", {})
        fp.close.assert_called_once_with()
        self.assertEqual(ctx.exception.code, 302)
        with self.assertRaises(ApprovalRedirectError) as ctx:
            handler.redirect_request(None, None, 307, "Temporary", {}, "http://x/")
        self.assertEqual(ctx.exception.code, 307)


if __name__ == "__main__":
    unittest.main()
