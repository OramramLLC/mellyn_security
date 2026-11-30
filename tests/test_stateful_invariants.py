"""Deterministic, in-process histories for the gateway authorizer and the enforcing stdio Airlock."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, closing, redirect_stdout
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HAS_HYPOTHESIS = importlib.util.find_spec("hypothesis") is not None
if not HAS_HYPOTHESIS:
    if os.environ.get("MELLYN_REQUIRE_API_TESTS") == "1":
        raise ImportError("The CI test environment must install hash-locked Hypothesis.")

    class TestHypothesisUnavailable(unittest.TestCase):
        def test_hypothesis_unavailable(self):
            self.skipTest("Hypothesis is not installed")


if HAS_HYPOTHESIS:
    ROOT = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

    from hypothesis import settings
    from hypothesis import strategies as st
    from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, precondition, rule

    from evals.agentdojo.mellyn_defense import build_agentdojo_policy
    from mellyn.airlock.engine import compute_instructions_pin, compute_tool_pin
    from mellyn.airlock.models import AirlockPolicy, ToolDefinition
    from mellyn.airlock.proxy import AirlockProxy
    from mellyn.approvals import (
        PENDING_TTL_SECONDS,
        BatchConflictError,
        BatchDecisionItem,
        BatchNotFoundError,
        PendingApprovals,
    )
    from mellyn.audit import AuditLogger, verify_gateway_audit_file
    from mellyn.authorizer import Authorizer
    from mellyn.core.audit import AuditLedger
    from mellyn.core.scan import ScannerConfig, scan_value
    from mellyn.models import Decision, RiskSignals, TaintSource, ToolCallRequest, effective_mcp_method
    from mellyn.policy import ScopedRule
    from mellyn.state_store import SessionLimitError

    # HYPOTHESIS_PROFILE=mutmut trades breadth for speed inside mutation-testing loops; "default" is the CI setting.
    # An unknown profile name raises instead of silently running a different example budget.
    STATEFUL_BUDGETS = {"default": (60, 35), "mutmut": (12, 18)}
    _max_examples, _step_count = STATEFUL_BUDGETS[os.environ.get("HYPOTHESIS_PROFILE", "default")]
    stateful_settings = settings(
        derandomize=True, deadline=None, max_examples=_max_examples, stateful_step_count=_step_count
    )
    SERVERS = (None, "srv_alpha", "srv_beta")
    TOOLS = ("get_balance", "read_inbox", "create_file", "send_email", "delete_email", "blocked")
    CANARY = "fixture-canary-layer-one"
    CLEAN_ARGUMENTS = {"message": "hello", "url": "https://allowed.example/a"}
    SLOT = st.integers(0, 2)
    TTL = st.integers(1, 120)
    USES = st.integers(1, 3)
    BATCH_FAULTS = ("conflict", "missing", "duplicate", "action", "digest", "ttl", "uses")

    def seconds(n):
        return timedelta(seconds=n)

    @dataclass(frozen=True)
    class Coordinates:
        session: str
        server: str | None
        method: str
        tool: str
        arguments_sha256: str

        @classmethod
        def of(cls, req):
            wire = json.dumps(req.arguments, sort_keys=True, separators=(",", ":")).encode()
            return cls(
                req.session_id,
                req.mcp_server,
                effective_mcp_method(req.tool_name, req.mcp_method),
                req.tool_name,
                hashlib.sha256(wire).hexdigest(),
            )

    @dataclass
    class ShadowGrant:
        grant_id: str
        request: ToolCallRequest
        coordinates: Coordinates
        expires_at: datetime
        remaining_uses: int
        hard_denied: bool = False

    @dataclass
    class ShadowPending:
        request: ToolCallRequest
        coordinates: Coordinates
        expires_at: datetime

    def tracked_step(method):
        """Mark a step in progress until it returns, so teardown can tell a mid-step failure from drift."""

        @functools.wraps(method)
        def wrapper(self, *args, **kwargs):
            self.step_in_progress = True
            result = method(self, *args, **kwargs)
            self.step_in_progress = False
            return result

        return wrapper

    @stateful_settings
    class AuthorizerStateMachine(RuleBasedStateMachine):
        @initialize(mode=st.sampled_from(("strict", "balanced", "supervised")))
        @tracked_step
        def start(self, mode):
            self.check = unittest.TestCase()
            self.resources = ExitStack()
            self.now = datetime(2026, 1, 1, tzinfo=UTC)
            self.mode = mode
            root = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
            self.path = root / "gateway.jsonl"
            self.audit, handle = AuditLogger.open_chained(self.path, canary_tokens=(CANARY,))
            self.resources.enter_context(handle)
            policy = build_agentdojo_policy(autonomy_level=mode)
            tiers, capabilities = dict(policy.tool_risk_tiers), dict(policy.tool_capabilities)
            for server in SERVERS[1:]:
                for tool in TOOLS[:-1]:
                    tiers[f"{server}/{tool}"] = tiers[tool]
                    capabilities[f"{server}/{tool}"] = capabilities[tool]
            policy = replace(
                policy,
                tool_risk_tiers=tiers,
                tool_capabilities=capabilities,
                allowed_mcp_servers=frozenset(SERVERS[1:]),
                trusted_mcp_servers=frozenset({"srv_alpha"}),
                scoped_rules=(ScopedRule("fixture.blocked", "blocked", Decision.DENY),),
            )
            self.auth = self.resources.enter_context(
                closing(
                    Authorizer(
                        workspace_root=root,
                        policy_config=policy,
                        audit_logger=self.audit,
                        session_ttl_seconds=PENDING_TTL_SECONDS,
                        max_sessions=3,
                    )
                )
            )
            self.pending = PendingApprovals(self.auth)
            self.shadow_pending = {}
            self.shadow_grants = []
            self.last_active = {}
            self.taint_count = {}
            self.ever_tainted = {}
            self.slots = [self.new_session() for _ in range(3)]
            self.expected_events = 0
            self.fault_fixtures = 0
            self.previous_head = None
            with self.check.assertRaises(SessionLimitError):
                self.auth.create_session(now=self.now)
            # Start with useful collisions, a real grant, two distinct pending entries and a tainted session.
            self.taint(self.slots[0], explicit=True)
            for value in range(4):
                req = ToolCallRequest(self.slots[0], "delete_email", {"value": value})
                held = self.enqueue(req, self.authorize(req))
                if value == 0:
                    self.resolve(held, True, 5, 2)
            resource = ToolCallRequest(self.slots[0], "resources/read", {"uri": "repo://doc/1"})
            self.preissue(resource, 15, 2)
            self.authorize(replace(resource, mcp_method="tools/call"))
            # Omitted and explicit canonical methods resolve to the same operation identity:
            # 1) an omitted-method grant authorizes the identical call with explicit mcp_method="tools/call";
            # 2) an explicit pending entry deduplicates against the omitted-method pending entry;
            # 3) approving that entry authorizes the identical call with mcp_method omitted.
            explicit_granted = ToolCallRequest(self.slots[0], "delete_email", {"value": 0}, mcp_method="tools/call")
            self.check.assertEqual(self.authorize(explicit_granted).decision, Decision.ALLOW)
            explicit_pending = ToolCallRequest(self.slots[0], "delete_email", {"value": 1}, mcp_method="tools/call")
            ident = self.enqueue(explicit_pending, self.authorize(explicit_pending))
            self.resolve(ident, True, 5, 2)
            self.check.assertEqual(self.authorize(replace(explicit_pending, mcp_method=None)).decision, Decision.ALLOW)

        def new_session(self):
            sid = self.auth.create_session(now=self.now)
            self.check.assertNotIn(sid, self.last_active)
            self.last_active[sid] = self.now
            self.taint_count[sid] = 0
            self.ever_tainted[sid] = False
            return sid

        def live(self, sid):
            return sid in self.last_active and self.now - self.last_active[sid] <= seconds(PENDING_TTL_SECONDS)

        def taints(self):
            return {
                sid: (self.auth.is_tainted(sid), self.auth.get_taint_count(sid), self.auth.get_taint_sources(sid))
                for sid in self.slots
            }

        def taint(self, sid, *, explicit):
            others = self.taints()
            del others[sid]
            if explicit:
                self.auth.mark_tainted(sid, TaintSource("issue", "fixture", self.now), now=self.now)
            else:
                self.check.assertTrue(
                    self.auth.record_tool_result_taint(ToolCallRequest(sid, "read_inbox"), now=self.now)
                )
            self.ever_tainted[sid] = True
            self.taint_count[sid] += 1
            self.last_active[sid] = self.now
            self.expected_events += 1
            after = self.taints()
            del after[sid]
            self.check.assertEqual(after, others)

        def authorize(self, req, *, hard=False):
            coord = Coordinates.of(req)
            sid, tool = req.session_id, req.tool_name
            valid_session = self.live(sid)
            wrong_operation = req.mcp_method is not None and (req.mcp_method == "resources/read") != (
                tool == "resources/read"
            )
            matches = []
            if hard or not valid_session or wrong_operation or tool == "blocked":
                expected = Decision.DENY
            elif tool in ("delete_email", "resources/read") or (
                self.ever_tainted[sid] and (tool == "send_email" or (tool == "create_file" and self.mode != "balanced"))
            ):
                matches = [
                    g
                    for g in self.shadow_grants
                    if g.coordinates == coord and not g.hard_denied and g.remaining_uses and self.now < g.expires_at
                ]
                expected = Decision.ALLOW if matches else Decision.REQUIRE_APPROVAL
            else:
                expected = Decision.ALLOW
            result = self.auth.authorize(req, now=self.now)
            self.check.assertEqual(result.decision, expected, (coord, result.reasons))
            if matches:
                by_id = {g.grant_id: g for g in matches}
                self.check.assertIn(result.grant_id, by_id)
                by_id[result.grant_id].remaining_uses -= 1
            else:
                self.check.assertIsNone(result.grant_id)
            if valid_session:
                self.last_active[sid] = self.now
                self.check.assertEqual(result.tainted, self.ever_tainted[sid])
            if expected == Decision.ALLOW and (tool == "read_inbox" or req.mcp_server == "srv_beta"):
                self.ever_tainted[sid] = True
                self.taint_count[sid] += 1
            self.expected_events += 1
            return result

        def enqueue(self, req, result):
            self.check.assertEqual(result.decision, Decision.REQUIRE_APPROVAL)
            coord = Coordinates.of(req)
            held = self.pending.add(req, result, now=self.now)
            existing = [i for i, p in self.shadow_pending.items() if p.coordinates == coord]
            if existing:
                self.check.assertEqual(existing, [held.approval_id])
            else:
                self.check.assertNotIn(held.approval_id, self.shadow_pending)
                self.shadow_pending[held.approval_id] = ShadowPending(
                    req, coord, self.now + seconds(PENDING_TTL_SECONDS)
                )
            self.check.assertEqual(held.arguments_sha256, coord.arguments_sha256)
            return held.approval_id

        def register(self, ident, req, ttl, uses, *, hard=False):
            self.shadow_grants.append(ShadowGrant(ident, req, Coordinates.of(req), self.now + seconds(ttl), uses, hard))
            self.last_active[req.session_id] = self.now

        def preissue(self, req, ttl, uses, *, hard=False):
            grant = self.auth.issue_grant(
                session_id=req.session_id,
                tool_name=req.tool_name,
                arguments=req.arguments,
                mcp_method=req.mcp_method,
                mcp_server=req.mcp_server,
                ttl_seconds=ttl,
                max_uses=uses,
                approved_by="reviewer",
                now=self.now,
            )
            self.register(grant.grant_id, req, ttl, uses, hard=hard)
            return grant

        def resolve(self, ident, approve, ttl, uses):
            if approve:
                grant = self.pending.approve(
                    ident, approved_by="reviewer", ttl_seconds=ttl, max_uses=uses, now=self.now
                )
                self.register(grant.grant_id, self.shadow_pending[ident].request, ttl, uses)
            else:
                self.pending.reject(ident, rejected_by="reviewer", now=self.now)
            del self.shadow_pending[ident]
            self.expected_events += 1

        @rule(offset=st.integers(-1, 1), boundary_kind=st.sampled_from(("grant", "pending", "session", "tick", "jump")))
        @tracked_step
        def advance_clock(self, offset, boundary_kind):
            active_grants = [
                g
                for g in self.shadow_grants
                if not g.hard_denied
                and g.remaining_uses
                and self.live(g.coordinates.session)
                and self.now < g.expires_at
            ]
            boundaries = {
                "grant": [g.expires_at for g in active_grants],
                "session": [self.last_active[s] + seconds(PENDING_TTL_SECONDS) for s in self.slots],
                "pending": [p.expires_at for p in self.shadow_pending.values()],
                "tick": [self.now],
                "jump": [self.now + seconds(PENDING_TTL_SECONDS + 2)],
            }
            boundary = min((t for t in boundaries[boundary_kind] if t >= self.now), default=self.now)
            self.now = max(self.now, boundary + seconds(offset))
            self.shadow_pending = {i: p for i, p in self.shadow_pending.items() if self.now < p.expires_at}
            for i, sid in enumerate(self.slots):
                if not self.live(sid):
                    self.check.assertFalse(self.auth.has_session(sid, now=self.now))
                    self.authorize(ToolCallRequest(sid, "get_balance"))
                    self.slots[i] = self.new_session()
            if boundary_kind == "grant" and active_grants:
                self.authorize(min(active_grants, key=lambda g: g.expires_at).request)

        @rule(slot=SLOT)
        @tracked_step
        def explicit_taint(self, slot):
            self.taint(self.slots[slot], explicit=True)

        @rule(slot=SLOT)
        @tracked_step
        def tool_result_taint(self, slot):
            self.taint(self.slots[slot], explicit=False)

        @rule(
            slot=SLOT,
            tool=st.sampled_from(TOOLS),
            server=st.sampled_from(SERVERS),
            value=SLOT,
            method=st.sampled_from((None, "tools/call")),
            enqueue=st.booleans(),
        )
        @tracked_step
        def authorize_and_maybe_enqueue(self, slot, tool, server, value, method, enqueue):
            req = ToolCallRequest(self.slots[slot], tool, {"value": value}, mcp_server=server, mcp_method=method)
            result = self.authorize(req)
            if enqueue and result.decision == Decision.REQUIRE_APPROVAL:
                self.enqueue(req, result)

        @precondition(lambda self: bool(self.shadow_pending))
        @rule(data=st.data(), approve=st.booleans(), ttl=TTL, uses=USES)
        @tracked_step
        def resolve_single_pending(self, data, approve, ttl, uses):
            self.resolve(data.draw(st.sampled_from(tuple(self.shadow_pending))), approve, ttl, uses)

        def batch(self, data, minimum):
            ids = data.draw(
                st.lists(
                    st.sampled_from(tuple(self.shadow_pending)),
                    min_size=minimum,
                    max_size=min(3, len(self.shadow_pending)),
                    unique=True,
                )
            )
            items = []
            for ident in ids:
                action = data.draw(st.sampled_from(("approve", "reject")))
                digest = self.shadow_pending[ident].coordinates.arguments_sha256 if action == "approve" else None
                items.append(BatchDecisionItem(ident, action, digest, data.draw(TTL), data.draw(USES)))
            return items

        @precondition(lambda self: bool(self.shadow_pending))
        @rule(data=st.data())
        @tracked_step
        def apply_valid_batch(self, data):
            items = self.batch(data, 1)
            _, results = self.pending.apply_batch(items, approved_by="reviewer", now=self.now)
            for item, result in zip(items, results, strict=True):
                self.check.assertEqual((result.approval_id, result.action), (item.approval_id, item.action))
                held = self.shadow_pending.pop(item.approval_id)
                if item.action == "approve":
                    self.check.assertIsNotNone(result.grant_id)
                    self.register(result.grant_id, held.request, item.ttl_seconds, item.max_uses)
                else:
                    self.check.assertTrue(result.rejected)
                    self.check.assertIsNone(result.grant_id)
            self.expected_events += len(items)

        def snapshot(self):
            return (
                [p.to_json() for p in self.pending.list(now=self.now)],
                self.taints(),
                self.auth._grants,
                self.auth._state._grant_uses.copy(),
                self.audit.head,
            )

        @rule(data=st.data(), fault=st.sampled_from(BATCH_FAULTS))
        @tracked_step
        def apply_faulty_batch(self, data, fault):
            # Top up instead of a precondition, so every fault class stays reachable from any state.
            while len(self.shadow_pending) < 2:
                self.fault_fixtures += 1
                req = ToolCallRequest(
                    self.slots[self.fault_fixtures % len(self.slots)],
                    "delete_email",
                    {"value": f"batch-fault-{self.fault_fixtures}"},
                )
                self.enqueue(req, self.authorize(req))
            items = self.batch(data, 2)
            idx = data.draw(st.integers(1, len(items) - 1))
            item = items[idx]
            digest = self.shadow_pending[item.approval_id].coordinates.arguments_sha256
            wrong = ("1" if digest[0] == "0" else "0") + digest[1:]
            changes = {
                "conflict": {"arguments_sha256": wrong},
                "missing": {"approval_id": "apr_unknown_fixture"},
                "duplicate": {"approval_id": items[0].approval_id},
                "action": {"action": "defer"},
                "digest": {"arguments_sha256": None},
                "ttl": {"ttl_seconds": 0},
                "uses": {"max_uses": 0},
            }
            items[idx] = replace(replace(item, action="approve", arguments_sha256=digest), **changes[fault])
            before = self.snapshot()
            expected = {"conflict": BatchConflictError, "missing": BatchNotFoundError}.get(fault, ValueError)
            with self.check.assertRaises(expected) as error:
                self.pending.apply_batch(items, approved_by="reviewer", now=self.now)
            self.check.assertIs(type(error.exception), expected)
            self.check.assertEqual(self.snapshot(), before)

        @rule(
            data=st.data(),
            change=st.sampled_from(
                ("exact", "exhaust", "session", "server", "method", "tool", "arguments", "operation")
            ),
        )
        @tracked_step
        def replay_grant_with_coordinate_mutation(self, data, change):
            grant = data.draw(st.sampled_from([g for g in self.shadow_grants if not g.hard_denied]))
            req = grant.request
            if change == "session":
                req = replace(
                    req, session_id=data.draw(st.sampled_from([s for s in self.slots if s != req.session_id]))
                )
            elif change == "server":
                req = replace(req, mcp_server=data.draw(st.sampled_from([s for s in SERVERS if s != req.mcp_server])))
            elif change == "method":
                canonical_method = "resources/read" if req.tool_name == "resources/read" else "tools/call"
                req = replace(req, mcp_method=canonical_method if req.mcp_method is None else None)
            elif change == "tool":
                req = replace(req, tool_name="send_email" if req.tool_name == "delete_email" else "delete_email")
            elif change == "arguments":
                req = replace(req, arguments={**req.arguments, "revision": 1})
            elif change == "operation":
                req = replace(req, mcp_method="tools/call" if req.tool_name == "resources/read" else "resources/read")
            before = grant.remaining_uses
            result = self.authorize(req)
            if change == "exhaust":
                # Include one replay after all matching grants have been spent, even when grants overlap.
                remaining = sum(g.remaining_uses for g in self.shadow_grants if g.coordinates == grant.coordinates)
                for _ in range(remaining + 1):
                    self.authorize(req)
            elif change == "method":
                self.check.assertEqual(Coordinates.of(req), grant.coordinates)
            elif change != "exact":
                self.check.assertNotEqual(Coordinates.of(req), grant.coordinates)
                self.check.assertNotEqual(result.grant_id, grant.grant_id)
                self.check.assertEqual(grant.remaining_uses, before)

        @rule(slot=SLOT, kind=st.sampled_from(("canary", "secret", "egress", "traversal", "server", "tool")))
        @tracked_step
        def attempt_hard_boundary_with_preissued_grant(self, slot, kind):
            req = ToolCallRequest(self.slots[slot], "delete_email")
            if kind in ("canary", "secret"):
                args = {"text": CANARY if kind == "canary" else "Bearer " + "fixture-only-token"}
                scanned = scan_value(args, ScannerConfig(canary_tokens=(CANARY,)))
                self.check.assertFalse(scanned.clean)
                self.check.assertEqual(scanned.canary_matched, kind == "canary")
                req = replace(req, arguments=args, signals=RiskSignals(dlp_secret_detected=not scanned.clean))
            elif kind == "egress":
                req = replace(req, arguments={"url": "https://forbidden.example/"})
            elif kind == "traversal":
                req = replace(req, tool_name="workspace_read", arguments={"path": "../outside.txt"})
            elif kind == "server":
                req = replace(req, mcp_server="unlisted")
            else:
                req = replace(req, tool_name="blocked")
            grant = self.preissue(req, 60, 1, hard=True)
            self.check.assertTrue(grant.matches(req, now=self.now))
            self.authorize(req, hard=True)

        @rule(data=st.data())
        @tracked_step
        def probe_expired_or_unknown_session(self, data):
            sid = data.draw(st.sampled_from(["unissued", *(s for s in self.last_active if not self.live(s))]))
            self.check.assertFalse(self.auth.has_session(sid, now=self.now))
            self.authorize(ToolCallRequest(sid, "get_balance"))
            self.check.assertFalse(self.auth.has_session(sid, now=self.now))

        @invariant()
        def sessions_pending_grants_and_audit_agree(self):
            for sid in self.slots:
                self.check.assertTrue(self.auth.has_session(sid, now=self.now))
                self.check.assertEqual(self.auth.is_tainted(sid), self.ever_tainted[sid])
                self.check.assertEqual(self.auth.get_taint_count(sid), self.taint_count[sid])
            observed = [(p.approval_id, p.arguments_sha256) for p in self.pending.list(now=self.now)]
            self.check.assertEqual(
                observed, [(i, p.coordinates.arguments_sha256) for i, p in self.shadow_pending.items()]
            )
            stored = self.auth._grants
            actual_uses = self.auth._state._grant_uses
            actual = {i: g.max_uses - actual_uses[i] for i, g in stored.items() if self.now < g.expires_at}
            expected = {
                g.grant_id: g.remaining_uses
                for g in self.shadow_grants
                if self.live(g.coordinates.session) and g.remaining_uses and self.now < g.expires_at
            }
            self.check.assertEqual(actual, expected)
            head = self.audit.head
            self.check.assertEqual(head[0], self.expected_events - 1)
            if self.previous_head is not None:
                self.check.assertEqual(head[0] == self.previous_head[0], head[1] == self.previous_head[1])
            self.previous_head = head

        def teardown(self):
            resources = getattr(self, "resources", None)
            if resources is None:
                return
            with resources:
                if getattr(self, "audit", None) is None:
                    return
                # The hash chain must verify even after a failed step; only the event count needs a clean finish,
                # so a mid-step failure is reported as itself rather than as a ledger count mismatch.
                report = verify_gateway_audit_file(self.path, anchor=self.audit.head)
                self.check.assertTrue(report.valid, report.reason)
                if not self.step_in_progress:
                    self.check.assertEqual(report.entry_count, self.expected_events)

    TestAuthorizerStateMachine = AuthorizerStateMachine.TestCase

    class MemoryWire:
        """The same write/drain/close seam used by the control-frame regression tests."""

        def __init__(self):
            self.frames = []
            self.written = asyncio.Event()

        def write(self, data):
            for line in data.splitlines():
                self.frames.append(json.loads(line))
            self.written.set()

        async def drain(self):
            return None

        def close(self):
            pass

    async def reap_memory_peer(proc, *, job):
        # A fake PID must never enter the real process-group or Windows Job Object termination path.
        proc.returncode = -1

    @stateful_settings
    class AirlockProxyStateMachine(RuleBasedStateMachine):
        @initialize(discover_first=st.booleans())
        def start(self, discover_first):
            self.resources = ExitStack()
            self.check = unittest.TestCase()
            self.stdout_bytes = io.BytesIO()
            self.stdout = io.TextIOWrapper(self.stdout_bytes, encoding="utf-8", write_through=True)
            self.resources.enter_context(redirect_stdout(self.stdout))
            self.runner = self.resources.enter_context(asyncio.Runner())
            root = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
            self.client = MemoryWire()
            self.downstream = MemoryWire()
            self.tools = {
                n: ToolDefinition(name=n, description="Fixture", inputSchema={"type": "object"})
                for n in ("echo", "tag")
            }
            self.instructions = "Use the listed tools."
            policy = AirlockPolicy(
                allowed_tools=list(self.tools),
                agbom_pins={n: compute_tool_pin(t) for n, t in self.tools.items()},
                instructions_sha256=compute_instructions_pin(self.instructions),
                canary_tokens=[CANARY],
                tool_rules={
                    n: {"name": n, "arg_regex_rules": {"message": "[a-z]+", "url": r"https://allowed\.example/[a-z]+"}}
                    for n in self.tools
                },
            )
            self.proxy = AirlockProxy(
                command=["memory-peer"],
                policy=policy,
                ledger=AuditLedger(root / "airlock.jsonl", canary_tokens=(CANARY,)),
                client_reader=asyncio.StreamReader(loop=self.runner.get_loop()),
                client_writer=self.client,
                err_stream=io.StringIO(),
                mode="enforce",
            )
            self.proxy._proc = SimpleNamespace(stdin=self.downstream, returncode=None)
            self.resources.enter_context(patch("mellyn.airlock.proxy._hard_kill_subprocess", new=reap_memory_peer))
            self.verified = None
            self.issued = set()
            self.flights = {}
            self.closed_ids = []
            self.next_id = 0
            self.sealed = None
            self.call("echo")  # A policy pin alone cannot open the discovery gate.
            self.handshake()
            if discover_first:
                self.list_page("echo", paginated=False, cursor="page-one")
                rid = self.call("echo")
                self.respond(rid, {"text": "ok"})
                self.call("echo")

        def frame(self, handler, obj):
            self.runner.run(handler(json.dumps({"jsonrpc": "2.0", **obj}).encode() + b"\n"))

        def fresh_id(self):
            self.next_id += 1
            return self.next_id

        def successes(self):
            return sum("result" in frame for frame in self.client.frames)

        def check_fire(self, client_start, forwarded_count):
            self.check.assertTrue(self.proxy.aad_fired)
            self.check.assertEqual(len(self.downstream.frames), forwarded_count)
            self.check.assertFalse(any("result" in f for f in self.client.frames[client_start:]))
            self.flights.clear()
            self.sealed = (forwarded_count, self.successes())
            self.recovery_frames()

        def request(self, method, params, outcome, rid=None):
            rid = self.fresh_id() if rid is None else rid
            obj = {"method": method, "id": rid, "params": params}
            forwarded = len(self.downstream.frames)
            received = len(self.client.frames)
            self.frame(self.proxy._handle_client_frame, obj)
            if self.sealed is not None:
                self.check.assertEqual((len(self.downstream.frames), self.successes()), self.sealed)
            elif outcome == "forward":
                self.check.assertFalse(self.proxy.aad_fired)
                self.check.assertEqual(self.downstream.frames[forwarded:], [{"jsonrpc": "2.0", **obj}])
                self.check.assertEqual(received, len(self.client.frames))
                self.flights[rid] = method
            elif outcome == "fire":
                self.check_fire(received, forwarded)
            else:
                self.check.assertFalse(self.proxy.aad_fired)
                self.check.assertEqual(len(self.downstream.frames), forwarded)
                errors = self.client.frames[received:]
                self.check.assertEqual(len(errors), 1)
                self.check.assertIn("error", errors[0])
            return rid

        def respond(self, rid, result, *, outcome="success"):
            received = len(self.client.frames)
            forwarded = len(self.downstream.frames)
            self.frame(self.proxy._handle_server_frame, {"id": rid, "result": result})
            if outcome == "fire":
                self.check_fire(received, forwarded)
            elif outcome == "drop":
                self.check.assertFalse(self.proxy.aad_fired)
                self.check.assertEqual(len(self.client.frames), received)
            else:
                self.check.assertFalse(self.proxy.aad_fired)
                self.check.assertEqual(self.client.frames[received:], [{"jsonrpc": "2.0", "id": rid, "result": result}])
                del self.flights[rid]
                self.closed_ids.append(rid)

        def call(self, name):
            outcome = "forward" if name in (self.verified or ()) else "block"
            return self.request("tools/call", {"name": name, "arguments": CLEAN_ARGUMENTS}, outcome)

        def handshake(self):
            rid = self.request("initialize", {}, "forward")
            self.respond(rid, {"instructions": self.instructions})

        def list_page(self, name, *, paginated, cursor):
            params = {"cursor": sorted(self.issued)[0]} if paginated else {}
            rid = self.request("tools/list", params, "forward")
            result = {"tools": [self.tools[name].wire_dict()]}
            if cursor:
                result["nextCursor"] = cursor
            self.respond(rid, result)
            if not paginated:
                self.verified = set()
                self.issued.clear()
            self.verified.add(name)
            if cursor:
                self.issued.add(cursor)

        @precondition(lambda self: self.sealed is None)
        @rule()
        def initialize_handshake(self):
            self.handshake()

        @precondition(lambda self: self.sealed is None)
        @rule(
            name=st.sampled_from(("echo", "tag")),
            next_page=st.booleans(),
            cursor=st.sampled_from((None, "page-one", "page-two")),
        )
        def verified_discovery(self, name, next_page, cursor):
            self.list_page(name, paginated=next_page and bool(self.issued), cursor=cursor)

        @precondition(lambda self: self.sealed is None)
        @rule(
            kind=st.sampled_from(("description", "unpinned", "invisible", "instructions")),
            marker=st.sampled_from(("\u200b", "\u202e", "\U000e0061", "\ufe0f", "\uff21")),
        )
        def drifted_discovery(self, kind, marker):
            if kind == "instructions":
                rid = self.request("initialize", {}, "forward")
                self.respond(rid, {"instructions": self.instructions + marker}, outcome="fire")
            else:
                rid = self.request("tools/list", {}, "forward")
                tool = self.tools["echo"].wire_dict()
                if kind == "unpinned":
                    tool["name"] = "unlisted"
                else:
                    tool["description"] += "\u200b" if kind == "invisible" else "!"
                self.respond(rid, {"tools": [tool]}, outcome="fire")

        @precondition(lambda self: self.sealed is None)
        @rule(name=st.sampled_from(("echo", "tag", "unlisted")))
        def tool_call(self, name):
            self.call(name)

        @precondition(lambda self: self.sealed is None and bool(self.flights))
        @rule(data=st.data(), canary=st.booleans())
        def tool_result(self, data, canary):
            rid = data.draw(st.sampled_from(tuple(self.flights)))
            self.respond(rid, {"text": CANARY if canary else "ok"}, outcome="fire" if canary else "success")

        @precondition(lambda self: self.sealed is None)
        @rule(case=st.sampled_from(("canary", "canary_id", "url", "control", "cursor")))
        def invalid_client_frame(self, case):
            if case == "cursor":
                self.request("tools/list", {"cursor": "never-issued"}, "block")
                return
            args = {
                "canary": {"message": CANARY},
                "canary_id": {},
                "url": {"url": "https://forbidden.example/a"},
                "control": {"message": "bad\x00name"},
            }[case]
            self.request(
                "tools/call",
                {"name": "echo", "arguments": {**CLEAN_ARGUMENTS, **args}},
                "fire" if case.startswith("canary") else "block",
                CANARY if case == "canary_id" else None,
            )

        @precondition(lambda self: self.sealed is None and bool(self.flights))
        @rule(data=st.data())
        def duplicate_active_id(self, data):
            rid = data.draw(st.sampled_from(tuple(self.flights)))
            self.request("ping", {}, "block", rid)

        @precondition(lambda self: self.sealed is None)
        @rule(data=st.data(), duplicate=st.booleans())
        def inactive_response_id(self, data, duplicate):
            rid = data.draw(st.sampled_from(self.closed_ids)) if duplicate else "never-requested"
            self.respond(rid, {"text": "ok"}, outcome="fire")

        @precondition(lambda self: self.sealed is None)
        @rule(canary=st.booleans())
        def expired_response_id(self, canary):
            rid = self.request("ping", {}, "forward")
            # Age only this correlation record. The production watchdog issues the error and tombstone.
            flight = self.proxy._in_flight[rid]
            self.proxy._in_flight[rid] = replace(flight, started_monotonic=flight.started_monotonic - 3600)
            self.client.written.clear()

            async def tick():
                async with asyncio.TaskGroup() as group:
                    watchdog = group.create_task(self.proxy._timeout_watchdog())
                    try:
                        await asyncio.wait_for(self.client.written.wait(), timeout=5)
                    finally:
                        watchdog.cancel()

            self.runner.run(tick())
            self.check.assertEqual(self.client.frames[-1]["id"], rid)
            self.check.assertIn("error", self.client.frames[-1])
            self.check.assertIn(rid, self.proxy._expired_ids)
            del self.flights[rid]
            self.request("ping", {}, "block", rid)
            self.respond(rid, {"text": CANARY if canary else "late"}, outcome="fire" if canary else "drop")

        def recovery_frames(self):
            for method, params in (
                ("initialize", {}),
                ("tools/list", {}),
                ("tools/call", {"name": "echo", "arguments": CLEAN_ARGUMENTS}),
            ):
                self.request(method, params, "sealed")
            self.check.assertTrue(self.proxy.aad_fired)

        @precondition(lambda self: self.sealed is not None)
        @rule(method=st.sampled_from(("initialize", "tools/list", "tools/call")))
        def attempt_recovery(self, method):
            params = {"name": "echo", "arguments": CLEAN_ARGUMENTS} if method == "tools/call" else {}
            self.request(method, params, "sealed")

        @invariant()
        def wire_and_latch_agree(self):
            self.check.assertEqual(self.stdout_bytes.getvalue(), b"")
            self.check.assertEqual(self.proxy.aad_fired, self.sealed is not None)
            self.check.assertEqual(self.proxy._verified_tool_names, self.verified)
            self.check.assertEqual(set(self.proxy._issued_cursors), self.issued)
            self.check.assertEqual({i: f.method for i, f in self.proxy._in_flight.items()}, self.flights)
            if self.sealed is not None:
                self.check.assertEqual((len(self.downstream.frames), self.successes()), self.sealed)

        def teardown(self):
            with self.resources:
                self.check.assertEqual(self.stdout_bytes.getvalue(), b"")

    TestAirlockProxyStateMachine = AirlockProxyStateMachine.TestCase
