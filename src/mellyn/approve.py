"""
Approver CLI for the MCP gateway's local approval server.

    python -m mellyn.approve --url http://127.0.0.1:PORT list [--goal "..."]
    python -m mellyn.approve --url http://127.0.0.1:PORT approve apr_... --by you@example.com [--max-uses N]
    python -m mellyn.approve --url http://127.0.0.1:PORT reject apr_...
    python -m mellyn.approve --url http://127.0.0.1:PORT batch --by you@example.com [--approve apr_...]

The URL can also come from MELLYN_APPROVAL_URL. The approver key is read from MELLYN_APPROVER_KEY, or prompted
for without echo. The key is only ever sent to a loopback http:// URL (the gateway's approval server binds to
127.0.0.1), so a mistyped or planted URL cannot carry it off the machine.
"""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlparse

from mellyn.approvals import (
    API_KEY_HEADER,
    DEFAULT_LEASE_MAX_USES,
    DEFAULT_LEASE_TTL_SECONDS,
    MAX_LEASE_TTL_SECONDS,
    MAX_LEASE_USES,
    ApprovalRedirectError,
    build_approval_opener,
    find_unseen_targets,
)
from mellyn.core.audit_signing import load_hmac_verifier_from_options, read_checkpoint_file
from mellyn.core.audit_storage import LedgerIntegrityError
from mellyn.core.audit_verify import read_and_verify_ledger_chain_core
from mellyn.core.display import escape_invisible
from mellyn.core.strict_input import strict_json_loads

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_approval_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("The approval URL must be http://127.0.0.1:<port> (loopback only).")
    try:
        parsed = urlparse(url.strip())
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The approval URL must be http://127.0.0.1:<port> (loopback only).") from exc
    has_userinfo = parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
    if parsed.scheme != "http" or parsed.hostname not in LOOPBACK_HOSTS or has_userinfo:
        raise ValueError("The approval URL must be http://127.0.0.1:<port> (loopback only).")
    hostport = parsed.netloc.rpartition("]")[2] if "]" in parsed.netloc else parsed.netloc
    if ":" in hostport and (port is None or port <= 0):
        raise ValueError("The approval URL specifies an invalid port.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("The approval URL must not include a path, query, or fragment.")
    return f"http://{parsed.netloc}"


def _call(
    base_url: str,
    key: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(  # noqa: S310 - base_url is restricted to loopback http by validate_approval_url
        base_url + path, data=data, method=method, headers={API_KEY_HEADER: key, "Content-Type": "application/json"}
    )
    # Shared opener disables proxies and refuses every 3xx redirect so X-Mellyn-API-Key never leaves base_url.
    active_opener = opener or build_approval_opener()
    try:
        with active_opener.open(request, timeout=10) as response:
            if 300 <= response.status < 400:
                raise ApprovalRedirectError(response.status)
            # The same strict parser as the server: a duplicate key must not show the reviewer one value and
            # approve another.
            try:
                payload = strict_json_loads(response.read())
            except ValueError:
                raise SystemExit("Approval server returned malformed JSON.") from None
            if not isinstance(payload, dict):
                raise SystemExit("Approval server returned a non-object JSON response.")
            return payload
    except ApprovalRedirectError as exc:
        raise SystemExit(f"Approval server returned unexpected redirect ({exc.code}); refusing to follow.") from None
    except urllib.error.HTTPError as exc:
        with exc:
            if 300 <= exc.code < 400:
                raise SystemExit(
                    f"Approval server returned unexpected redirect ({exc.code}); refusing to follow."
                ) from None
            raw_err = exc.read()
        try:
            parsed_err = strict_json_loads(raw_err or b"{}")
        except ValueError:  # UnicodeDecodeError, JSONDecodeError and StrictJsonError
            parsed_err = None
        detail = parsed_err.get("error", exc.reason) if isinstance(parsed_err, dict) else exc.reason
        raise SystemExit(f"Approval server refused the request ({exc.code}): {detail}") from None
    except (urllib.error.URLError, OSError):
        raise SystemExit("Approval server is not reachable.") from None


PR_SET_DUMPABLE = 4


def _make_undumpable() -> bool:
    """
    On Linux, mark this process non-dumpable before reading the approver key. In the container deployment the
    CLI runs (via `docker exec`) in the same container and as the same user as the MCP servers the gateway
    launched; non-dumpable stops them reading this process's memory or /proc/<pid>/environ. Returns True when
    applied. Elsewhere it is a no-op.
    """
    if not sys.platform.startswith("linux"):
        return False
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        status: int = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        return status == 0
    except (OSError, AttributeError):
        return False


def terminal_safe(value: Any) -> str:
    r"""
    Render `value` for the approver's terminal with control, format, and line/paragraph-separator characters
    escaped (as `\x1b`, `\u202e`), so text that came from the agent or a tool cannot move the cursor, recolour,
    erase, or reorder what the approver reads.
    """
    return escape_invisible(value)


def _effective_goal(item: dict[str, Any], goal: str) -> str:
    """Return explicit `--goal` if non-empty, else the item's `user_goal` if present."""
    if goal.strip():
        return goal
    item_goal = item.get("user_goal")
    if isinstance(item_goal, str) and item_goal.strip():
        return item_goal.strip()
    return ""


def _omitted_count(item: dict[str, Any], field: str) -> int:
    count = item.get(field)
    return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0


def format_pending_item(item: dict[str, Any], *, index: int | None = None, goal: str = "") -> list[str]:
    """Render a held tool call with risk, taint provenance, sensitive targets, lease options, and digest."""
    safe = terminal_safe
    risk = safe(str(item.get("risk_tier") or "medium").upper())
    tainted = bool(item.get("tainted", False))
    base_badge = f"[risk={risk} | TAINTED]" if tainted else f"[risk={risk}]"
    raw_level = item.get("taint_level")
    if isinstance(raw_level, str) and raw_level:
        taint_label = safe(raw_level.upper())
        badge = f"{base_badge} [taint={taint_label}]"
    else:
        badge = base_badge
    prefix = f"[{index}] " if index is not None else ""
    lines = [
        f"{prefix}{safe(item['approval_id'])}  {safe(item.get('mcp_server'))}/{safe(item['tool_name'])}  "
        f"{badge}  (session {safe(item['session_id'])})"
    ]
    item_goal = item.get("user_goal")
    if isinstance(item_goal, str) and item_goal.strip():
        lines.append(f"    goal: {safe(item_goal.strip())}")
    history = item.get("session_context")
    if isinstance(history, list) and history:
        older = _omitted_count(item, "session_context_omitted")
        lines.append(f"    earlier in session ({older} older not shown):" if older else "    earlier in session:")
        # One numbered line per call: agent-written text in one entry must not read as a second entry.
        lines.extend(f"      {number}. {safe(entry)}" for number, entry in enumerate(history, start=1))
    taint_sources = item.get("taint_sources") or []
    if taint_sources:
        lines.append(f"    tainted by: {', '.join(safe(src) for src in taint_sources)}")
    sensitive_targets = item.get("sensitive_targets") or []
    eff_goal = _effective_goal(item, goal)
    if sensitive_targets:
        lines.append(f"    sensitive targets: {', '.join(safe(t) for t in sensitive_targets)}")
        if eff_goal:
            unseen = find_unseen_targets(eff_goal, [str(t) for t in sensitive_targets])
            if unseen:
                lines.append(f"    [! UNSEEN IN GOAL] {', '.join(safe(t) for t in unseen)}")
        omitted = _omitted_count(item, "sensitive_targets_omitted")
        if omitted:
            lines.append(f"    [! {omitted} MORE TARGETS NOT LISTED] check the arguments below")
    sha = safe(item.get("arguments_sha256") or "")
    if sha:
        lines.append(f"    sha256: {sha[:16]}")
    # ensure_ascii escapes every control and non-ASCII character, so this line needs no further escaping.
    lines.append(f"    arguments: {json.dumps(item['arguments'], sort_keys=True)}")
    for offer in item.get("lease_options") or ():
        if not isinstance(offer, dict):
            continue
        lid = safe(offer.get("lease_option_id", ""))
        globs = ", ".join(safe(g) for g in offer.get("path_globs") or ())
        d_uses = safe(offer.get("default_max_uses", DEFAULT_LEASE_MAX_USES))
        d_ttl = safe(offer.get("default_ttl_seconds", DEFAULT_LEASE_TTL_SECONDS))
        max_lvl = safe(str(offer.get("max_taint_level", "workspace")).upper())
        lines.append(
            f"    lease [{lid}]: globs=[{globs}] (max_taint={max_lvl}, default={d_uses} uses/{d_ttl}s; "
            "stops if EXTERNAL content enters session)"
        )
    for reason in item.get("reasons", ()):
        lines.append(f"    - {safe(reason)}")
    return lines


_RISKY_APPROVE_WORD = "approve"


def approval_warnings(item: dict[str, Any], *, goal: str = "") -> list[str]:
    """
    Return reasons a held call needs a deliberate typed confirmation instead of a single keystroke.

    An EXTERNAL-tainted session may be steered by injected content, and a target the user never mentioned is the
    classic exfiltration shape; both are where a run of harmless prompts trains an approver to click through.
    """
    warnings: list[str] = []
    if str(item.get("taint_level") or "").strip().lower() == "external":
        warnings.append("This session has read EXTERNAL content; the call may be steered by injected instructions.")
    eff_goal = _effective_goal(item, goal)
    if eff_goal:
        targets = [str(t) for t in item.get("sensitive_targets") or ()]
        unseen = find_unseen_targets(eff_goal, targets)
        if unseen:
            warnings.append(f"Targets not in your goal: {', '.join(terminal_safe(t) for t in unseen)}")
    omitted = _omitted_count(item, "sensitive_targets_omitted")
    if omitted:
        warnings.append(f"{omitted} more sensitive target(s) are not listed; check the arguments.")
    return warnings


def run_watch_loop(
    *,
    actor: str,
    fetch_fn: Callable[[], list[dict[str, Any]]],
    decide_fn: Callable[[str, str, dict[str, Any]], dict[str, Any] | None],
    goal: str = "",
    session_filter: str | None = None,
    poll_seconds: float = 1.0,
    max_uses: int = 1,
    ttl_seconds: int = 900,
    lease_uses: int = DEFAULT_LEASE_MAX_USES,
    lease_ttl: int = DEFAULT_LEASE_TTL_SECONDS,
    input_fn: Callable[[str], str] = input,
    sleep_fn: Callable[[float], None] = time.sleep,
    out_stream: TextIO | None = None,
    max_polls: int | None = None,
) -> int:
    """Interactively watch pending approvals with single-keystroke approve, bounded lease, reject, and skip."""
    out = sys.stdout if out_stream is None else out_stream
    skipped_ids: set[str] = set()
    polls = 0
    announced_waiting = False

    while max_polls is None or polls < max_polls:
        polls += 1
        pending = fetch_fn()
        visible = [
            item
            for item in pending
            if item.get("approval_id") not in skipped_ids
            and (session_filter is None or item.get("session_id") == session_filter)
        ]
        if not visible:
            if not announced_waiting:
                print("Waiting for pending approvals (Ctrl+C or [q] to quit)...", file=out, flush=True)
                announced_waiting = True
            if max_polls is not None and polls >= max_polls:
                break
            sleep_fn(poll_seconds)
            continue

        announced_waiting = False
        item = visible[0]
        aid = str(item["approval_id"])
        sha = str(item.get("arguments_sha256") or "")
        lease_options = [opt for opt in (item.get("lease_options") or ()) if isinstance(opt, dict)]

        print("", file=out)
        for line in format_pending_item(item, goal=goal):
            print(line, file=out)
        prompt = (
            "[a]pprove once, [l]ease, [r]eject, [s]kip, [q]uit > "
            if lease_options
            else "[a]pprove once, [r]eject, [s]kip, [q]uit > "
        )
        try:
            choice = input_fn(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nWatcher stopped.", file=out, flush=True)
            return 0

        if choice in ("q", "quit"):
            print("Watcher stopped.", file=out, flush=True)
            return 0
        if choice in ("s", "skip"):
            skipped_ids.add(aid)
            print(f"Skipped {aid} for this watcher session.", file=out, flush=True)
            continue
        if choice in ("r", "reject"):
            if decide_fn(aid, "reject", {"rejected_by": actor}) is not None:
                print(f"Rejected {aid}.", file=out, flush=True)
            continue
        if choice in ("a", "approve"):
            warnings = approval_warnings(item, goal=goal)
            if warnings:
                for warning in warnings:
                    print(f"  ! {warning}", file=out, flush=True)
                try:
                    typed = input_fn(
                        f"Type '{_RISKY_APPROVE_WORD}' to approve this call anyway (anything else cancels) > "
                    )
                except (EOFError, KeyboardInterrupt):
                    print("\nWatcher stopped.", file=out, flush=True)
                    return 0
                if typed.strip().lower() != _RISKY_APPROVE_WORD:
                    print("Approval cancelled; call remains pending.", file=out, flush=True)
                    continue
            payload: dict[str, Any] = {
                "approved_by": actor,
                "ttl_seconds": ttl_seconds,
                "max_uses": max_uses,
            }
            if sha:
                payload["arguments_sha256"] = sha
            res = decide_fn(aid, "approve", payload)
            if res is not None:
                print(
                    f"Approved {aid}: grant {res.get('grant_id')}, expires {res.get('expires_at')}.",
                    file=out,
                    flush=True,
                )
            continue
        if choice in ("l", "lease"):
            if not lease_options:
                print(
                    "No scoped lease option available for this call (exact-call approval only).", file=out, flush=True
                )
                continue
            offer = lease_options[0]
            globs = [terminal_safe(g) for g in offer.get("path_globs") or ()]
            print(
                f"Scoped lease preview: globs={globs}, max_uses={lease_uses}, ttl={lease_ttl}s, "
                f"max_taint=WORKSPACE (stops automatically on EXTERNAL taint), sha256={sha[:12]}",
                file=out,
                flush=True,
            )
            try:
                confirm = input_fn("Confirm bounded lease? [y/N] > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\nWatcher stopped.", file=out, flush=True)
                return 0
            if confirm not in ("y", "yes"):
                print("Lease cancelled; call remains pending.", file=out, flush=True)
                continue
            res = decide_fn(
                aid,
                "approve",
                {
                    "approved_by": actor,
                    "lease_option_id": str(offer["lease_option_id"]),
                    "arguments_sha256": sha,
                    "ttl_seconds": lease_ttl,
                    "max_uses": lease_uses,
                },
            )
            if res is not None:
                print(
                    f"Issued scoped lease {res.get('grant_id')} for {res.get('scope_path_globs')} "
                    f"(max_uses={res.get('max_uses')}, expires={res.get('expires_at')}).",
                    file=out,
                    flush=True,
                )
            continue

        print(f"Unknown option {choice!r}; choose a, r, s, q" + (", or l." if lease_options else "."), file=out)
    return 0


def compute_approval_stats(
    audit_path: Path,
    *,
    checkpoint_path: Path | None = None,
    hmac_key_file: Path | None = None,
) -> dict[str, Any]:
    """Verify an audit ledger fail-closed and summarize held calls and approval/lease decisions."""
    verifier = load_hmac_verifier_from_options(key_file=hmac_key_file) if hmac_key_file is not None else None
    checkpoint = read_checkpoint_file(checkpoint_path) if checkpoint_path is not None else None
    res, raw_bytes = read_and_verify_ledger_chain_core(
        audit_path,
        verifier=verifier,
        checkpoint=checkpoint,
        allow_unverified_signatures=False,
    )
    if not res.valid or raw_bytes is None:
        raise LedgerIntegrityError(res.reason or "Audit ledger integrity check failed.")

    banner = "EMPTY" if res.entry_count == 0 else ("VALID" if res.end_proven else "VALID PREFIX, END UNPROVEN")
    totals = {
        "require_approval": 0,
        "approval_granted": 0,
        "lease_granted": 0,
        "approval_rejected": 0,
    }
    by_tool: dict[str, dict[str, int]] = {}
    by_taint: dict[str, int] = {"tainted": 0, "clean": 0}
    by_risk: dict[str, int] = {}

    for line in raw_bytes.split(b"\n"):
        if not line:
            continue
        parse_bytes = line[:-1] if line.endswith(b"\r") else line
        parsed = strict_json_loads(parse_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            continue
        payload = (
            parsed.get("event")
            if parsed.get("schema_version") == 2 and isinstance(parsed.get("event"), dict)
            else parsed
        )
        if not isinstance(payload, dict):
            continue
        decision = payload.get("decision")
        if decision not in totals:
            continue
        totals[str(decision)] += 1
        tool = str(payload.get("tool_name") or "<unknown>")
        srv = payload.get("mcp_server")
        full_tool = f"{srv}/{tool}" if isinstance(srv, str) and srv else tool
        bucket = by_tool.setdefault(full_tool, {k: 0 for k in totals})
        bucket[str(decision)] += 1

        if decision in ("require_approval", "lease_granted", "approval_granted"):
            taint_key = "tainted" if bool(payload.get("tainted", False)) else "clean"
            by_taint[taint_key] += 1
            risk_key = str(payload.get("risk_tier") or "unknown").lower()
            by_risk[risk_key] = by_risk.get(risk_key, 0) + 1

    return {
        "verification": {
            "valid": True,
            "banner_status": banner,
            "entry_count": res.entry_count,
            "segment_count": res.segment_count,
            "end_proven": res.end_proven,
            "end_proof": res.end_proof,
            "signed": res.signed,
            "signature_verified": res.signature_verified,
            "sealed": res.sealed,
        },
        "totals": totals,
        "by_tool": {k: by_tool[k] for k in sorted(by_tool)},
        "by_taint": by_taint,
        "by_risk": {k: by_risk[k] for k in sorted(by_risk)},
    }


def parse_index_selection(raw: str, *, max_index: int, remaining: set[int] | None = None) -> set[int]:
    """Parse 1-based comma/space-separated indices (or 'rest' when given); blank returns empty set."""
    text = raw.strip()
    if not text:
        return set()
    tokens = [tok for part in text.split(",") for tok in part.split()]
    chosen: set[int] = set()
    for tok in tokens:
        if tok.lower() == "rest":
            if remaining is None:
                raise ValueError("'rest' is only allowed when selecting remaining items.")
            chosen.update(remaining)
            continue
        if not tok.isdigit():
            raise ValueError(f"Invalid index '{tok}'; enter integers in 1..{max_index}.")
        idx = int(tok)
        if not 1 <= idx <= max_index:
            raise ValueError(f"Index {idx} out of range (expected 1..{max_index}).")
        chosen.add(idx)
    return chosen


def _submit_batch_decisions(
    base_url: str,
    key: str,
    decisions: list[dict[str, Any]],
    *,
    approved_by: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"decisions": decisions}
    if approved_by is not None and approved_by.strip():
        payload["approved_by"] = approved_by.strip()
    result = _call(base_url, key, "POST", "/v1/pending/batch", payload)
    res_list = result.get("results", [])
    approved_n = sum(1 for r in res_list if r.get("action") == "approve")
    rejected_n = sum(1 for r in res_list if r.get("action") == "reject")
    print(f"Batch {result.get('batch_id')} committed: {approved_n} approved, {rejected_n} rejected.")
    for entry in res_list:
        if entry.get("action") == "approve":
            print(f"  APPROVED {entry['approval_id']}: grant {entry['grant_id']}, expires {entry['expires_at']}")
        else:
            print(f"  REJECTED {entry['approval_id']}")
    return result


def _run_batch_command(base_url: str, key: str, args: argparse.Namespace) -> int:
    pending = _call(base_url, key, "GET", "/v1/pending")["pending"]
    explicit_approve: list[str] = list(args.approve or ())
    explicit_reject: list[str] = list(args.reject or ())

    if explicit_approve or explicit_reject:
        overlap = set(explicit_approve) & set(explicit_reject)
        if overlap:
            print(f"Cannot both approve and reject IDs: {sorted(overlap)}.", file=sys.stderr)
            return 2
        by_id = {item["approval_id"]: item for item in pending}
        for aid in (*explicit_approve, *explicit_reject):
            if aid not in by_id:
                print(f"Approval ID '{aid}' is not currently pending.", file=sys.stderr)
                return 2
        actor = args.by.strip() if isinstance(args.by, str) else ""
        if explicit_approve and not actor:
            print("--by is required when approving pending calls.", file=sys.stderr)
            return 2
        decisions: list[dict[str, Any]] = [
            {
                "approval_id": aid,
                "action": "approve",
                "arguments_sha256": by_id[aid]["arguments_sha256"],
                "ttl_seconds": args.ttl,
                "max_uses": args.max_uses,
            }
            for aid in explicit_approve
        ]
        decisions.extend({"approval_id": aid, "action": "reject"} for aid in explicit_reject)
        _submit_batch_decisions(base_url, key, decisions, approved_by=actor or None)
        return 0

    shown = [item for item in pending if item.get("session_id") == args.session] if args.session else pending
    if not shown:
        print("No calls are waiting for approval.")
        return 0

    for idx, item in enumerate(shown, start=1):
        for line in format_pending_item(item, index=idx, goal=args.goal):
            print(line)

    try:
        approve_idxs = parse_index_selection(
            input("Approve indices (comma/space-separated, or blank for none): "),
            max_index=len(shown),
        )
        remaining = set(range(1, len(shown) + 1)) - approve_idxs
        reject_idxs: set[int] = set()
        if remaining:
            reject_idxs = parse_index_selection(
                input("Reject indices (comma/space-separated, 'rest', or blank for none): "),
                max_index=len(shown),
                remaining=remaining,
            )
    except (EOFError, ValueError) as exc:
        print(f"Batch cancelled: {exc}", file=sys.stderr)
        return 2

    if approve_idxs & reject_idxs:
        print("Batch cancelled: cannot both approve and reject the same index.", file=sys.stderr)
        return 2
    if not approve_idxs and not reject_idxs:
        print("No decisions submitted; pending queue unchanged.")
        return 0

    actor = args.by.strip() if isinstance(args.by, str) else ""
    if approve_idxs and not actor:
        try:
            actor = input("Approved by: ").strip()
        except EOFError:
            actor = ""
        if not actor:
            print("--by is required when approving calls; batch cancelled.", file=sys.stderr)
            return 2

    decisions = []
    for idx in sorted(approve_idxs):
        item = shown[idx - 1]
        decisions.append(
            {
                "approval_id": item["approval_id"],
                "action": "approve",
                "arguments_sha256": item["arguments_sha256"],
                "ttl_seconds": args.ttl,
                "max_uses": args.max_uses,
            }
        )
    for idx in sorted(reject_idxs):
        item = shown[idx - 1]
        decisions.append({"approval_id": item["approval_id"], "action": "reject"})
    _submit_batch_decisions(base_url, key, decisions, approved_by=actor or None)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Approve or reject tool calls held by the Mellyn MCP gateway.")
    parser.add_argument("--url", default=os.environ.get("MELLYN_APPROVAL_URL", ""), help="Approval server URL")
    parser.add_argument(
        "--key-stdin",
        action="store_true",
        help="Read the approver key as one line from stdin instead of MELLYN_APPROVER_KEY or a TTY prompt",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    list_p = sub.add_parser("list", help="Show calls waiting for approval")
    list_p.add_argument("--goal", default="", help="Optional original user goal to flag unseen target arguments")

    approve = sub.add_parser("approve", help="Approve one exact call or a server-derived scoped lease")
    approve.add_argument("approval_id")
    approve.add_argument("--by", required=True, help="Who is approving (recorded in the audit log)")
    approve.add_argument("--max-uses", type=int, default=None)
    approve.add_argument("--ttl", type=int, default=None, help="Seconds the approval stays valid")
    approve.add_argument("--lease", default=None, metavar="LEASE_ID", help="Issue server-offered lease option ID")
    approve.add_argument("--sha256", default=None, help="Expected arguments_sha256 hex digest (required for --lease)")

    reject = sub.add_parser("reject", help="Discard a pending call")
    reject.add_argument("approval_id")

    batch = sub.add_parser("batch", help="Atomically approve/reject multiple pending calls in one request")
    batch.add_argument("--by", default=None, help="Who is approving (required if any call is approved)")
    batch.add_argument("--approve", nargs="+", default=[], help="Explicit apr_* IDs to approve")
    batch.add_argument("--reject", nargs="+", default=[], help="Explicit apr_* IDs to reject")
    batch.add_argument("--session", default=None, help="Filter interactive view to one session ID")
    batch.add_argument("--goal", default="", help="Optional original user goal to flag unseen target arguments")
    batch.add_argument("--max-uses", type=int, default=1)
    batch.add_argument("--ttl", type=int, default=900, help="Seconds each grant stays valid")

    watch = sub.add_parser("watch", help="Interactively watch and decide held calls from a terminal")
    watch.add_argument("--by", required=True, help="Who is approving (recorded in the audit log)")
    watch.add_argument("--goal", default="", help="Optional original user goal to flag unseen target arguments")
    watch.add_argument("--session", default=None, help="Filter interactive view to one session ID")
    watch.add_argument("--poll", type=float, default=1.0, help="Poll interval in seconds (minimum 0.05)")
    watch.add_argument("--max-uses", type=int, default=1)
    watch.add_argument("--ttl", type=int, default=900, help="Seconds exact-call grants stay valid")
    watch.add_argument("--lease-uses", type=int, default=DEFAULT_LEASE_MAX_USES, help="Max uses per scoped lease")
    watch.add_argument(
        "--lease-ttl",
        type=int,
        default=DEFAULT_LEASE_TTL_SECONDS,
        help=f"Seconds scoped leases stay valid (max {MAX_LEASE_TTL_SECONDS})",
    )

    stats = sub.add_parser("stats", help="Verify an audit ledger offline and summarize held-call counts")
    stats.add_argument("--audit-log", type=Path, required=True, help="Path to audit JSONL ledger")
    stats.add_argument("--checkpoint", type=Path, default=None, help="Optional checkpoint JSON file")
    stats.add_argument("--hmac-key-file", type=Path, default=None, help="Optional HMAC verification key file")
    stats.add_argument("--json", action="store_true", help="Emit machine-readable JSON stats")

    args = parser.parse_args(argv)

    if args.command == "stats":
        try:
            report = compute_approval_stats(
                args.audit_log,
                checkpoint_path=args.checkpoint,
                hmac_key_file=args.hmac_key_file,
            )
        except (LedgerIntegrityError, OSError, ValueError) as exc:
            print(f"mellyn approve stats failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            ver = report["verification"]
            tot = report["totals"]
            print(f"Ledger: {ver['banner_status']} ({ver['entry_count']} entries, {ver['segment_count']} segment(s))")
            print(
                f"Approvals: held={tot['require_approval']}, approved={tot['approval_granted']}, "
                f"leases={tot['lease_granted']}, rejected={tot['approval_rejected']}"
            )
            print(f"Taint: tainted={report['by_taint']['tainted']}, clean={report['by_taint']['clean']}")
            if report["by_tool"]:
                print("By tool:")
                for tool_key, counts in report["by_tool"].items():
                    print(
                        f"  - {terminal_safe(tool_key)}: held={counts['require_approval']}, "
                        f"approved={counts['approval_granted']}, leases={counts['lease_granted']}, "
                        f"rejected={counts['approval_rejected']}"
                    )
        return 0

    try:
        base_url = validate_approval_url(args.url)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    _make_undumpable()
    if args.key_stdin:
        key = sys.stdin.readline().rstrip("\r\n")
    else:
        key = os.environ.get("MELLYN_APPROVER_KEY") or getpass.getpass("Approver key: ")

    if args.command == "list":
        pending = _call(base_url, key, "GET", "/v1/pending")["pending"]
        if not pending:
            print("No calls are waiting for approval.")
        sessions: dict[str, list[dict[str, Any]]] = {}
        for item in pending:
            sessions.setdefault(str(item.get("session_id")), []).append(item)
        for session_items in sessions.values():
            for item in session_items:
                for line in format_pending_item(item, goal=args.goal):
                    print(line)
    elif args.command == "approve":
        if args.lease is not None:
            if not args.sha256:
                print("--sha256 is required when issuing a --lease.", file=sys.stderr)
                return 2
            eff_uses = DEFAULT_LEASE_MAX_USES if args.max_uses is None else args.max_uses
            eff_ttl = DEFAULT_LEASE_TTL_SECONDS if args.ttl is None else args.ttl
            if not 0 < eff_uses <= MAX_LEASE_USES or not 0 < eff_ttl <= MAX_LEASE_TTL_SECONDS:
                print(
                    f"Lease bounds must satisfy 1 <= max_uses <= {MAX_LEASE_USES} "
                    f"and 1 <= ttl <= {MAX_LEASE_TTL_SECONDS}.",
                    file=sys.stderr,
                )
                return 2
            body: dict[str, Any] = {
                "approved_by": args.by,
                "lease_option_id": args.lease,
                "arguments_sha256": args.sha256,
                "max_uses": eff_uses,
                "ttl_seconds": eff_ttl,
            }
            result = _call(base_url, key, "POST", f"/v1/pending/{args.approval_id}/approve", body)
            print(
                f"Issued scoped lease for {args.approval_id}: grant {result['grant_id']}, "
                f"globs={result.get('scope_path_globs')}, expires {result['expires_at']}."
            )
        else:
            eff_uses = 1 if args.max_uses is None else args.max_uses
            eff_ttl = 900 if args.ttl is None else args.ttl
            body = {"approved_by": args.by, "max_uses": eff_uses, "ttl_seconds": eff_ttl}
            if args.sha256 is not None:
                body["arguments_sha256"] = args.sha256
            result = _call(base_url, key, "POST", f"/v1/pending/{args.approval_id}/approve", body)
            print(f"Approved {args.approval_id}: grant {result['grant_id']}, expires {result['expires_at']}.")
    elif args.command == "batch":
        return _run_batch_command(base_url, key, args)
    elif args.command == "watch":
        if not math.isfinite(args.poll) or args.poll < 0.05:
            print("--poll must be a finite number >= 0.05 seconds.", file=sys.stderr)
            return 2
        if not args.by.strip():
            print("--by must be a non-empty approver identity.", file=sys.stderr)
            return 2
        if not 0 < args.lease_uses <= MAX_LEASE_USES or not 0 < args.lease_ttl <= MAX_LEASE_TTL_SECONDS:
            print(
                f"Lease bounds must satisfy 1 <= lease_uses <= {MAX_LEASE_USES} "
                f"and 1 <= lease_ttl <= {MAX_LEASE_TTL_SECONDS}.",
                file=sys.stderr,
            )
            return 2

        def _watch_decide(aid: str, action: str, payload: dict[str, Any]) -> dict[str, Any] | None:
            try:
                return _call(base_url, key, "POST", f"/v1/pending/{aid}/{action}", payload)
            except SystemExit as exc:
                print(str(exc), file=sys.stderr, flush=True)
                return None

        return run_watch_loop(
            actor=args.by.strip(),
            fetch_fn=lambda: list(_call(base_url, key, "GET", "/v1/pending")["pending"]),
            decide_fn=_watch_decide,
            goal=args.goal,
            session_filter=args.session,
            poll_seconds=args.poll,
            max_uses=args.max_uses,
            ttl_seconds=args.ttl,
            lease_uses=args.lease_uses,
            lease_ttl=args.lease_ttl,
        )
    else:
        _call(base_url, key, "POST", f"/v1/pending/{args.approval_id}/reject", {})
        print(f"Rejected {args.approval_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
