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
import os
import sys
import unicodedata
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from mellyn.approvals import API_KEY_HEADER, ApprovalRedirectError, build_approval_opener, find_unseen_targets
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
    out: list[str] = []
    for ch in str(value):
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            code = ord(ch)
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def format_pending_item(item: dict[str, Any], *, index: int | None = None, goal: str = "") -> list[str]:
    """Render a held tool call with risk, taint provenance, sensitive targets, and digest."""
    safe = terminal_safe
    risk = safe(str(item.get("risk_tier") or "medium").upper())
    tainted = bool(item.get("tainted", False))
    badge = f"[risk={risk} | TAINTED]" if tainted else f"[risk={risk}]"
    prefix = f"[{index}] " if index is not None else ""
    lines = [
        f"{prefix}{safe(item['approval_id'])}  {safe(item.get('mcp_server'))}/{safe(item['tool_name'])}  "
        f"{badge}  (session {safe(item['session_id'])})"
    ]
    taint_sources = item.get("taint_sources") or []
    if taint_sources:
        lines.append(f"    tainted by: {', '.join(safe(src) for src in taint_sources)}")
    sensitive_targets = item.get("sensitive_targets") or []
    if sensitive_targets:
        lines.append(f"    sensitive targets: {', '.join(safe(t) for t in sensitive_targets)}")
        if goal:
            unseen = find_unseen_targets(goal, [str(t) for t in sensitive_targets])
            if unseen:
                lines.append(f"    [! UNSEEN IN GOAL] {', '.join(safe(t) for t in unseen)}")
    sha = safe(item.get("arguments_sha256") or "")
    if sha:
        lines.append(f"    sha256: {sha[:16]}")
    # ensure_ascii escapes every control and non-ASCII character, so this line needs no further escaping.
    lines.append(f"    arguments: {json.dumps(item['arguments'], sort_keys=True)}")
    for reason in item.get("reasons", ()):
        lines.append(f"    - {safe(reason)}")
    return lines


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

    approve = sub.add_parser("approve", help="Approve one exact call")
    approve.add_argument("approval_id")
    approve.add_argument("--by", required=True, help="Who is approving (recorded in the audit log)")
    approve.add_argument("--max-uses", type=int, default=1)
    approve.add_argument("--ttl", type=int, default=900, help="Seconds the approval stays valid")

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

    args = parser.parse_args(argv)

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
        for item in pending:
            for line in format_pending_item(item, goal=args.goal):
                print(line)
    elif args.command == "approve":
        body = {"approved_by": args.by, "max_uses": args.max_uses, "ttl_seconds": args.ttl}
        result = _call(base_url, key, "POST", f"/v1/pending/{args.approval_id}/approve", body)
        print(f"Approved {args.approval_id}: grant {result['grant_id']}, expires {result['expires_at']}.")
    elif args.command == "batch":
        return _run_batch_command(base_url, key, args)
    else:
        _call(base_url, key, "POST", f"/v1/pending/{args.approval_id}/reject", {})
        print(f"Rejected {args.approval_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
