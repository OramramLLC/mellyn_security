"""IR-DRILL-2026-001 replay: approval-channel slot exhaustion, pre-patch vs post-patch.

Usage:
  python replay_slot_exhaustion.py <tree-with-src> <label> [--simulate-pre-patch] [--fast]

Prints one JSON object per observation (UTC timestamps) to stdout. Loopback only; writes nothing to the repo.
With `--simulate-pre-patch`, disables `DeadlineRequestHandler`'s total connection deadline while keeping the
per-read idle timeout and bounded connection cap (`max_connections=2`), reproducing the pre-patch vulnerability.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import secrets
import socket
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler
from pathlib import Path


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="IR-DRILL-2026-001 approval-channel slot-exhaustion replay.")
    parser.add_argument("tree", type=Path, help="Repository root containing `src/`.")
    parser.add_argument("label", help="Label recorded in each output event (e.g. `pre-patch` or `post-patch`).")
    parser.add_argument(
        "--simulate-pre-patch",
        action="store_true",
        help="Disable `DeadlineRequestHandler` total-request deadline to reproduce pre-patch slot exhaustion.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Scale deadline (2.0s) and post-connect probe offsets (0.8s / 3.5s) for fast ~4s verification.",
    )
    return parser.parse_args(argv)


def _bootstrap_mellyn(tree: Path) -> None:
    resolved = tree.resolve()
    src_str = str(resolved / "src")
    if src_str not in sys.path:
        sys.path.insert(0, src_str)


def _approver_request(port: int, key: str) -> str:
    request = (
        f"GET /v1/pending HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Mellyn-API-Key: {key}\r\nConnection: close\r\n\r\n"
    ).encode()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.sendall(request)
            reply = sock.recv(64)
    except OSError as exc:
        return f"<{type(exc).__name__}>"
    return reply.split(b"\r\n", 1)[0].decode("latin-1") if reply else "<closed without reply>"


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    tree = args.tree.resolve()
    _bootstrap_mellyn(tree)

    import mellyn
    from mellyn.approvals import ApprovalHTTPServer, PendingApprovals, _ApprovalHandler
    from mellyn.authorizer import Authorizer
    from mellyn.credentials import CredentialConfig, Role, key_digest

    t0 = time.monotonic()

    def log(event: str, **fields: object) -> None:
        record = {
            "drill": "IR-DRILL-2026-001",
            "tree": args.label,
            "utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z",
            "t_plus_s": round(time.monotonic() - t0, 2),
            "event": event,
            **fields,
        }
        print(json.dumps(record), flush=True)

    deadline_seconds = 2.0 if args.fast else 30.0
    trickle_interval = 0.4 if args.fast else 4.0
    baseline_pause = 0.25 if args.fast else 1.0
    probe_offsets = (0.8, 3.5) if args.fast else (13.0, 33.0)

    log(
        "tree_loaded",
        mellyn_module=str(Path(mellyn.__file__).relative_to(tree)),
        simulate_pre_patch=bool(args.simulate_pre_patch),
        deadline_seconds=None if args.simulate_pre_patch else deadline_seconds,
    )
    pepper, key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    creds = CredentialConfig.from_env(
        {"MELLYN_API_KEY_PEPPER": pepper, "MELLYN_APPROVER_KEY_DIGEST": key_digest(key, pepper)},
        roles=frozenset({Role.APPROVER}),
    )
    with tempfile.TemporaryDirectory() as tmp:
        server = ApprovalHTTPServer(
            PendingApprovals(Authorizer(workspace_root=Path(tmp))),
            creds,
            max_connections=2,
            request_deadline_seconds=deadline_seconds,
        )
        if args.simulate_pre_patch:

            class _PrePatchApprovalHandler(_ApprovalHandler):
                """Per-read timeout only (omits `DeadlineRequestHandler` total deadline to reproduce pre-patch bug)."""

                def setup(self) -> None:
                    BaseHTTPRequestHandler.setup(self)

                def finish(self) -> None:
                    with contextlib.suppress(OSError):
                        BaseHTTPRequestHandler.finish(self)

            server.RequestHandlerClass = _PrePatchApprovalHandler

        server.start_in_background()
        port = server.server_address[1]
        log("approval_server_started", max_connections=2)
        log("baseline_approver_request", status=_approver_request(port, key))
        time.sleep(baseline_pause)

        stop = threading.Event()
        connected = [threading.Event() for _ in range(2)]

        def trickle(n: int) -> None:
            sock = socket.create_connection(("127.0.0.1", port))
            sock.sendall(b"GET /v1/pending HTTP/1.1\r\n")
            connected[n].set()
            log("attacker_connected", client=n)
            try:
                while not stop.is_set():
                    sock.sendall(b"X-Slow: a\r\n")
                    stop.wait(trickle_interval)
                    sock.settimeout(0.05)
                    try:
                        if sock.recv(1, socket.MSG_PEEK) == b"":
                            raise ConnectionResetError("server closed the connection")
                    except TimeoutError:
                        # Server is still holding the connection open across the trickle interval.
                        pass
                    finally:
                        sock.settimeout(None)
            except (OSError, ValueError) as exc:
                log("attacker_connection_closed_by_server", client=n, error=type(exc).__name__)
                return
            finally:
                sock.close()
            log("attacker_still_holding_slot_at_end", client=n)

        threads = [threading.Thread(target=trickle, args=(n,), daemon=True) for n in range(2)]
        for thread in threads:
            thread.start()
        for ev in connected:
            ev.wait(timeout=5.0)
        t_attack = time.monotonic()

        for offset in probe_offsets:
            time.sleep(max(0.0, offset - (time.monotonic() - t_attack)))
            log("approver_request", status=_approver_request(port, key))

        stop.set()
        for thread in threads:
            thread.join(timeout=2.0)
        server.shutdown()
        server.server_close()
        log("drill_finished")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
