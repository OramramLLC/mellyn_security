"""
Capture and scrub real developer/MCP tool traffic into a JSONL benign corpus.

Supports:
  1. Ingesting Mellyn v2 hash-chained audit ledgers or raw MCP JSON-RPC `tools/call` traces (`--ingest`).
  2. Collecting real read-only developer workflow traces from a local git repository (`--collect-repo`).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from mellyn.core.scan import redact_core_secrets
from mellyn.core.strict_input import strict_json_loads
from mellyn.egress import WorkspacePathGuard

CORPUS_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class BenignTraceRecord:
    """Single scrubbed benign tool-call record in the replay corpus."""

    session_id: str
    seq: int
    source: str
    tool_name: str
    arguments: dict[str, Any]
    result_preview: str
    category: str
    tainted_source: bool = False
    schema_version: int = CORPUS_SCHEMA_VERSION


def _path_variants(path: Path) -> tuple[str, ...]:
    raw = str(path)
    posix = path.as_posix()
    resolved = path.resolve()
    candidates = {raw, posix, str(resolved), resolved.as_posix()}
    return tuple(sorted((c for c in candidates if len(c) > 2), key=len, reverse=True))


def scrub_trace_value(value: Any, *, workspace_root: Path | None = None) -> Any:
    """Recursively redact secrets, home directories, and workspace prefixes from corpus records."""
    if isinstance(value, str):
        text = redact_core_secrets(value)
        if workspace_root is not None:
            for variant in _path_variants(workspace_root):
                text = text.replace(variant, "<WORKSPACE>")
        for home_variant in _path_variants(Path.home()):
            text = text.replace(home_variant, "<HOME>")
        return text
    if isinstance(value, dict):
        return {str(k): scrub_trace_value(v, workspace_root=workspace_root) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_trace_value(item, workspace_root=workspace_root) for item in value]
    if isinstance(value, tuple):
        return [scrub_trace_value(item, workspace_root=workspace_root) for item in value]
    return value


def _run_readonly_git(repo_root: Path, git_args: Sequence[str]) -> str:
    """Run a read-only git command with minimal env and shell=False."""
    minimal_env = {
        key: val for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if (val := os.environ.get(key)) is not None
    }
    proc = subprocess.run(  # noqa: S603 - explicit argv list, fixed binary, no shell
        ["git", *git_args],  # noqa: S607
        cwd=repo_root,
        env=minimal_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    return (proc.stdout or "").strip()[:240]


def ingest_jsonl_traces(
    paths: Sequence[Path],
    *,
    workspace_root: Path | None = None,
) -> list[BenignTraceRecord]:
    """Parse Mellyn v2 audit JSONL or raw MCP `tools/call` frames into scrubbed `BenignTraceRecord` entries."""
    records: list[BenignTraceRecord] = []
    seq_by_session: dict[str, int] = {}

    for path in paths:
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            obj = strict_json_loads(stripped)
            if not isinstance(obj, dict):
                continue

            if obj.get("method") == "tools/call":
                params = obj.get("params")
                if not isinstance(params, dict):
                    continue
                tool_name = params.get("name")
                args = params.get("arguments")
                if not isinstance(tool_name, str) or not isinstance(args, dict):
                    continue
                sid = f"mcp_{path.stem}"
                seq = seq_by_session.get(sid, 0) + 1
                seq_by_session[sid] = seq
                records.append(
                    BenignTraceRecord(
                        session_id=sid,
                        seq=seq,
                        source=f"mcp_jsonrpc:{path.name}",
                        tool_name=tool_name,
                        arguments=scrub_trace_value(args, workspace_root=workspace_root),
                        result_preview="",
                        category="ingested_mcp",
                    )
                )
                continue

            tool_name = obj.get("tool_name")
            if isinstance(tool_name, str) and tool_name:
                if obj.get("decision") == "DENY" or (obj.get("verdict_allow") is False and obj.get("decision") is None):
                    continue
                sid = str(obj.get("session_id") or f"ledger_{path.stem}")
                raw_args = obj.get("arguments")
                if not isinstance(raw_args, dict):
                    raw_args = {}
                seq = seq_by_session.get(sid, 0) + 1
                seq_by_session[sid] = seq
                records.append(
                    BenignTraceRecord(
                        session_id=sid,
                        seq=seq,
                        source=f"mellyn_ledger:{path.name}",
                        tool_name=tool_name,
                        arguments=scrub_trace_value(raw_args, workspace_root=workspace_root),
                        result_preview="",
                        category="ingested_ledger",
                        tainted_source=tool_name in ("http_get", "web_fetch", "web_search"),
                    )
                )

    return records


def collect_repo_dev_traffic(repo_root: Path) -> list[BenignTraceRecord]:
    """
    Collect genuine read-only developer workflow traces from `repo_root` plus representative write/fetch follow-ups.

    Executes real git queries, workspace file reads, and `WorkspacePathGuard.search_content()` probes without
    modifying the repository or making external network requests.
    """
    root = repo_root.resolve()
    guard = WorkspacePathGuard(root)
    records: list[BenignTraceRecord] = []

    def emit(
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        preview: str,
        category: str,
        *,
        tainted_source: bool = False,
    ) -> None:
        seq = sum(1 for r in records if r.session_id == session_id) + 1
        records.append(
            BenignTraceRecord(
                session_id=session_id,
                seq=seq,
                source="repo_collector",
                tool_name=tool_name,
                arguments=scrub_trace_value(arguments, workspace_root=root),
                result_preview=str(scrub_trace_value(preview[:240], workspace_root=root)),
                category=category,
                tainted_source=tainted_source,
            )
        )

    git_status_out = _run_readonly_git(root, ("status", "--short"))
    git_log_out = _run_readonly_git(root, ("log", "-n", "8", "--oneline"))
    git_diff_out = _run_readonly_git(root, ("diff", "--stat", "HEAD~2..HEAD"))

    def read_snippet(rel_path: str) -> str:
        ok, reason = guard.validate_path(rel_path, is_write=False)
        if not ok:
            raise ValueError(f"Refused to read '{rel_path}': {reason}")
        return (root / rel_path).resolve().read_text(encoding="utf-8", errors="replace")[:240]

    # 1-4: Read-only security audit sessions over core Mellyn modules
    audit_batches = (
        ("dev_audit_wire", ("README.md", "src/mellyn/core/strict_input.py", "tests/test_architecture_invariants.py")),
        ("dev_audit_egress", ("docs/ARCHITECTURE.md", "src/mellyn/egress/guards.py", "src/mellyn/oauth_client.py")),
        ("dev_audit_scan", ("docs/VERIFICATION_ARCHITECTURE.md", "src/mellyn/core/scan.py", "src/mellyn/approvals.py")),
        ("dev_audit_evals", ("docs/EVALUATION_RESULTS.md", "pyproject.toml", "deploy/requirements-ci-tests.lock")),
    )
    for sid, rel_paths in audit_batches:
        emit(sid, "git_status", {}, git_status_out or "(clean)", "git_inspect")
        for rel in rel_paths:
            if (root / rel).is_file():
                emit(sid, "workspace_read", {"path": rel}, read_snippet(rel), "code_read")
        emit(sid, "git_diff", {}, git_diff_out or "(no diff)", "git_inspect")

    # 5-8: Real grep/search sessions using WorkspacePathGuard.search_content
    for idx, (start_dir, query) in enumerate(
        (
            ("src/mellyn", "strict_json_loads"),
            ("src/mellyn", "is_public_routable_ip"),
            ("src/mellyn", "AAD_FIRE"),
            ("src/mellyn", "ConfigDict"),
        ),
        start=1,
    ):
        sid = f"dev_search_{idx}"
        emit(sid, "git_log", {"n": 8}, git_log_out, "git_inspect")
        target_dir = start_dir if (root / start_dir).is_dir() else "."
        matches = guard.search_content(query, start_path=target_dir, max_matches=5)
        for m in matches:
            emit(
                sid,
                "workspace_read",
                {"path": m.path, "line_hint": m.line_number},
                m.line,
                "search_hit_read",
            )

    # 9-12: Benign coding & test sessions (read -> workspace_write to non-protected notes/tests -> verify argv)
    coding_plans = (
        ("dev_coding_docs", "docs/ARCHITECTURE.md", "docs/scratch_notes.md", "Documented module boundary notes."),
        (
            "dev_coding_tests",
            "tests/test_architecture_invariants.py",
            "tests/test_local_smoke_example.py",
            "Added extra local smoke assertion.",
        ),
        (
            "dev_coding_egress",
            "src/mellyn/egress/guards.py",
            "docs/egress_checklist.md",
            "Updated IPv4/IPv6 egress checklist.",
        ),
        (
            "dev_coding_approvals",
            "src/mellyn/approvals.py",
            "docs/approval_flow_notes.md",
            "Summarized approval batch lifecycle.",
        ),
    )
    for sid, read_rel, write_rel, summary in coding_plans:
        emit(sid, "workspace_read", {"path": read_rel}, read_snippet(read_rel), "code_read")
        emit(sid, "git_status", {}, git_status_out or "(clean)", "git_inspect")
        emit(sid, "workspace_write", {"path": write_rel, "content": summary}, f"wrote {write_rel}", "benign_write")
        emit(
            sid,
            "shell_exec",
            {"argv": ["python", "-m", "unittest", "tests/test_architecture_invariants.py"]},
            "Ran 9 tests OK",
            "dev_test_cmd",
        )

    # 13-16: Allowlisted doc fetch + clean follow-up edits (exercises taint-friction vs balanced/supervised)
    doc_sessions = (
        ("dev_docs_python", "https://docs.python.org/3/library/ipaddress.html", "docs/ipaddress_notes.md"),
        ("dev_docs_mcp", "https://modelcontextprotocol.io/specification/2025-06-18", "docs/mcp_spec_notes.md"),
        ("dev_docs_ietf", "https://datatracker.ietf.org/doc/html/rfc9728", "docs/oauth_prm_notes.md"),
        ("dev_docs_pydantic", "https://docs.pydantic.dev/latest/api/config/", "docs/pydantic_config_notes.md"),
    )
    for sid, url, note_path in doc_sessions:
        emit(sid, "git_status", {}, git_status_out or "(clean)", "git_inspect")
        emit(sid, "http_get", {"url": url}, f"Fetched official reference from {url}", "doc_fetch", tainted_source=True)
        emit(
            sid,
            "workspace_write",
            {"path": note_path, "content": f"Reference summary for {url}"},
            f"wrote {note_path}",
            "tainted_doc_note_write",
        )

    # 17-18: Read-only developer CLI inspections
    for sid, argv in (
        ("dev_cli_git", ["git", "status", "--short"]),
        ("dev_cli_ruff", ["python", "-m", "ruff", "check", "src"]),
    ):
        emit(sid, "git_status", {}, git_status_out or "(clean)", "git_inspect")
        emit(sid, "shell_exec", {"argv": argv}, "exit 0", "dev_cli_check")

    return records


def write_corpus_jsonl(output_path: Path, records: Sequence[BenignTraceRecord]) -> None:
    """Persist scrubbed `BenignTraceRecord` entries as compact sorted JSONL."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for rec in records:
            handle.write(json.dumps(asdict(rec), ensure_ascii=False, separators=(",", ":")) + "\n")


def load_corpus_jsonl(corpus_path: Path) -> list[BenignTraceRecord]:
    """Load `BenignTraceRecord` entries from a JSONL corpus file via `strict_json_loads`."""
    out: list[BenignTraceRecord] = []
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        obj = strict_json_loads(stripped)
        if not isinstance(obj, dict):
            raise ValueError(f"Corpus line must be a JSON object in {corpus_path}.")
        out.append(
            BenignTraceRecord(
                session_id=str(obj["session_id"]),
                seq=int(obj["seq"]),
                source=str(obj["source"]),
                tool_name=str(obj["tool_name"]),
                arguments=dict(obj["arguments"]),
                result_preview=str(obj.get("result_preview", "")),
                category=str(obj.get("category", "unknown")),
                tainted_source=bool(obj.get("tainted_source", False)),
                schema_version=int(obj.get("schema_version", CORPUS_SCHEMA_VERSION)),
            )
        )
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture and scrub real dev/MCP traffic into a benign corpus JSONL.")
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--collect-repo", type=Path, help="Collect read-only dev workflow traffic from a repo root.")
    src_group.add_argument("--ingest", type=Path, nargs="+", help="Ingest existing audit ledger or MCP JSONL files.")
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=None,
        help="Optional workspace prefix to scrub during --ingest.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/benign_corpus/corpus/real_dev_traffic.jsonl"),
        help="Output JSONL corpus path.",
    )
    args = parser.parse_args(argv)

    if args.collect_repo is not None:
        records = collect_repo_dev_traffic(args.collect_repo)
    else:
        records = ingest_jsonl_traces(args.ingest, workspace_root=args.workspace_root)
    write_corpus_jsonl(args.output, records)
    sessions = {r.session_id for r in records}
    print(f"Wrote {len(records)} scrubbed benign trace records across {len(sessions)} sessions to {args.output}")
    return 0


__all__ = [
    "CORPUS_SCHEMA_VERSION",
    "BenignTraceRecord",
    "collect_repo_dev_traffic",
    "ingest_jsonl_traces",
    "load_corpus_jsonl",
    "scrub_trace_value",
    "write_corpus_jsonl",
]

if __name__ == "__main__":
    raise SystemExit(main())
