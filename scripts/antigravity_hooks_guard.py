#!/usr/bin/env python3
"""Deterministic Antigravity PreToolUse guardrail for Mellyn Security (stdlib-only, cross-platform).

Mirrors `.claude/settings.json` hard blocks in Google Antigravity and deterministically enforces
AGENTS.md Section 3 (Anti-Reward-Hacking Rule) whenever `.eval-lock.json` is present.

Exit codes:
  0 : Allowed
  2 : Hard-blocked by deterministic guardrail
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

BLOCKED_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "destructive_git_force_push",
        re.compile(r"\bgit\s+push\b[^\n]*(\s--force(\s|$)|\s--force-with-lease\b|\s-f(\s|$))", re.IGNORECASE),
    ),
    (
        "bypass_git_hooks",
        re.compile(r"\bgit\s+commit\b[^\n]*(\s--no-verify(\s|$)|\s-n(\s|$))", re.IGNORECASE),
    ),
    (
        "secret_file_read",
        re.compile(
            r"\b(cat|type|head|tail|more|less|sed|awk|grep|rg|printenv|echo)\b[^\n]*"
            r"(\.env(\.[a-z0-9_.-]+)?\b|secrets/|credentials\.json|\.(pem|key)\b"
            r"|~/\.(aws|ssh|kube)/|~/\.docker/config\.json)",
            re.IGNORECASE,
        ),
    ),
)

DEFAULT_EVAL_LOCK_PATHS: tuple[str, ...] = (
    "tests/",
    "policies/",
    "evals/heldout/",
    "evals/evidence/",
)

SECRET_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"(^|/)secrets/", re.IGNORECASE),
    re.compile(r"\.(pem|key)$", re.IGNORECASE),
    re.compile(r"(^|/)credentials\.json$", re.IGNORECASE),
)


def _normalize_rel_path(raw_path: str, root: Path) -> str:
    candidate = raw_path.strip().strip('"').strip("'").replace("\\", "/")
    if not candidate:
        return ""
    p = Path(candidate)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return PurePosixPath(candidate).as_posix()
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return PurePosixPath(candidate).as_posix()


def _extract_target_paths(raw_input: str) -> list[str]:
    stripped = raw_input.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            found = [
                val.strip()
                for key in ("TargetFile", "AbsolutePath", "path", "file_path", "target_file")
                if isinstance((val := payload.get(key)), str) and val.strip()
            ]
            if found:
                return found
    return [stripped]


def _load_eval_lock_paths(root: Path) -> tuple[str, ...]:
    lock_file = root / ".eval-lock.json"
    if not lock_file.is_file():
        return ()
    try:
        data = json.loads(lock_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return DEFAULT_EVAL_LOCK_PATHS
    locked = data.get("locked_paths") if isinstance(data, dict) else None
    if not isinstance(locked, list):
        return DEFAULT_EVAL_LOCK_PATHS
    return tuple(str(p).replace("\\", "/").lstrip("./") for p in locked if isinstance(p, str) and p.strip())


def _matches_prefix(rel_path: str, prefix: str) -> bool:
    if prefix.endswith("/"):
        return rel_path.startswith(prefix) or rel_path == prefix.rstrip("/")
    return rel_path == prefix or rel_path.startswith(prefix + "/")


def check_command(raw_input: str) -> tuple[bool, str | None]:
    for rule_name, pattern in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(raw_input):
            return (False, f"BLOCKED by .agents/hooks.json ({rule_name}): forbidden shell command.")
    return (True, None)


def check_edit(raw_input: str, root: Path) -> tuple[bool, str | None]:
    locked_paths = _load_eval_lock_paths(root)
    for target in _extract_target_paths(raw_input):
        rel = _normalize_rel_path(target, root)
        if not rel:
            continue
        for secret_re in SECRET_PATH_PATTERNS:
            if secret_re.search(rel):
                return (False, f"BLOCKED by .agents/hooks.json (secret_path): refusing edit to {rel!r}.")
        for locked in locked_paths:
            if _matches_prefix(rel, locked):
                return (
                    False,
                    f"BLOCKED by .agents/hooks.json (eval_lock): {rel!r} is locked by .eval-lock.json "
                    "(AGENTS.md Section 3 Anti-Reward-Hacking Rule).",
                )
    return (True, None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic Antigravity PreToolUse guardrail for Mellyn Security.")
    parser.add_argument("--mode", choices=("command", "edit"), required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--input", dest="raw_input", default=None)
    args = parser.parse_args(argv)

    raw = args.raw_input if args.raw_input is not None else os.environ.get("TOOL_INPUT", "")
    if not raw and not sys.stdin.isatty():
        raw = sys.stdin.read()

    allowed, reason = check_command(raw) if args.mode == "command" else check_edit(raw, args.root)
    if not allowed:
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
