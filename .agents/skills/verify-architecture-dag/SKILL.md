---
name: verify-architecture-dag
description: Verify Mellyn Security's strict one-way package DAG, zero-Any wire typing, stdio wire purity, mypy --strict, and Ruff checks before opening a PR. Use before finalizing any change touching `src/mellyn/`.
---
# Verify Architecture DAG & Quality Gate Skill

## Objective
Confirm every change in `src/mellyn/` obeys `AGENTS.md` Sections 1–2 and passes all five required `main` CI checks locally before pushing.

## Procedure
1. **Check Package DAG (`AGENTS.md` §1):**
   - `mellyn.core` imports nothing from `transport`, `airlock`, `egress`, `ir_lab`, `ui`, or top-level `mellyn`.
   - `mellyn.transport` imports only `mellyn.core` + stdlib (zero Pydantic, zero `Any`, zero `stdout` writes).
   - `mellyn.ui` stays stdlib-importable, spawns zero subprocesses, and is imported only by `mellyn.cli`.
   - Absolute imports only; zero `typing.cast` (banned by Ruff `TID251`).
2. **Check Security Invariants (`AGENTS.md` §2):** Fail-closed defaults, `ConfigDict(extra="forbid", strict=True, frozen=True)`, redact-before-disk, exact-bytes hashing (`exact_json_bytes`), and minimal explicit subprocess `env`.
3. **Run Local Gates:**
   ```bash
   ruff check . && ruff format --check .
   python -m mypy --strict src/mellyn
   python -m unittest discover -s tests -v
   ```
