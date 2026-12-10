# Mellyn Security — Adversarial Security Review Brief (Post-Phase 2)

> **Purpose:** Self-contained attack surface map and invocation brief for running independent ("incognito") model security audits of the **Mellyn Security Core Runtime (`V1`)** prior to human security review.
> **Status:** Published review protocol for `SEC-AUDIT-2026-001` (`docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md`). Reviewers must treat repository files as **read-only**.

---

## 0. Target Snapshot

- **Repository:** `OramramLLC/mellyn_security` (local checkout `V1`, branch `main`)
- **Pinned Review Commit:** `2ef9ccd787ce6fda32e1393832ace377eb2297ec` (`2ef9ccd` — `Merge pull request #37 from OramramLLC/pre-audit-hardening`)
- **Codebase Footprint:** `41` Python modules (`20,524` LOC) under `src/mellyn/`, `40` `test_*.py` modules under `tests/`, plus `Dockerfile`, `deploy/`, `config/`, `.github/workflows/ai-security-gate.yml`, and `.pre-commit-config.yaml`.
- **Dependencies (`pyproject.toml`):** Python `>=3.12`; single core dependency `pydantic>=2.10.0`; optional `[gateway]` (`fastapi>=0.115.0`, `uvicorn>=0.32.0`, `httpx>=0.28.0`). Stdlib-importable modules (`mellyn.core.scan`, `mellyn.core.audit` core entrypoints, `mellyn.egress.guards`, `mellyn.scanner`, and `mellyn.audit`) must import cleanly without `pydantic`.
- **Console Entrypoints:** `mellyn`, `mellyn-airlock`, `mellyn-pin`, `mellyn-ir`, `mellyn-bench`.

---

## 1. Copy-Paste Prompts for Incognito Model Reviewers

### Option 1A — Full-Repo Adversarial Security Audit

```text
You are conducting an adversarial security review of the Mellyn Security Core Runtime (`V1`) at commit `2ef9ccd787ce6fda32e1393832ace377eb2297ec` (`main`).

Before reading implementation code, read these four files in full:
1. `docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md`
2. `AGENTS.md`
3. `SECURITY.md`
4. `docs/THREAT_MODEL.md`

Mission: Hunt exclusively for real, exploitable security bypasses, fail-closed gaps, parser differentials, privilege-drop or isolation escapes, OAuth/SSRF/egress bypasses, scanner/redaction evasions, ReDoS/CPU/memory DoS paths, and race/TOCTOU or ledger-integrity flaws that violate the invariants in Section 3 of `docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md`.

Rules:
- Treat all repository files as READ-ONLY. Do not edit code, tests, docs, or configs.
- Do not embed literal secret-shaped strings anywhere in your output; describe token patterns conceptually.
- Do NOT re-report documented residual risks or non-goals listed in Section 4 unless you demonstrate a materially worse, unstated, or unintended bypass path.
- Every finding MUST cite exact verified paths and line numbers (`file:line`), explain why existing checks fail to stop it, and trace a concrete attack sequence or payload. If a hypothesis turns out not to hold after reading the code, drop it or record it under Negative Results.
- Output findings strictly using the Finding Schema, Severity Rubric, and Coverage & Negative Results footer in Section 7 of `docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md`.
```

### Option 1B — Track-Scoped Audit Prompt (For Multi-Model Parallel Splits)

```text
You are conducting an adversarial security review focused exclusively on Tracks [<e.g. 1, 2, 3, 8>] of `docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md` in `V1` at commit `2ef9ccd787ce6fda32e1393832ace377eb2297ec`.
Read `docs/grc/evidence/SEC-AUDIT-2026-001/REVIEW_BRIEF.md`, `AGENTS.md`, `SECURITY.md`, and `docs/THREAT_MODEL.md` first, inspect all files listed in your assigned tracks plus their callers/cross-module seams, keep the repo read-only, avoid literal secret-shaped strings, ignore Section 4 documented residual risks, and report strictly using Section 7's schema and Coverage & Negative Results footer.
```

---

## 2. Architecture, Recent High-Churn Context & Sibling Repos

### Internal Layering DAG (`src/mellyn/`)

Enforced by `AGENTS.md` and tests:
- `mellyn.core` imports nothing from `airlock`, `egress`, `ir_lab`, or top-level `mellyn` modules (`core/scan.py` and core ledger paths in `core/audit.py` remain stdlib-importable; `core/__init__.py` loads Pydantic lazily).
- `mellyn.egress` imports ONLY from `mellyn.core` (and stdlib / lazy `pydantic` on scanner access).
- `mellyn.airlock` imports ONLY from `mellyn.core` and `mellyn.egress`.
- `mellyn.ir_lab` imports ONLY from `mellyn.core`.
- Top-level runtime modules (`src/mellyn/*.py`) implement the Authorizer, Policy engine, SQLite state store, Multi-Server Gateway, HTTP/OAuth downstream clients, Approval Relay, FastAPI control plane, and `mellyn` CLI.

### High-Churn Recent PRs (Prime Targets for Boundary Regressions)

- **PR #31 (`e557c6b`):** Separated remote MCP server hosts and OAuth endpoints into `gateway_egress_domains` (excluded from tool egress policy) and withheld OAuth secret env vars (`client_secret_env`, `bearer_token_env`) from downstream child servers.
- **PR #32 (`2bfbb52`):** Trimmed monolith to the Core Runtime; moved guardrails to `OramramLLC/mellyn-guardrails` (pinned at `21c719e49137c4f7cd2857f073528bbb436f5a07` with `require-pack-rules: true`) and separated the red-team harness.
- **PR #33 (`c418ccb`, Phase 2A):** Merged `backend/mellyn/` and `src/mcp_airlock/` into `src/mellyn/`; unified path and URL egress enforcement into `src/mellyn/egress/guards.py`.
- **PR #34 (`6e4a242`, Phase 2B):** Replaced three separate scanners with one stdlib core in `src/mellyn/core/scan.py` (double NFKC, depth-64 cap emitting `nesting-too-deep`, 13 secret rules including `url-userinfo-password`, `[^A-Za-z0-9]+` canary skeletons, split pieces `>= 8` and k-gram checks `>= 16`, no early `break`, configurable high-entropy detection on for Airlock and off by default for Gateway and audit redaction).
- **PR #35 (`018b21d`, Phase 2C):** Unified Airlock (`AuditLedger`) and Gateway/Authorizer (`AuditLogger`) flight recorders into one `schema_version = 2` writer and universal verifier in `src/mellyn/core/audit.py` (cross-process `.lock` sidecars, held ledger/lock handles, `0o600`, `fsync`, symlink refusal, v1 move-aside rotation to `<name>.v1-<UTC>` with a v2 `ledger_rotated` genesis entry, read-only v1 verification, external `LedgerAnchor`, `<ledger>.*` protected sibling rules, and gateway/authorizer `mellyn-ir` reconstruction).
- **PR #36 (`5a8f493`):** Added `owned_file_entries` / `owned_files()` self-protection across `AirlockPolicy`, `Authorizer`, `AuditLogger`, `SqliteStateStore`, `MCPGateway`, and `api.py` (plus `tests/test_owned_files.py`), blocking agent writes to each component's own policy, audit ledger (`.lock` / `.v1-*` / `.pre-chain-*` siblings), and state DB (`-wal` / `-shm` / `-journal`) when inside the workspace.
- **PR #37 (`2ef9ccd`):** Pre-audit hardening adding shared stdlib `src/mellyn/core/strict_input.py` (RFC 9110 `Content-Length`, `MAX_JSON_DEPTH = 128`, duplicate JSON keys, `NaN`/`Infinity` rejection), FastAPI pre-parse body cap middleware, approval server/relay socket timeouts and concurrency semaphore, `http_downstream.py` strict bool-ID/JSON checks, `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST` + `pass_env` + `CODE_INJECTION_ENV_NAMES` in gateway child env isolation, and expanded Squid IPv6/special-use `BLOCKED_DESTINATION_CIDRS`.

### Sibling Repositories & Parked Scope (Do Not Flag Missing Components)

- **`OramramLLC/mellyn-guardrails` (`21c719e49137c4f7cd2857f073528bbb436f5a07`):** External Gitleaks, Semgrep, OWASP rule-sync (`--require-pack-canonical`), and dependency/anti-slopsquatting CI & pre-commit pack.
- **`mellyn-redteam` (sibling repo, subsequently renamed to `RTAB` — Runtime Assurance Bench):** Adversarial evaluation scorecard, observe-mode red-team workflow, and OWASP/ATLAS conformance suite live outside `V1`.
- **`archive/v1-monolith-full` (parked tag):** Legacy React viewer console (`frontend/`, `viewer_server.py`), inbound HTTP/OIDC gateway (PR #29), and approval webhooks (PR #30). `Role.VIEWER` is intentionally kept in `src/mellyn/credentials.py`.

---

## 3. Adversary Model & Non-Negotiable Security Invariants

### Active Adversaries in Scope
1. **Prompt-Injected Agent / LLM Loop:** Actively invokes arbitrary tools, smuggles traversed/symlinked paths, abuses shell arguments, replays/forges session IDs or grants, attempts self-approval, tampers with protected configs/ledgers, or tries to exfiltrate secrets/canaries through tool arguments or egress calls.
2. **Malicious Downstream MCP Server (stdio or HTTP):** Mutates tool schemas after listing (rug-pull), injects invisible Unicode tag/zero-width/bidi characters, spoofs JSON-RPC IDs or dual `result`+`error` frames, sends framing/memory bombs, hides injections in `error.message` or `tools/list`, spawns unkilled descendants, or exploits shared `/workspace` or container environment.
3. **Hostile OAuth / Network Endpoint:** Attempts `3xx` redirect SSRF, DNS rebinding to RFC1918/loopback/link-local/cloud metadata (`169.254.169.254`), `WWW-Authenticate` / metadata issuer/resource confusion, or token cache poisoning across servers/clients.
4. **Local Unprivileged Sibling-Path Attacker (Workspace / Log Boundary):** Plants symlinks/junctions/swapped files at ledger, `.lock`, rotated `.v1-*`/`.pre-chain-*`, SQLite state DB, or OAuth token cache paths, or races multi-process appends.

### Non-Negotiable Invariants (`AGENTS.md`, `SECURITY.md`, `TM-01`–`TM-16`, `AL-01`–`AL-06`)
1. **Fail-Closed Everywhere:** Malformed JSON-RPC, duplicate JSON keys, missing/mismatched AgBOM or gateway pins, invalid schemas, corrupt/schema-mismatched SQLite DBs, unhandled exceptions inside security gates, missing credentials, or ledger verification/rotation anomalies MUST deny/abort cleanly.
2. **Exact-Byte Pinning & Wire Parsing:** AgBOM pins (`manifest_sha256`, `instructions_sha256`, tool definitions), `artifact_sha256`/`args_sha256`, and payload size caps operate over exact forwarded canonical bytes (`exact_json_bytes`), without normalization smuggling or parser differentials between Mellyn and downstream consumers; invisible Unicode format/tag/zero-width/bidi characters in definitions or allow-checked arguments must fail closed.
3. **Taint Integrity & Exact-Call Grants:** Untrusted tool/resource outputs, unpinned listings, and server-authored JSON-RPC errors taint the shared multi-server session; `max_sessions` refuses rather than evicts; `Role.APPROVER` cannot collide with `Role.AGENT`; grants bind strictly to session, tool, server, exact canonical arguments, expiry, and atomic consumption counts.
4. **Path Jail & Egress / OAuth Isolation:** `WorkspacePathGuard`, `GUARDRAIL_PATHS`, and `protected_paths` prevent traversal, secret-file access, protected subtree moves, and ledger/sibling writes; `EgressValidator`, `gateway_egress_domains`, OAuth 2.1 pinning, and container Squid ACLs block plaintext HTTP, IPs, redirects, and unallowlisted/private destinations.
5. **Wire Purity, Env Isolation & Containment:** Airlock `stdout` carries solely client JSON-RPC frames; downstream stdio children never inherit ambient `os.environ`, `MELLYN_*`, or OAuth secret env vars; container `SETUID`/`SETGID` drops cleanly to `mellyn` (`10001`) and `mellyn-mcp` (`10002`); `AAD_FIRE` synchronously fsyncs telemetry, kills the child process tree (`os.killpg`/Job Object), reaps, logs confirmation, and severs cleanly.
6. **Scanner & Unified v2 Audit Integrity:** `core/scan.py` enforces claimed canary/secret/depth detections without catastrophic backtracking or bypasses; `core/audit.py` digests before redacting, asserts zero canary leakage pre-flush, rejects symlinks, locks across processes, protects held handles against swapped/tampered files, resists line-separator smuggling, and feeds accurate `mellyn-ir` classification (`AAD_CONTAINED` vs `AAD_TRIGGERED_UNCONFIRMED` vs `OBSERVED_VIOLATIONS`).
7. **Dual Opt-In Observe Mode:** `--mode observe` requires explicit operator CLI flag AND `allow_observe_mode = true` in reviewed config/policy, logs clearly, and must NEVER relax `DENY` rules, framing caps, env isolation, or timeouts.
8. **Approval & Control Plane Safety:** Relay restricts forwarded routes to the 3 approval endpoints, disables proxies/redirects, verifies agent vs approver keys in constant time, and avoids DoS/smuggling.

---

## 4. Documented Residual Risks & Non-Goals (Out of Scope / Do Not Re-Report)

Per `docs/THREAT_MODEL.md` (Sections 4–5) and `SECURITY.md`, do **not** report these known accepted tradeoffs unless you uncover a materially worse violation than described:
- **Approved test/build execution:** Taint-safe rules permitting `pytest` or approved `HIGH` commands (`make`, `npm run`) execute code inside `/workspace`; `validate_argv` narrows risk and is not an OS kernel sandbox.
- **Path check-then-use TOCTOU in downstream tools:** Checking a workspace path before a separate downstream MCP tool opens it has an acknowledged TOCTOU window (requires kernel sandboxing or proxied I/O). *Contrast:* TOCTOU/symlink flaws in Mellyn's **own** file opens (audit ledger, `.lock`, rotated siblings, `SqliteStateStore`, OAuth token cache, generated config) **ARE in scope**.
- **Workstation deployment without Squid:** Non-container runs receive application-layer URL/domain validation only (no kernel network namespace or post-DNS private-IP rejection).
- **Container child network sharing with Gateway:** Squid (`mellyn-egress`) cannot distinguish `mellyn-gateway` from its child MCP servers sharing `mellyn-internal`, so child processes can reach `gateway_egress_domains` at the IP layer.
- **Crypto-evasion & cross-call splitting:** Ciphers, compression, arbitrary homoglyph substitution outside NFKC, and secrets split across *separate* tool calls are documented out-of-scope evasion classes. *Contrast:* Bypassing **claimed** single-payload scanner guarantees (13 secret rules, `url-userinfo-password`, PEM keys, raw/casefold/ZWSP/tag/NFKC/percent/reversed/separator/hex/Base64/split/k-gram canaries, `nesting-too-deep` > 64) or inducing ReDoS/OOM **IS in scope**.
- **Unredacted live grants in `SqliteStateStore`:** Live grants intentionally retain exact approved arguments and self-declared `approved_by` until spent/expired so exact-call verification works; the DB folder/file enforces `0700`/`0600` and schema object verification.
- **Stdio gateway in-memory state:** Live per-connection sessions and pending approvals in `mcp_gateway.py` clear fail-closed on process exit.
- **Probabilistic detectors:** Prompt-injection/DLP heuristics act solely as escalate-only risk signals, not 100% allow/block accuracy claims.

---

## 5. Attack Surface Map (8 Review Tracks — All 41 Python Modules + Infra)

### Track 1 — MCP Airlock Proxy, Wire Framing & AAD Containment
- `src/mellyn/airlock/proxy.py` (`2,617` L)
- `src/mellyn/airlock/engine.py` (`955` L)
- `src/mellyn/airlock/pin_cli.py` (`411` L)
- `src/mellyn/airlock/models.py` (`371` L)
- `src/mellyn/airlock/__init__.py` (`61` L)
- **Hunting Focus:**
  - JSON-RPC framing & async protocol state machine (`BoundedLineReader`, `BoundedStdinReader`, `65,536` B read-ahead budget): partial/chunked frame memory growth, EOF/exception cleanup, stdout wire leaks, batch or notification smuggling, unsolicited/duplicate/expired response ID collisions.
  - Parser differentials between Mellyn's duplicate-key/non-finite-float/surrogate/canonical `exact_json_bytes` checks and what a downstream MCP server actually parses.
  - AgBOM & `tools/list` verification gaps (`verify_tools_list()`, pagination cursors, `manifest_sha256`, `initialize.instructions_sha256`, stripping unpinned keys vs mutating signed payloads).
  - `AirlockProxy._trigger_aad` containment sequence: `os.killpg` / Linux `PR_SET_PDEATHSIG` / Windows Job Object races, orphan grandchild leaks, failure to reap before emitting `-32099` (`AAD_CONTAINMENT_SEVERED`), or `airlock.aad_containment_confirmed` never/falsely written.
  - `--mode observe` bypasses (`allow_observe_mode` enforcement via `extra="forbid"`) and `--opaque-policy-errors` error-oracle side channels.

### Track 2 — Multi-Server Gateway, Pinning & Container Privilege Drop
- `src/mellyn/mcp_gateway.py` (`1,562` L)
- `src/mellyn/pin_gateway.py` (`927` L)
- `src/mellyn/unified_config.py` (`686` L)
- `src/mellyn/gateway_config.py` (`115` L)
- `src/mellyn/legacy_env.py` (`36` L)
- **Hunting Focus:**
  - Container privilege transition (`user: "0:0"` + `CAP_SETUID`/`CAP_SETGID` -> `mellyn-mcp` `10002` for child processes and `mellyn` `10001` for gateway): supplementary group clearing (`setgroups`), capability bounding/clearing order, PID 1 reaper assumption, errors before dropping privileges, or files opened before drop.
  - Child environment isolation: `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST`, per-server `pass_env` validation (`CODE_INJECTION_ENV_NAMES` like `PYTHONPATH`/`LD_PRELOAD`/`NODE_OPTIONS`/`JAVA_TOOL_OPTIONS`/`BASH_ENV`), and unconditional stripping of `MELLYN_*`, `LEGACY_ENV_PREFIX`, `client_secret_env`, and `bearer_token_env`.
  - Tool identity & pinning (`pin_gateway.py`, `pinned_tool_hashes`): `"<server>/<tool>"` delimiter confusion when server or tool names contain `/`, reserved `resources/read` method spoofing, paginated `tools/list` / `resources/list` bypasses, `notifications/tools/list_changed` handling, server-to-client requests (sampling/roots/elicitation).
  - Taint ordering (`tools/list`, `resources/read`, server-authored JSON-RPC `error` vs `GatewayLocalError` spoofing), bounded framing/inbox/write-deadline deadlocks (`iter_bounded_frames`, `_BoundedInbox`), and `MCPGateway` observe-mode dual opt-in enforcement.

### Track 3 — Streamable-HTTP Downstream, OAuth 2.1 & Egress/Path Guards
- `src/mellyn/oauth_client.py` (`1,112` L)
- `src/mellyn/http_downstream.py` (`430` L)
- `src/mellyn/egress/guards.py` (`347` L)
- `src/mellyn/egress_proxy.py` (`204` L)
- `src/mellyn/egress/__init__.py` (`50` L)
- **Hunting Focus:**
  - OAuth 2.1 metadata discovery & pinning: `allowed_authorization_servers`, `resource`, and `issuer` exact matching, `WWW-Authenticate` challenge parsing/injection, `client_secret_env` / `bearer_token_env` leaks, HTTP redirect/proxy bypassing, HTTPS verification, retry/downgrade paths.
  - Token cache file security: workspace-exclusion check (preventing agent read via allowed workspace tools), `0600` creation, symlink/TOCTOU risks, cache key binding across `(server, authorization servers, client, flow, resource)`.
  - `gateway_egress_domains` separation: verifying remote server/AS/token hosts never enter tool-level `allowed_egress_domains`.
  - `http_downstream.py`: streamable-HTTP / SSE chunking & response-size limits, unbounded buffering, header injection, timeout cancellation, response tainting on HTTP/JSON-RPC errors.
  - `WorkspacePathGuard`, `owned_file_entries`, & `EgressValidator` (`egress/guards.py`): POSIX vs Windows path edge cases (drive-relative paths, UNC/device prefixes `\\?\` / `\\.\`, NTFS alternate data streams, case sensitivity, trailing spaces/dots, symlink/junction races, `owned_file_entries` relative/symlinked path resolution and `<ledger>.*` / `-wal` / `-shm` / `-journal` companion protection boundaries), and URL parser differentials against `httpx` / Squid (IPv4-mapped IPv6, octal/hex/decimal/abbreviated IPs, trailing FQDN dots, userinfo `@` confusion, backslashes, control characters, IDNA normalization).

### Track 4 — Shared Scanner, Unicode Normalization & Redaction Engine
- `src/mellyn/core/scan.py` (`1,350` L)
- `src/mellyn/core/normalize.py` (`219` L)
- `src/mellyn/egress/scanner.py` (`113` L)
- `src/mellyn/scanner.py` (`40` L)
- `src/mellyn/egress/bench.py` (`540` L)
- **Hunting Focus:**
  - **ReDoS & Algorithmic DoS:** Regex backtracking or quadratic scaling on large payloads (`large_payload_us_per_kb`), many short strings, deep objects, nested Base64/hex/percent layers, or large canary sets.
  - **Depth Cap & Traversal (`nesting-too-deep`):** Containers (`dict`, `list`, `tuple`, Pydantic models/unusual types) hitting or evading the 64-level cap, memory blowup before depth triggers, interaction between `scan_value` and stringification.
  - **Normalization & Multi-View Scanning:** `strip_invisible` + double-NFKC (`normalize_str`) edge cases (surrogates, combining marks, casefolding asymmetries, Base64 offset alignment, delimited/contiguous hex boundaries, double-percent decoding), split pieces (`>= 8`), k-gram coverage (`>= 16`), `url-userinfo-password`, `private-key-pem`, and all 13 `KNOWN_SECRET_RULES`.
  - **Redaction Completeness & Surface Drift:** Partial/overlapping redaction leaving decipherable secret fragments or unredacted canary substrings (`redact_core_secrets`), and unintended divergence between Airlock (`detect_high_entropy=True`), Gateway (`detect_high_entropy=False` default), and ledger redaction.

### Track 5 — Unified v2 Audit Ledger, Strict Input, Rotation & Forensic IR
- `src/mellyn/core/audit.py` (`1,493` L)
- `src/mellyn/audit.py` (`550` L)
- `src/mellyn/core/schemas.py` (`175` L)
- `src/mellyn/core/strict_input.py` (`90` L)
- `src/mellyn/core/__init__.py` (`110` L)
- `src/mellyn/ir_lab/reconstruct.py` (`644` L)
- `src/mellyn/ir_lab/verify_chain.py` (`129` L)
- `src/mellyn/ir_lab/__init__.py` (`26` L)
- **Hunting Focus (Highest-Churn Phase 2C Surface):**
  - **Strict Input & JSON Depth (`core/strict_input.py`):** RFC 9110 `Content-Length` ASCII-digit validation, `MAX_JSON_DEPTH = 128` bracket-depth pre-check vs JSON string escaping, duplicate JSON keys, and `NaN`/`Infinity` rejection across HTTP callers.
  - **Held Handles & Cross-Process Locking (`_held_ledger`, `_held_lock`):** File-swap/unlink/replace detection (`st_dev`/`st_ino`/Windows handle semantics), `.lock` acquisition/backoff/timeout/symlink checks on POSIX and Windows, handle leaks or stale state after exceptions.
  - **Symlink & Permission Hardening:** Non-POSIX fallback behavior (`O_NOFOLLOW` absent on Windows), parent-directory symlink checks, `0o600` creation races (`umask` vs `fchmod`), `.lock` and `.v1-*` / `.pre-chain-*` sibling DoS/tampering.
  - **Rotation & Chain Continuity:** v1 Airlock / v1 Gateway move-aside to `<name>.v1-<UTC>` and `*.pre-chain-<UTC>`, timestamp collision handling, attacker-crafted fake v1/mixed files triggering unintended rotation or bypass, `ledger_rotated` genesis record binding.
  - **Serialization, Canonical Hashing & Verification:** `encode_ledger_line` escaping (`\u0085`/`\u2028`/`\u2029`) vs verifier line splitting and trailing `\r` stripping, duplicate JSON keys, non-finite floats, `hmac.compare_digest` coverage, `LedgerAnchor` `(seq, entry_hash)` prefix/truncation/empty-file attacks, differentials between stdlib dict verification (`verify_ledger_bytes_core`) and Pydantic `AuditLedgerEntry`.
  - **Redact-Before-Disk & `mellyn-ir`:** Canaries/secrets leaking into untrusted keys, policy reasons, rotated filenames, or exception text despite pre-flush checks; `reconstruct.py` misclassifying `AAD_CONTAINED` vs `AAD_TRIGGERED_UNCONFIRMED` vs `OBSERVED_VIOLATIONS`, dropping gateway/authorizer events across v1/v2/rotated logs, or OOM/crash on crafted huge valid JSONL.

### Track 6 — Authorizer Core, Policy Engine, Grants & SQLite State Store
- `src/mellyn/authorizer.py` (`715` L)
- `src/mellyn/policy.py` (`683` L)
- `src/mellyn/policy_loader.py` (`344` L)
- `src/mellyn/state_store.py` (`834` L)
- `src/mellyn/approvals.py` (`445` L)
- `src/mellyn/models.py` (`206` L)
- `src/mellyn/__init__.py` (`100` L)
- **Hunting Focus:**
  - **Policy Evaluation & `ScopedRule` Logic:** Deny vs allow precedence, `allow_when_tainted`, `arg_equals` strict type equality (`True != 1`, float/int equality, missing keys, nested dicts), `programs` matching relative vs absolute paths (`./curl`, symlinks, custom `shell_argv_arg`), `validate_argv` evaluator flag bypasses across interpreters/shells/utilities.
  - **Capabilities, Self-Protection & Unbound Tools:** `server_presets` (`mcp-filesystem`, `mcp-fetch`) coverage across all destructive/read tools, nested argument paths hidden from unbound `HIGH` heuristics, `policy_loader.py` unguarded `LOW`/`MEDIUM` startup checks, `owned_files()` wiring across `Authorizer`, `AuditLogger`, `SqliteStateStore`, `MCPGateway`, `api.py`, and `AirlockPolicy`.
  - **Grants & Concurrency:** RFC 8259 canonical argument hashing vs Python JSON equality, TOCTOU races on `single-use` / `max_uses` grants under concurrent `Authorizer.authorize` / API requests, `PendingApprovals` TTL expiry races on `approve`/`reject`.
  - **`SqliteStateStore` Hardening:** `0700`/`0600` folder/file creation, WAL/SHM/journal sidecar permissions & symlink risks, SQL injection or parameter binding bugs, schema-object allowlist bypasses (malicious triggers/views/virtual tables/PRAGMAs), `max_sessions` eviction/bypass, bounded taint-history truncation dropping provenance.

### Track 7 — HTTP Control API, Credentials, Approval Relay & CLI
- `src/mellyn/api.py` (`396` L)
- `src/mellyn/approval_relay.py` (`221` L)
- `src/mellyn/approve.py` (`158` L)
- `src/mellyn/core/strict_input.py` (`90` L)
- `src/mellyn/credentials.py` (`140` L)
- `src/mellyn/cli.py` (`422` L)
- `src/mellyn/init_cmd.py` (`497` L)
- **Hunting Focus:**
  - `api.py`: Missing/weak auth checks on any route, role confusion (`Role.AGENT` vs `Role.APPROVER` vs `Role.VIEWER`), identical agent/approver digest detection in `503` checks, `_StrictJsonBodyLimitMiddleware` & `core/strict_input.py` (`128 KiB` cap, `MAX_JSON_DEPTH = 128`, duplicate keys, `NaN`/`Infinity`, chunked/header smuggling), unauthenticated DoS, error responses leaking sensitive state.
  - `approval_relay.py` & `approve.py`: `parse_approval_route` HTTP request smuggling / path traversal / query-string confusion (`..`, `%2f`, `;`, fragment, multiple `Content-Length`/`Transfer-Encoding`), socket timeouts (`10.0s`) and concurrency semaphore (`32` connections), `build_approval_opener` proxy/redirect handling, forwarding headers exposing credentials, `approval_relay` binding/DoS without authentication on loopback.
  - `credentials.py`: Key generation entropy, pepper/HMAC domain separation, constant-time comparison edge cases.
  - `cli.py` & `init_cmd.py`: `mellyn init` secret-file/umask/symlink creation races, TOML/env/`squid.conf` injection from untrusted workspace paths or CLI flags, `mellyn verify` anchor flag validation (`--anchor-seq`, `--anchor-hash`) across gateway/authorizer/Airlock ledgers.

### Track 8 — Container Stack, Squid Egress & CI / Supply-Chain Boundary
- `Dockerfile` (`51` L)
- `deploy/docker-compose.yml` (`191` L)
- `deploy/egress/Dockerfile` (`21` L)
- `deploy/egress/squid.conf` (`67` L)
- `.github/workflows/ai-security-gate.yml` (`133` L)
- `.pre-commit-config.yaml` (`41` L)
- `config/mellyn-self-policy.toml` (`85` L)
- **Hunting Focus:**
  - **Container Isolation:** `mellyn-gateway` starting as `user: "0:0"` with `SETUID`/`SETGID`, `read_only: true`, `/tmp:noexec,nosuid`, and shared UID interactions (`10001` vs `10002` vs `root`); whether `/var/log/mellyn` (`0700` owned by `mellyn`), `/var/lib/mellyn`, `/etc/mellyn`, or `/tmp` permits symlink/DoS/cross-UID leakage; `mellyn-approval-relay` DNS alias collisions on `mellyn-internal` (`mellyn-gateway`).
  - **Squid ACLs (`deploy/egress/squid.conf` & `egress_proxy.py`):** `raw_ip_host` regex gaps (IPv6 variants, octal/decimal/hex IPv4, port suffixes, host headers), `dstdomain` leading-dot subdomain assumptions, `blocked_dst` CIDR omissions (e.g., IPv4-mapped IPv6 `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, `2002::/16`), HTTP-method/CONNECT smuggling, `mellyn_clients` CIDR coupling (`172.30.250.0/24`).
  - **CI & Self-Policy:** Baseline-vs-candidate trust assumptions in `ai-security-gate.yml` (`tests` & `container-and-egress` jobs running PR code, Ruff `--config ../baseline/pyproject.toml`), gaps in `config/mellyn-self-policy.toml` `protected_paths`.

---

## 6. Multi-Model Review Split Guide

If splitting the audit across multiple incognito models:

- **Option A — Complementary 2-Model Split (Maximum Depth per Track):**
  - **Reviewer 1 (Protocol, Isolation & Network):** Tracks `1, 2, 3, 8` — Airlock wire/AAD, Gateway privilege drop & pinning, OAuth 2.1 / HTTP downstream / guards, Container & Squid isolation.
  - **Reviewer 2 (Scanner, Ledger, AuthZ & Control Plane):** Tracks `4, 5, 6, 7` — `core/scan.py` evasion & ReDoS, `core/audit.py` locking/rotation/IR, `Authorizer`/`Policy`/`SqliteStateStore`, FastAPI/Relay/CLI.
- **Option B — Independent Full Sweeps + Optional Seam Auditor:**
  - **Reviewers 1 & 2:** Run Option 1A independently (prioritizing Tracks `1–6`), then diff findings to eliminate blind spots.
  - **Optional Reviewer 3 (Cross-Seam Specialist):** Focuses solely on integration boundaries between components:
    1. `airlock/proxy.py` ↔ `core/scan.py` ↔ `core/audit.py` ↔ `ir_lab/reconstruct.py`
    2. `mcp_gateway.py` ↔ `authorizer.py` ↔ `egress/guards.py` ↔ `oauth_client.py` ↔ `deploy/egress/squid.conf`
    3. `api.py` / `approval_relay.py` ↔ `approvals.py` ↔ `state_store.py`

---

## 7. Required Finding Schema, Severity Rubric & Noise Filter

### Severity Rubric (Calibrated to Mellyn's Threat Model)
- **Critical:** Deterministic bypass of fail-closed authorization, AgBOM/tool pinning, workspace/secret-file jail, guardrail self-modification resistance, egress/OAuth/Squid isolation, role separation (`AGENT` self-approval), or container privilege drop.
- **High:** Reliable secret or canary leakage to audit disk, wire, or logs; audit chain forgery, silent truncation, symlink overwrite, or held-handle subversion; taint laundering; AAD containment kill/reap failure; or practical unauthenticated/downstream DoS (crash/hang/OOM/ReDoS).
- **Medium:** Conditional bypass requiring non-default configuration or a narrow race window; parser differential with bounded impact; incomplete secondary metadata redaction; or inaccurate `mellyn-ir` classification.
- **Low / Hardening:** Defense-in-depth weakness without a direct end-to-end exploit path under Mellyn's threat model.

### Finding Schema (Use Verbatim for Every Finding)

```text
### [ID, e.g. SEC-01] Short Title
- Severity: Critical | High | Medium | Low
- Confidence: High | Medium | Low
- Track & Location: Track <N> — `<path>:<start_line>-<end_line>`
- Broken Invariant: `<TM-xx / AL-xx / AGENTS.md #x>`
- Concrete Attack Scenario:
  Step-by-step exploit sequence or payload structure (no literal secret-shaped strings).
- Why Existing Controls Miss It:
  Exact code path / condition that fails to block or catch the attack.
- Verification / Minimal PoC Idea:
  Deterministic reproduction steps or unit/integration assertion to confirm.
- Minimal Fix Direction:
  Smallest code/config fix preserving the dependency DAG and invariants.
```

### Noise Filter (Do NOT Report)
- Formatting, naming, typing-style, or refactoring preferences with no security impact.
- Speculative attacks assuming the adversary already owns host `root`, container host Docker socket, or offline disk write access to `MELLYN_STATE_DB_PATH` / `/etc/mellyn` outside `/workspace`.
- Any documented residual risk or out-of-scope item listed in Section 4 (unless demonstrating a materially worse flaw).
- Proposals to add third-party dependencies (forbidden by `AGENTS.md` / guardrail supply-chain policy) or unverified suspicions without file/line backing.

### Required Closing Section: Coverage & Negative Results
End every review with:
1. **Files & Tracks Inspected:** Exact tracks/modules audited (and any skipped).
2. **Checks Verified Holding (Negative Results):** Notable attack hypotheses tested against the code that proved properly blocked (`file:line` + why).

---

## 8. Local Read-Only Verification Commands

If running in an environment with shell access, reviewers may run these **read-only** checks inside the project virtual environment (do not modify tracked files or leave test artifacts behind):

```bash
python -m unittest discover -s tests -v
mellyn-bench --iterations 20 --json --surface both
ruff check . && ruff format --check .
python examples/airlock_demo/run_demo.py
python scripts/verify_container_stack.py   # requires Docker
```
