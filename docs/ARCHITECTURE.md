# Mellyn Security Architecture

This document describes the architecture of the **Mellyn Security Core Runtime** (`OramramLLC/mellyn_security`), covering the MCP Airlock proxy, Runtime Authorization Engine, Multi-Server Gateway, Shared Transport Layer, Egress Guard, Forensic Flight Recorder, Loopback Web Console, and optional Container/Squid deployment stack.

---

## 1. Architectural Overview

Mellyn mediates every action between an untrusted AI agent client and external tools, servers, or network destinations across coordinated runtime layers inside `src/mellyn/`:

1. **MCP Airlock (`src/mellyn/airlock/`):** Fail-closed stdio JSON-RPC proxy enforcing strict Pydantic wire schemas (`extra="forbid"`, `strict=True`, `frozen=True`), duplicate JSON key rejection, per-tool & manifest AgBOM pins (`unpinned_tool_policy` defaulting additive catalog additions to filtered stripping while triggering `AAD_FIRE` on any mutation of a pinned tool), Unicode normalization rules (stricter-only for deny/canary checks; non-NFKC or invisible tag/zero-width characters denied in allow/tool contexts), payload caps, and isolated downstream subprocess environments via `mellyn.transport`.
2. **Runtime Authorization Engine & Multi-Server Gateway (`src/mellyn/`):**
   - Policy and risk evaluation (`authorizer.py`, `policy.py`, `policy_loader.py`) supporting default-deny capability checks, **tiered monotonic session taint** (`CLEAN` → `WORKSPACE` → `EXTERNAL`), **server-derived scoped leases** (`issue_scoped_lease`, capped at `WORKSPACE` taint, literal non-root non-executable globs, `3600s` TTL, and `25` uses, audited fail-closed as `lease_granted`), and interactive/batch/stats human approvals (`approvals.py`, `approval_relay.py`, `approve.py`, `state_store.py`).
   - Multi-server stdio and HTTP/OAuth 2.1 downstream gateway (`mcp_gateway.py` CLI entry point, `gateway_router.py` routing/policy core, `gateway_protocol.py` JSON-RPC wire helpers, `stdio_downstream.py`, `http_downstream.py`, `pin_gateway.py`, `gateway_config.py`, `unified_config.py`, and OAuth 2.1 via `oauth_client.py` → `oauth_flows.py` → `safe_http.py`) with pinned per-tool manifests and additive-tool filtering.
   - Operator onboarding, config conversion, preflight checks, and control API (`cli.py`, `init_cmd.py`, `onboarding.py`, `import_cmd.py`, `doctor.py`, `api.py`).
3. **Egress Guard & Scanner (`src/mellyn/egress/`, `src/mellyn/scanner.py`):** Inspects outbound arguments, tool outputs, and HTTP egress requests through one shared stdlib scanning core (`mellyn.core.scan`) for high-entropy secrets (Airlock default on, with binary magic-byte verification skipping Shannon-entropy heuristics on verified PNG/JPEG/GIF/WebP payloads while keeping canary/secret regexes active), provider token patterns, and obfuscated canary tokens (`scanner.py`, `guards.py`), paired with forwarding proxy controls (`egress_proxy.py`) and throughput benchmarking (`bench.py`).
4. **Forensic Flight Recorder (`src/mellyn/core/audit.py`, `src/mellyn/core/audit_signing.py`, `src/mellyn/ir_lab/`, `src/mellyn/audit.py`):** Captures `artifact_sha256` digests before redacting sensitive values, writes redacted records with optional HMAC-SHA256 signatures and monotonic checkpoints through one unified `schema_version = 2` hash-chained JSONL engine (`core/audit.py`) shared by Airlock, Gateway, and Authorizer, and supports offline timeline reconstruction (`reconstruct.py`), approval fatigue analytics (`mellyn approve stats`), and fail-closed verification (`verify_chain.py`, `mellyn verify`) across both Airlock and Gateway/Authorizer ledgers. See [ADR 0001 on audit evidence and key sharing](decisions/0001-audit-evidence.md).
5. **Loopback Web Console (`src/mellyn/ui/`):** Embedded `127.0.0.1`-only HTTP/SSE server (`server.py`) enforcing Windows `SO_EXCLUSIVEADDRUSE` exclusive binding, one-time `#code=...` exchange into finite-TTL `HttpOnly; SameSite=Strict; Max-Age=<ttl>` cookies, strict CSP/Host/Origin/CSRF headers, read-only **Audit Explorer** (`audit_api.py`) and quarantined **Guided Onboarding** (`onboarding_api.py`) by default, and an **opt-in**, read-the-call-confirmed, sliding-window rate-capped **Approvals** tab (`approvals_api.py`).

---

## 2. Internal Package DAG (`src/mellyn/`)

`src/mellyn/` enforces strict one-way layering across all six subpackages using absolute imports only:

```text
mellyn.core             (imports nothing from egress, transport, airlock, ir_lab, ui, or top-level mellyn)
   ▲     ▲     ▲
   │     │     └─────────────────────────────┐
   │     │                                   │
mellyn.egress       mellyn.transport    mellyn.ir_lab
   ▲     ▲              ▲               (imports core only)
   │     └──────┬───────┘
   │            │
   │     mellyn.airlock
   │     (imports core, egress, transport)
   │
   └─────────────────────────────────────────┬──────────────────────────────────┐
                                             │                                  │
                                        mellyn.ui
                         (stdlib-importable top edge presentation layer;
                          imports core, egress, ir_lab lazily, onboarding, gateway_config;
                          no non-UI module imports mellyn.ui except mellyn.cli dispatch)
```

- `mellyn.core`: Strict wire parser (`strict_input.py`), NFKC & invisible-character helpers (`normalize.py`), shared AgBOM/arg/budget helpers (`agbom.py`, `arg_rules.py`, `budgets.py`), shared stdlib secret/canary scanning & redaction core (`scan.py`, `scan_text.py`, `scan_canary.py`, `scan_secrets.py`), Pydantic wire schemas (`schemas.py`, loaded lazily), and the unified `schema_version = 2` HMAC-signable hash-chained JSONL ledger engine (`audit.py`, `audit_signing.py`, `audit_storage.py`, `audit_verify.py`).
- `mellyn.egress`: Destination/workspace confinement guards (`guards.py`, stdlib-only), lazy-loaded Pydantic scanner wrapper (`scanner.py`), and dual-surface scanner benchmark (`bench.py`).
- `mellyn.transport`: Stdlib-only process containment (`containment.py`: POSIX process groups / `PR_SET_PDEATHSIG` / Windows Job Objects), isolated child env builder (`env.py`), and bounded stdio JSON-RPC framing (`framing.py`), with zero Pydantic, zero `Any`, and zero stdout writes.
- `mellyn.airlock`: Airlock models (`models.py`), decision engine (`engine.py`), session state (`session.py`), message handlers (`handlers.py`), AgBOM pin CLI (`pin_cli.py`), subprocess containment wrapper (`process.py`), async stdio framing (`framing.py`), and stdio wire proxy (`proxy.py`).
- `mellyn.ir_lab`: Post-incident JSONL timeline reconstruction across Airlock, gateway, and authorizer ledgers (`reconstruct.py`) and hash-chain verification (`verify_chain.py`).
- `mellyn.ui`: Stdlib-importable loopback UI server (`server.py`), Audit Explorer adapter (`audit_api.py`), read-only Guided Onboarding adapter (`onboarding_api.py`), opt-in Approvals adapter (`approvals_api.py`) with read-the-call confirmation and server-stamped `ui:<actor>` identity, and static HTML/CSS/JS assets (`static/`) with zero DOM XSS sinks, inline scripts, external URLs, or direct subprocess spawning.

### Why Two Policy Engines and Two Ledger Facades (and What Prevents Drift)

Mellyn maintains two enforcement engines and two audit-writing entrypoints because its two deployment topologies enforce different trust boundaries, while sharing a single lower-level security core so enforcement semantics cannot diverge:

1. **Two Enforcement Surfaces (`mellyn.airlock` vs. `mellyn.authorizer` / `mellyn.policy`):**
   - `mellyn.airlock` (`airlock/engine.py`, `airlock/proxy.py`) sits directly on a single stdio MCP subprocess wire. It enforces stream-level wire invariants: strict JSON-RPC framing, per-tool/manifest AgBOM `tools/list` digest pinning with additive drift filtering, payload size caps, path/SSRF/egress validation, and the hard `AAD` canary kill-switch (`_trigger_aad`).
   - `Authorizer` (`authorizer.py`) and `PolicyConfig` (`policy.py`) operate at the multi-server orchestration layer (`MCPGateway` / FastAPI). They manage cross-server tool namespacing (`<server>__<tool>`), tiered monotonic session taint (`CLEAN`/`WORKSPACE`/`EXTERNAL`), `RiskTier` classification, and human-in-the-loop exact/scoped-lease `ApprovalGrant` issuance/consumption (`approvals.py`, `state_store.py`).
2. **Two Ledger Facades Over One Shared Ledger (`CoreAuditLedger` vs. `AuditLogger`):**
   - `AirlockProxy` writes Airlock wire/AAD events directly via `CoreAuditLedger` (`core/audit.py`), while `AuditLogger` (`audit.py`) wraps `CoreAuditLedger` and `redact_core_secrets` (`core/scan.py`) for authorizer and gateway records.
   - Both write the identical `schema_version = 2` hash-chained (and optionally HMAC-SHA256 signed + checkpointed) JSONL format (`artifact_sha256` before redaction, `prev_entry_sha256` / `entry_sha256` chain), verified uniformly by `mellyn.ir_lab` (`reconstruct.py` / `verify_chain.py`) and `mellyn.ui.audit_api`.
3. **What Keeps Them Separate and Prevents Drift:**
   - **Shared lower layers:** Both `airlock/engine.py` and `authorizer.py` import their canonical wire parser (`core/strict_input.py`), NFKC & invisible-character rules (`core/normalize.py`), AgBOM/arg/budget helpers (`core/agbom.py`, `core/arg_rules.py`, `core/budgets.py`), secret/canary scanner (`core/scan.py`), transport primitives (`mellyn.transport`), and URL/path guards (`egress/guards.py`, `egress/scanner.py`) rather than re-implementing checks.
   - **Compile-time / CI boundary enforcement:** `tests/test_architecture_invariants.py` parses every file under `src/mellyn/` with `ast` to enforce the 6-layer DAG, `ConfigDict(extra="forbid", strict=True, frozen=True)`, zero `Any` wire fields, `strict_json_loads` exclusivity, zero direct subprocess calls from `mellyn.ui`, and Pydantic-free stdlib imports on every commit.

---

## 3. Trust Boundaries & Deployment Topologies

- **Client ↔ Airlock/Gateway (`stdio` or Gateway):** Untrusted JSON-RPC frames and tool call payloads are validated strictly on ingress; `stdout` stays purely reserved for JSON-RPC wire traffic while diagnostics go to `stderr` or the audit ledger.
- **Airlock/Gateway ↔ Downstream MCP Server:** Local stdio child processes run inside contained OS process groups/Windows Job objects with minimal explicit environment variables (never ambient `os.environ`). Quarantined inspection (`mellyn import`, `mellyn pin`, `mellyn ui`) withholds source secrets by default. HTTP downstreams validate TLS, SSRF/private-IP restrictions, and OAuth 2.1 tokens (`http_downstream.py`, `oauth_client.py`).
- **Browser ↔ Loopback Console (`mellyn ui` on `127.0.0.1`):** Exclusive local socket bind on Windows (`SO_EXCLUSIVEADDRUSE`), exact `Host`/`Origin` validation, one-time `#code=...` bootstrap exchanged into finite-TTL `HttpOnly; SameSite=Strict; Max-Age` cookies (clearing cookies and ending SSE tails on expiry), read-only onboarding/audit default, and opt-in browser approvals gated behind a read-the-call confirmation derived server-side from the live call, a full `arguments_sha256` echo (`409` when stale), server-stamped `ui:<actor>` identity, and per-minute rate caps; a fresh single-use sign-in code is printed to the terminal only after every session has ended (`approvals_api.py`).
- **Runtime ↔ Disk (`core/audit.py` / `audit.py` / `state_store.py`):** Raw secrets and canary values are digested (`artifact_sha256` / `args_sha256`) and redacted via `mellyn.core.scan` prior to canonical `schema_version = 2` JSONL serialization, optional HMAC signing/checkpointing, zero-canary assertion, and `0o600` locked `fsync` writes with symlink refusal and line-break escaping.
- **Containerized Stack (`deploy/docker-compose.yml`):** Optional Docker Compose topology isolates runtime containers on an internal bridge network (`mellyn-internal`), routing allowed outbound HTTP traffic exclusively through the hardened Squid egress proxy (`deploy/egress/squid.conf`) under `--profile gateway` and optional `--profile relay`.

---

## 4. Repository Directory Structure

```text
.
├── .agent/
│   └── rules/
│       └── owasp-secure-ai-coding.md
├── .github/
│   └── workflows/
│       └── ai-security-gate.yml
├── AGENTS.md
├── CHANGELOG.md
├── CLAUDE.md
├── Dockerfile
├── SECURITY.md
├── pyproject.toml
├── README.md
├── config/
│   ├── mellyn.example.toml
│   ├── mellyn-gateway.example.toml
│   ├── mellyn-policy.example.toml
│   └── mellyn-self-policy.toml
├── deploy/
│   ├── README.md
│   ├── docker-compose.yml
│   ├── egress/
│   │   ├── Dockerfile
│   │   └── squid.conf
│   ├── requirements.lock
│   ├── requirements-ci-lint.lock
│   ├── requirements-ci-mypy.lock
│   └── requirements-ci-tests.lock
├── docs/
│   ├── ARCHITECTURE.md
│   ├── EVALUATION_RESULTS.md
│   ├── GETTING_STARTED.md
│   ├── PERFORMANCE_AND_SIZING.md
│   ├── THREAT_MODEL.md
│   ├── VERIFICATION_ARCHITECTURE.md
│   └── grc/
├── evals/
├── examples/
│   └── airlock_demo/
│       ├── README.md
│       ├── reviewed_policy.toml
│       ├── run_demo.py
│       └── sample_mcp_server.py
├── scripts/
│   ├── verify_container_stack.py
│   └── verify_evidence_pack.py
├── src/
│   └── mellyn/
│       ├── __init__.py
│       ├── api.py
│       ├── approval_relay.py
│       ├── approvals.py
│       ├── approve.py
│       ├── audit.py
│       ├── authorizer.py
│       ├── cli.py
│       ├── credentials.py
│       ├── doctor.py
│       ├── egress_proxy.py
│       ├── gateway_config.py
│       ├── gateway_protocol.py
│       ├── gateway_router.py
│       ├── http_downstream.py
│       ├── import_cmd.py
│       ├── init_cmd.py
│       ├── legacy_env.py
│       ├── mcp_gateway.py
│       ├── models.py
│       ├── oauth_client.py
│       ├── oauth_flows.py
│       ├── onboarding.py
│       ├── pin_gateway.py
│       ├── policy.py
│       ├── policy_loader.py
│       ├── safe_http.py
│       ├── scanner.py
│       ├── state_store.py
│       ├── stdio_downstream.py
│       ├── telemetry.py
│       ├── unified_config.py
│       ├── airlock/
│       │   ├── __init__.py
│       │   ├── engine.py
│       │   ├── framing.py
│       │   ├── handlers.py
│       │   ├── models.py
│       │   ├── pin_cli.py
│       │   ├── process.py
│       │   ├── proxy.py
│       │   └── session.py
│       ├── core/
│       │   ├── __init__.py
│       │   ├── agbom.py
│       │   ├── arg_rules.py
│       │   ├── audit.py
│       │   ├── audit_signing.py
│       │   ├── audit_storage.py
│       │   ├── audit_verify.py
│       │   ├── budgets.py
│       │   ├── normalize.py
│       │   ├── scan.py
│       │   ├── scan_canary.py
│       │   ├── scan_secrets.py
│       │   ├── scan_text.py
│       │   ├── schemas.py
│       │   └── strict_input.py
│       ├── egress/
│       │   ├── __init__.py
│       │   ├── bench.py
│       │   ├── guards.py
│       │   └── scanner.py
│       ├── ir_lab/
│       │   ├── __init__.py
│       │   ├── reconstruct.py
│       │   └── verify_chain.py
│       ├── transport/
│       │   ├── __init__.py
│       │   ├── containment.py
│       │   ├── env.py
│       │   └── framing.py
│       └── ui/
│           ├── __init__.py
│           ├── approvals_api.py
│           ├── audit_api.py
│           ├── onboarding_api.py
│           ├── server.py
│           └── static/
│               ├── app.js
│               ├── approvals.js
│               ├── audit.js
│               ├── index.html
│               ├── onboarding.js
│               └── styles.css
└── tests/
    ├── e2e/
    │   ├── test_cli_review_fixes.py
    │   ├── test_demo_walkthrough.py
    │   ├── test_full_killchain.py
    │   ├── test_harness_mode.py
    │   ├── test_observe_gating.py
    │   ├── test_proxy_aad.py
    │   └── test_proxy_review_fixes.py
    ├── fixtures/
    │   ├── fake_mcp_server.py
    │   └── hostile_mcp_server.py
    └── unit/
        ├── test_adversarial_hardening.py
        ├── test_airlock_models_and_engine.py
        ├── test_airlock_review_fixes.py
        ├── test_approvals_boundaries.py
        ├── test_authorizer_boundaries.py
        ├── test_core_audit.py
        ├── test_core_normalize_and_schemas.py
        └── test_egress_scanner.py
```

---

## 5. External Guardrails, Red-Team Harness & Archived Scope

- **Guardrail & CI Pack (`OramramLLC/mellyn-guardrails`):** Supplies Gitleaks, Semgrep, OWASP AI rule parity checks, dependency verification, and reusable CI gate orchestration pinned to an immutable commit SHA in [.pre-commit-config.yaml](../.pre-commit-config.yaml) and [.github/workflows/ai-security-gate.yml](../.github/workflows/ai-security-gate.yml).
- **Runtime Assurance Bench (`RTAB`, formerly `mellyn-redteam`):** Adversarial harness, runtime assurance benchmark, and conformance reporting live in a sibling repository rather than the runtime package.
- **Parked Monolith Features:** Legacy web viewer and post-runtime enterprise components are documented under Section 7 of [docs/THREAT_MODEL.md](THREAT_MODEL.md) and preserved on `archive/v1-monolith-full`.
