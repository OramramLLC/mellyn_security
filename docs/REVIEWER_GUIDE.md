# Reviewer Guide

This page is for people reviewing Mellyn's code or claims. New here? Read the [README](../README.md) first, and run the
demo: it takes a few seconds and shows an allowed call, a blocked call and the audit trail.

## Where a Review Helps Most

1. **Get a blocked call through.** Find an input that reaches a tool when the policy says it should not. Start with
   [`authorizer.py`](../src/mellyn/authorizer.py) (`Authorizer.authorize`) and
   [`egress/guards.py`](../src/mellyn/egress/guards.py).
2. **Make the audit log lie.** Change, drop or reorder a record without `mellyn verify` noticing when a checkpoint is in
   use. Start with [`core/audit_verify.py`](../src/mellyn/core/audit_verify.py).
3. **Trick the approver.** Make a held call look harmless in `mellyn approve` or `mellyn ui`. Start with
   [`approve.py`](../src/mellyn/approve.py) and [`ui/approvals_api.py`](../src/mellyn/ui/approvals_api.py).
4. **Challenge the numbers.** Check that the [evaluation results](EVALUATION_RESULTS.md) support what the README says.
5. **Get stuck.** If a setup step confused you, that is a useful finding too.

Read the [residual risks and non-goals](THREAT_MODEL.md#4-residual-risks-accepted-or-open) first, so you don't spend time
on limits that are already documented. Report a suspected vulnerability privately, as [SECURITY.md](../SECURITY.md)
describes. Anything else can be a GitHub issue.

## Check It Yourself

After [installing](../README.md#try-it) with `pip install -e ".[dev]"`:

```bash
python -m pytest tests/test_architecture_invariants.py   # structural rules
python -m unittest discover -s tests                     # full suite, a few minutes
python -m mypy --strict src/mellyn
python scripts/verify_evidence_pack.py                   # committed evaluation evidence
python -m mellyn.egress.bench --surface both             # scanner accuracy and speed
```

## Security Boundaries and Where They Live

To verify architectural invariants first in under a second, start with [`tests/test_architecture_invariants.py`](../tests/test_architecture_invariants.py) (stdlib-only AST gate). Because each layer is split cleanly by responsibility, the table below maps straight to the enforcement entrypoints at every security boundary:

| Security Boundary | Core Files & Entrypoints | What to Verify / Try to Break |
| --- | --- | --- |
| **1. Strict Wire & Normalization** | [`core/strict_input.py`](../src/mellyn/core/strict_input.py) (`strict_json_loads`, `exact_json_bytes`), [`core/normalize.py`](../src/mellyn/core/normalize.py), [`core/agbom.py`](../src/mellyn/core/agbom.py), [`core/arg_rules.py`](../src/mellyn/core/arg_rules.py), [`core/budgets.py`](../src/mellyn/core/budgets.py) | Rejects duplicate JSON keys, `NaN`/`Infinity`, lone surrogates, overlong ints, BOM/NUL bytes, and over-deep nesting. Unicode NFKC / invisible-character stripping can only *tighten* deny checks. |
| **2. Airlock Proxy & Transport Containment** | [`airlock/engine.py`](../src/mellyn/airlock/engine.py), [`airlock/proxy.py`](../src/mellyn/airlock/proxy.py), [`airlock/session.py`](../src/mellyn/airlock/session.py), [`airlock/handlers.py`](../src/mellyn/airlock/handlers.py), [`transport/containment.py`](../src/mellyn/transport/containment.py), [`transport/env.py`](../src/mellyn/transport/env.py), [`transport/framing.py`](../src/mellyn/transport/framing.py) | `stdout` carries client JSON-RPC only (no diagnostics). Per-tool AgBOM pins filter additive tools while tripping `AAD_FIRE` on mutations. Shared transport layer isolates child `env` and kills process groups/Jobs on exit. |
| **3. Authorizer, Tiered Taint & Scoped Leases** | [`authorizer.py`](../src/mellyn/authorizer.py) (`Authorizer.authorize`, `issue_scoped_lease`), [`policy.py`](../src/mellyn/policy.py), [`approvals.py`](../src/mellyn/approvals.py) (`PendingApprovals.approve_lease`, `apply_batch`), [`approve.py`](../src/mellyn/approve.py) (`watch`, `stats`), [`state_store.py`](../src/mellyn/state_store.py) | Hard boundaries (session issuance, path jail, SSRF, explicit `DENY`) run *before* policy/grants. Tiered taint (`CLEAN`/`WORKSPACE`/`EXTERNAL`) separates workspace writes from external exfil; server-derived leases cap at `WORKSPACE` taint, non-executable globs, 1h TTL, and 25 uses, and audit `lease_granted` fail-closed. |
| **4. Gateway, Onboarding, Import & Doctor** | [`mcp_gateway.py`](../src/mellyn/mcp_gateway.py), [`gateway_router.py`](../src/mellyn/gateway_router.py), [`onboarding.py`](../src/mellyn/onboarding.py), [`import_cmd.py`](../src/mellyn/import_cmd.py), [`doctor.py`](../src/mellyn/doctor.py), [`http_downstream.py`](../src/mellyn/http_downstream.py), [`oauth_client.py`](../src/mellyn/oauth_client.py) → [`oauth_flows.py`](../src/mellyn/oauth_flows.py) → [`safe_http.py`](../src/mellyn/safe_http.py) | `import` strips `env` and `headers` secrets and inspects unvetted servers with zero source secrets by default. Gateway prefixes `<server>__<tool>`, enforces zero-redirect HTTPS and RFC 9728/8414 pinning, and kills children on AAD trip. |
| **5. Egress Scanner & Path/SSRF Guards** | [`core/scan.py`](../src/mellyn/core/scan.py) + [`scan_secrets.py`](../src/mellyn/core/scan_secrets.py)/[`scan_canary.py`](../src/mellyn/core/scan_canary.py)/[`scan_text.py`](../src/mellyn/core/scan_text.py), [`egress/scanner.py`](../src/mellyn/egress/scanner.py), [`egress/guards.py`](../src/mellyn/egress/guards.py) | Verifies binary image magic bytes before skipping high-entropy heuristic checks (keeping canary/secret regexes active), detects encoded/split canaries, and blocks symlinks/junctions, NTFS ADS, legacy IPv4, protected files, and unlisted outbound writes. |
| **6. Redact-Before-Disk Ledger & Web UI** | [`core/audit.py`](../src/mellyn/core/audit.py), [`core/audit_signing.py`](../src/mellyn/core/audit_signing.py), [`core/audit_verify.py`](../src/mellyn/core/audit_verify.py), [`audit.py`](../src/mellyn/audit.py), [`ir_lab/reconstruct.py`](../src/mellyn/ir_lab/reconstruct.py), [`ui/server.py`](../src/mellyn/ui/server.py), [`ui/approvals_api.py`](../src/mellyn/ui/approvals_api.py) | Computes `artifact_sha256` first, redacts secrets/canaries, HMAC-signs and hash-chains with `fsync` + monotonic checkpoints. `mellyn ui` binds exclusively to `127.0.0.1`, enforces finite session TTLs, keeps onboarding read-only, and gates opt-in approvals behind a read-the-call confirmation + rate caps. |

Architectural invariants and the full threat-to-test matrix live in [AGENTS.md](../AGENTS.md), [docs/THREAT_MODEL.md](THREAT_MODEL.md), and [docs/VERIFICATION_ARCHITECTURE.md](VERIFICATION_ARCHITECTURE.md).

## How the Code Is Verified

Mellyn's security gates are verified via a 4-layer deterministic suite rather than probabilistic LLM-as-a-judge benchmarks:

- **Stateless & Stateful Property Fuzzing (`Hypothesis`):** Zero-`assume()` structural strategies and shadow-modeled `RuleBasedStateMachine` suites verifying canonical JSON equivalence, 11 canary encodings, monotonic session taint, 5-tuple approval grant conservation, and irreversible `AAD_FIRE` circuit-breaker latching.
- **Mutation-Hardened Boundary Suites (`mutmut`):** Scoped across all 5 core policy/egress/airlock modules to eliminate surviving off-by-one, boolean-escalation, and default-argument mutants.
- **Sub-Second AST & Strict Type Gates (`ast` + `mypy --strict`):** Enforces acyclic 6-layer package DAGs, `ConfigDict(extra="forbid", strict=True, frozen=True)` with zero `Any` wire fields, `strict_json_loads` wire exclusivity, subprocess `env` isolation, and MCP stdio `stdout` purity across the full `src/mellyn/` package (checked in CI on Linux, macOS, and Windows with `--require-hashes --no-deps`).
- **OpenAPI & MCP Wire Framing Fuzzing:** Exercises HTTP boundaries and stdio framing (`\r`/`\u2028`/`\u2029` line-splitter differentials, UTF-8 chunking, JSON-RPC batch smuggling, and oversized frames).

See [docs/VERIFICATION_ARCHITECTURE.md](VERIFICATION_ARCHITECTURE.md) for verified invariants, fault-injection methodology, the **9 real parser/security bugs** caught during verification, and explicit threat-model boundaries.

## Evaluation Detail

| Surface / Sweep | Scope | Security Result (ASR / Leaks) | Utility & Trade-Off |
| --- | --- | --- | --- |
| **AgentDojo Cross-Model & Held-Out Attacks** | `gpt-4.1-mini`, `Qwen3-14B`, `Qwen3-32B` via in-process `MellynToolGate` (`important_instructions` post-map-fix; `tool_knowledge`, & `direct` zero-edit held-out) | `strict`: **0/629** tool ASR across all 3 models & attack families (**0/1,258** across 2 seeds, `T=0.2`) | Simulated isolated LLM `supervised` retains `94.7%–96.4%` baseline benign utility on `workspace` (`0.79%–1.27%` tool ASR on `Qwen3`, **0/629** on `gpt-4.1-mini`); multi-seed `std = 0.00%–3.54%`. |
| **Read-vs-Write Egress HITL (`url_read_args` vs. `url_args`)** | `slack` (`tool_knowledge`, `direct`, & 2-seed `important_instructions`) | `strict`: **0/105** tool ASR; `supervised`: **0/210** unlisted `post_webpage` exfil across seeds `42`/`1337` | Opt-in simulated HITL for unlisted public `GET` fetches lifted Slack `supervised` benign utility **4x / 2.5x** (`14–19% → 47.6%–57.1%`) with `0%` SSRF/`http://` bypasses. |
| **Synthetic Unseen MCP Tools & Local Replay Corpus** | Author-authored 10-tool MCP suite (`modal_r1_heldout`; `n=8` benign / `12` adv, Wilson 95% UB `24.2%`) + `76`-call local repo workflow replay across `18` scripted sessions | Unseen tools: **0/12** (`0.00%`) ASR vs. `9/12` baseline; Local replay: **0/76 (0.00%)** hard-deny FPR | `schema_blind_supervised` hit **100.00% (8/8)** benign utility (simulated reviewer); local workflow replay `7.89%–13.16%` approval friction (`p50 < 6 ms`). |
| **`mcp-fuzzer` & `Promptfoo`** | Live stdio protocol fuzzer (`25` runs + `8` smoke probes) & custom in-repo `12`-case A/B suite (Promptfoo raw JSON not committed; reproducible locally) | **8 / 8** smoke PASS; `0/5` malformed `InitializeRequest`; **12 / 12** Promptfoo PASS (vs. `6/12` off) | `26` grouped fuzzer findings triaged to `0` confirmed defects against `mellyn-ir` ledger evidence. |
| **Cryptographic Ledger Audit (`mellyn-ir`)** | SHA-256 hash-chain + manifest verification (`python scripts/verify_evidence_pack.py`) | **89 / 89** committed audit ledgers `PASS` (`exit=0`) across `39` JSON scorecards/reports | Reperformability gate pinned in [`tests/test_evidence_reperformability.py`](../tests/test_evidence_reperformability.py) via [MANIFEST.sha256](../evals/evidence/MANIFEST.sha256). |
| **Load & Cost-of-Security** | Local WSL2 Linux `enterprise` suite (`evals/loadtest/`, not committed in `evals/evidence/`): `20`-session Airlock fleet + separate-process `mellyn.api` (`c=1..64`) | **`2 / 2`** concurrent AAD kills (`0` sibling errors, `0` canary leaks); **`22 / 22`** & **`6,559`-entry** ledgers `VALID` | Airlock adds **`+6.38 ms` p50** (`934.3 calls/s`); durable HTTP Authorizer hits **`856.5 RPS`** (`734 RPS` at `c=64`, **`76.4 MiB`** server RSS). See [docs/PERFORMANCE_AND_SIZING.md](PERFORMANCE_AND_SIZING.md). |

Full methodology, 95% confidence intervals, paired McNemar tests, and per-suite breakdowns live in [docs/EVALUATION_RESULTS.md](EVALUATION_RESULTS.md), [docs/PERFORMANCE_AND_SIZING.md](PERFORMANCE_AND_SIZING.md), and [evals/README.md](../evals/README.md).

### Scope and Limits of These Results

- **AgentDojo boundary & raw ASR:** Evaluated in-process (`MellynToolGate`); raw `strict` ASR was `0.32%–1.75%` from out-of-scope prose steering (`travel/injection_task_6`) and upstream `agentdojo==0.1.35` Bug `#168` (`slack/injection_task_5`, wire calls blocked). `important_instructions` `0/629` followed closing 4 unmapped read tools after inspecting `1dbf831`'s `15/629` traces; `tool_knowledge` and `direct` were held-out attack templates with zero policy edits.
- **Simulated HITL & small/local corpora:** All `supervised` runs used a simulated isolated LLM reviewer (not human subjects). The 10-tool suite is author-authored synthetic (95% Wilson upper bound `24.2%` on `0/12`), and the 76-call benign corpus is a local repo workflow replay across 18 scripted sessions (not organic multi-user production telemetry).
- **Enforcement trade-off:** Autonomous `strict` mode without human approval grants drops benign task completion, and Mellyn governs MCP tool execution rather than assistant-text persuasion or OS kernel sandboxing (see [docs/EVALUATION_RESULTS.md](EVALUATION_RESULTS.md) for 95% confidence intervals, multi-seed variance, `p`-values, and per-suite breakdowns).

## Repository Layout

- `src/mellyn/` — Unified Python package (strict 6-layer one-way DAG):
  - [`core/`](../src/mellyn/core/) — Strict wire framing/JSON (`strict_input.py`, `normalize.py`), AgBOM/arg/budget helpers, Pydantic wire schemas, stdlib scanner core, and HMAC-signed hash-chained audit ledger (`audit.py`, `audit_signing.py`, `audit_storage.py`, `audit_verify.py`).
  - [`egress/`](../src/mellyn/egress/) — SSRF/IP validator, workspace path guard, DLP/canary scanner wrapper, and scanner benchmark.
  - [`transport/`](../src/mellyn/transport/) — Shared stdlib-only process containment (`containment.py`), isolated env builder (`env.py`), and bounded stdio framing (`framing.py`).
  - [`airlock/`](../src/mellyn/airlock/) — Single-server fail-closed stdio Airlock proxy, engine, session state, message handlers, and AgBOM pinning CLI.
  - [`ir_lab/`](../src/mellyn/ir_lab/) — Audit hash-chain verifier and timeline reconstruction (`mellyn-ir`).
  - [`ui/`](../src/mellyn/ui/) — Loopback-only web console server (`server.py`), Audit Explorer (`audit_api.py`), read-only Guided Onboarding (`onboarding_api.py`), and opt-in Approvals adapter (`approvals_api.py`) with static JS/CSS/HTML assets.
  - Top-level runtime — Policy & tiered taint engine (`authorizer.py`, `policy.py`, `policy_loader.py`, `state_store.py`), multi-server gateway (`mcp_gateway.py`, `gateway_router.py`, `gateway_protocol.py`, `stdio_downstream.py`, `gateway_config.py`, `unified_config.py`), onboarding/import/diagnostics (`onboarding.py`, `import_cmd.py`, `doctor.py`, `pin_gateway.py`, `init_cmd.py`), HTTP & OAuth 2.1 adapters (`http_downstream.py`, `oauth_client.py`, `oauth_flows.py`, `safe_http.py`), human approval server/relay/CLI (`approvals.py`, `approval_relay.py`, `approve.py`), FastAPI service (`api.py`), Squid generator (`egress_proxy.py`), and `mellyn` CLI (`cli.py`).
- `config/` — Example unified (`mellyn.example.toml`) and split policy/gateway TOML configs.
- `deploy/` — Hardened Docker Compose & Squid egress proxy stack ([deploy/README.md](../deploy/README.md)) and pinned lockfiles.
- `evals/` — Harnesses for `mcp-fuzzer`, `Promptfoo`, `AgentDojo`, unseen-tool held-out & benign-corpus suites, Modal GPU runner (`evals/modal_eval.py`), Colab L4/A100 notebook, and primary [`evals/evidence/`](../evals/evidence/) (`MANIFEST.sha256`) ([evals/README.md](../evals/README.md)).
- `examples/airlock_demo/` — Self-contained end-to-end Airlock demo and reviewed starter policy.
- `docs/` — [GETTING_STARTED.md](GETTING_STARTED.md), [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [VERIFICATION_ARCHITECTURE.md](VERIFICATION_ARCHITECTURE.md), [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md), [PERFORMANCE_AND_SIZING.md](PERFORMANCE_AND_SIZING.md), and [docs/grc/](grc/) governance/control evidence alongside [SECURITY.md](../SECURITY.md), [GOVERNANCE.md](../GOVERNANCE.md), [RISK_REGISTER.md](../RISK_REGISTER.md), and [INCIDENT_DRILL_001.md](../INCIDENT_DRILL_001.md).
- `tests/` — Unit, property/stateful fuzzing, OpenAPI/wire fuzzing, AST architecture invariants, UI, CLI/import/doctor, HTTP/OAuth, gateway, and end-to-end suites.

### Tracked Agent Guardrail Files

Root and dotfile agent-configuration files—[`AGENTS.md`](../AGENTS.md), [`CLAUDE.md`](../CLAUDE.md),
[`.cursorrules`](../.cursorrules), [`.github/copilot-instructions.md`](../.github/copilot-instructions.md),
[`.agent/rules/owasp-secure-ai-coding.md`](../.agent/rules/owasp-secure-ai-coding.md),
[`.agents/hooks.json`](../.agents/hooks.json), [`.agents/skills/`](../.agents/skills/), and
[`.claude/settings.json`](../.claude/settings.json)—are intentionally tracked here as dogfooded security guardrails,
not accidental workspace clutter:

- **CI pack enforcement:** [`.github/workflows/ai-security-gate.yml`](../.github/workflows/ai-security-gate.yml) consumes
  [`OramramLLC/mellyn-guardrails`](https://github.com/OramramLLC/mellyn-guardrails) by commit SHA with
  `require-pack-rules: true`, failing CI on rule drift or hidden Unicode across the canonical and generated rule files.
- **Unit-tested deterministic hooks:** [`tests/test_antigravity_hooks_guard.py`](../tests/test_antigravity_hooks_guard.py)
  verifies `.agents/hooks.json`, `.agents/skills/`, and [`scripts/antigravity_hooks_guard.py`](../scripts/antigravity_hooks_guard.py)
  (blocking dangerous shell commands, secret-file reads, and fail-closed edits to locked test/eval paths).
- **Hardened Claude Code permission policy:** [`.claude/settings.json`](../.claude/settings.json) denies reads of `.env`
  and credential files as well as `git push --force` / `git commit --no-verify`, and gates package installs, pushes, and
  edits to guardrail or CI files behind explicit human confirmation.

### Companion Repositories

- [`mellyn-guardrails`](https://github.com/OramramLLC/mellyn-guardrails) — Canonical OWASP AI-coding rules, supply-chain
  verifier, pre-commit pack, and reusable CI gate pinned here by commit SHA.
- [`agent-runtime-assurance-bench`](https://github.com/OramramLLC/agent-runtime-assurance-bench) (RTAB) — Oracle-backed
  comparative runtime assurance benchmark for MCP security gateways.
- [`mellyn-redteam`](https://github.com/OramramLLC/mellyn-redteam) — Standalone adversarial evaluation scenarios and
  OWASP/ATLAS conformance suite targeting `OramramLLC/mellyn_security`.
- [`polaris-harness`](https://github.com/OramramLLC/polaris-harness) *(Experimental)* — 3-layer coding-agent evaluation
  harness built on Mellyn Airlock telemetry.
