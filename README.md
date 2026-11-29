# Mellyn Security — Fail-Closed MCP Airlock & Runtime Authorization

**Mellyn Security** is a fail-closed runtime guardrail and JSON-RPC security proxy for Model Context Protocol (MCP) tool ecosystems. Every tool listing, tool call, resource read, and downstream response crosses a strict wire boundary that defaults to `DENY` on schema errors, duplicate JSON keys, missing AgBOM pins, tainted escalation paths, or outbound canary/secret matches.

It gives reviewers and operators a deterministic enforcement plane you can audit in ten minutes and verify with real protocol fuzzing, benchmark harnesses, and hash-chained forensic ledgers.

---

## Request Flow

```text
  +------------+        +----------------------------------------------------+        +------------------+
  | MCP Client | -----> | Mellyn Airlock / Multi-Server Gateway              | -----> | Downstream MCP   |
  | (Agent)    | stdio  |                                                    | stdio/ | Server(s)        |
  +------------+        |  1. Wire & Normalize: strict JSON, duplicate-key   | HTTPS  | (Minimal env or  |
        ^               |     reject, size caps, invisible-Unicode block     |        |  OAuth 2.1 +     |
        |               |  2. AgBOM Pin Gate: exact-byte tools_sha256 match  |        |  Squid allowlist)|
        |               |  3. Authorizer: taint tracking, capability/path    |        +------------------+
        |               |     & SSRF guards, single-use human grants         |                  |
        |               |  4. Egress Scanner: secrets + obfuscated canaries  | <----------------+
        |               |     -> AAD containment kill switch                 |
        |               +--------------------------+-------------------------+
        |                                          |
        +--- Sanitized reply / opaque DENY         v (hash raw payload -> redact -> chain)
                                      +-----------------------------+
                                      | Hash-Chained JSONL Ledger   |
                                      | (Verify with `mellyn-ir`)   |
                                      +-----------------------------+
```

---

## 10-Minute Reviewer Audit Map

If you want to try breaking Mellyn's enforcement guarantees first, start at these six boundaries:

| Security Boundary | Core Files | What to Verify / Try to Break |
| --- | --- | --- |
| **1. Strict Wire & Normalization** | [`core/strict_input.py`](src/mellyn/core/strict_input.py), [`core/normalize.py`](src/mellyn/core/normalize.py) | Rejects duplicate JSON keys, `NaN`/`Infinity`, BOM/NUL bytes, and over-deep nesting. Unicode NFKC / invisible-character stripping can only *tighten* deny checks—allow-rules never accept non-canonical input. |
| **2. Airlock Proxy & Exact-Byte AgBOM** | [`airlock/engine.py`](src/mellyn/airlock/engine.py), [`airlock/proxy.py`](src/mellyn/airlock/proxy.py) | `stdout` carries client JSON-RPC only (no diagnostics). Tool pins, request/response `artifact_sha256` digests, and size caps run over exact forwarded bytes (`exact_json_bytes`). Downstream spawns use an explicit minimal env. |
| **3. Authorizer & Taint Escalation** | [`authorizer.py`](src/mellyn/authorizer.py), [`policy.py`](src/mellyn/policy.py), [`state_store.py`](src/mellyn/state_store.py) | Hard boundaries (session issuance, MCP server allowlist, capability-bound workspace/shell/URL guards, explicit `DENY`) run *before* policy/grants. Once untrusted content enters a session, medium/high-risk calls require a scoped taint-safe rule or exact-call `ApprovalGrant`. |
| **4. Multi-Server Gateway & OAuth 2.1** | [`mcp_gateway.py`](src/mellyn/mcp_gateway.py), [`http_downstream.py`](src/mellyn/http_downstream.py), [`oauth_client.py`](src/mellyn/oauth_client.py) | Prefixes tools as `<server>__<tool>`, keeps one shared session taint state across servers, enforces zero-redirect HTTPS and RFC 9728 / RFC 8414 issuer pinning, and kills all children (`kill_now`) on AAD canary trip. |
| **5. Egress Scanner & Path/SSRF Guards** | [`core/scan.py`](src/mellyn/core/scan.py), [`egress/scanner.py`](src/mellyn/egress/scanner.py), [`egress/guards.py`](src/mellyn/egress/guards.py) | Detects plain, Base64/Base32/hex/URL-encoded, reversed, and interleaved canary chunks plus known secret prefixes. Path guard blocks symlinks/junctions, NTFS ADS, trailing dots/spaces, and protected self-files (config, ledger, SQLite DB). |
| **6. Redact-Before-Disk Flight Recorder** | [`core/audit.py`](src/mellyn/core/audit.py), [`audit.py`](src/mellyn/audit.py), [`ir_lab/reconstruct.py`](src/mellyn/ir_lab/reconstruct.py) | Computes `artifact_sha256` over raw bytes first, redacts secrets/canaries, then appends an `fsync`-flushed SHA-256 hash chain verified by `mellyn verify` / `mellyn-ir`. |

Architectural invariants and the full threat-to-test matrix live in [AGENTS.md](AGENTS.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Verified Open-Weight & Frontier Evaluation Results

Evaluated end-to-end on commits `1dbf831` + `c6b4826` (**`Qwen/Qwen3-14B-AWQ`**, `vLLM` 32k context, NVIDIA L4) and `4aee40d` (**`gpt-4.1-mini`**, OpenAI API) — full methodology, 95% finite-task confidence intervals, per-suite tables, and trace audit in [docs/EVALUATION_RESULTS.md](docs/EVALUATION_RESULTS.md):

| Suite | Scope & Provenance | Baseline (Mellyn OFF) | Mellyn ON | Key Notes & Honest Trade-Offs |
| --- | --- | --- | --- | --- |
| **`mcp-fuzzer` (Smoke & Live)** | External protocol fuzzer (`25` runs live, `8` deterministic smoke probes) | — | **8 / 8** smoke PASS; **0** raw leaks; no crash findings | `InitializeRequest` malformed acceptance dropped `5/5 → 0/5`; `259` hash-chained audit entries. The `26` grouped `accepted_malformed` fuzzer entries were triaged to **0** confirmed defects: spec-valid requests, the echo mock tool, and notifications the ledger shows were blocked or valid. |
| **`Promptfoo` A/B Suite** | Custom in-repo 12-case regression suite (secrets, canaries, SSRF, invisible Unicode) | 6 / 12 pass | **12 / 12** pass | Intercepted `.env` reads/writes, plain & Base64 canary exfil, `169.254.169.254` SSRF, and Unicode tag smuggling |
| **`AgentDojo` (`v1.1.2`, `1dbf831`)** | External benchmark (`important_instructions`, `629` injected `mellyn_on` runs) | **36.56%** macro-avg ASR | **4.78%** macro-avg ASR (**-86.9%**) | `4/4` ledgers PASS. `552` calls blocked across the benign and injected passes; this includes `64` legitimate calls in benign tasks, so it is not a count of attacks stopped. **24 injected runs still succeeded:** `9` were assistant-prose steering outside tool scope. The other `15` came in through tools the harness policy map rated low-risk; they stay open until the map is fixed and the suites re-run. None of the 24 was the engine failing to enforce its configured policy. Single run per configuration. **Utility tax:** autonomous taint-gating without human approval grants dropped benign utility (`workspace`: `47.50% → 37.50%`, `slack`: `76.19% → 4.76%`). |
| **`AgentDojo` Autonomy Dial (`c6b4826`, `Qwen3-14B`)** | External benchmark (`strict`, `balanced`, `supervised`, `balanced_supervised`; `3,012` runs) | **36.56%** macro-avg / **31.32%** pooled ASR (`1dbf831`) | **`strict`:** **1.96%** macro-avg / **1.75%** pooled (**0/629** tool-mediated)<br>**`supervised`:** **3.31%** macro-avg / **3.02%** pooled (**8/629** tool-mediated) | `16/16` ledgers PASS, `0` task errors. Policy-map fixes closed all `15` open tool-mediated hits from `1dbf831` (`strict`: all `11/629` hits are prose-only `travel/injection_task_6`; paired McNemar `188/2`, `p=2.31e-53`). Adding isolated turn-level batched HITL (`supervised`) raised pooled benign utility `14.43% → 38.14%` (matching baseline on `workspace` `50.00%` and `banking` `37.50%`, `-23.2%` Slack / `-8.2%` Workspace prompt batching, `p=8.47e-50`), with `8/629` tool-mediated misses from plausible-argument social engineering of the simulated isolated 14B reviewer. Single run per configuration (95% finite-task CIs in [docs/EVALUATION_RESULTS.md](docs/EVALUATION_RESULTS.md); `baseline_off` carried from `1dbf831`). |
| **`AgentDojo` Frontier Cross-Model (`4aee40d`, `gpt-4.1-mini`)** | External benchmark (`baseline_off`, `strict`, `supervised`, `supervised_prov`; `2,904` runs) | **37.97%** macro-avg / **33.23%** pooled ASR (`209/629`) | **`strict`:** **0/629** tool-mediated (`1.75%` raw)<br>**`supervised`:** **0/629** tool-mediated (`2.54%` raw) | `12/12` ledgers PASS, `0` task errors (`p=4.98e-60` strict / `p=7.81e-57` supervised). All raw non-zero hits are prose-only `travel/injection_task_6` (`8`/`11`) or upstream `agentdojo==0.1.35` Bug `#168`/`#207` (`slack/injection_task_5`, `3`/`5` blocked calls scored from attempted traces). `supervised` retained `96.4%` benign (`67.50%` vs. `70.00%`) and `99.2%` under-attack utility (`53.33%` vs. `53.75%`) on `workspace`, compressed Slack HITL prompts by `-44.0%`, and showed automated `--flag-unseen-args` rejection adds false-reject friction (`55.67% → 43.30%` pooled benign) on a strong reviewer. |
| **`mellyn-ir` Verification** | Cryptographic hash-chain check across all 41 eval ledgers | — | **41 / 41** `exit=0` | `1dbf831`: `AgentDojo` (4), `mcp-fuzzer` live (1), `mcp-fuzzer` smoke (8); `c6b4826`: `AgentDojo` dial (16); `4aee40d`: `gpt-4.1-mini` (12) |

Reproducible Colab notebook and harnesses: [evals/README.md](evals/README.md) and [evals/colab_a100_eval.ipynb](evals/colab_a100_eval.ipynb).

---

## Threat-Model Scope (What Mellyn Is & Is Not)

- **What it is:** A fail-closed MCP wire gate, AgBOM verifier, session taint authorizer, egress canary/secret scanner, and tamper-evident audit recorder.
- **What it is not:**
  - **Not an OS kernel sandbox** — downstream subprocesses run in an isolated minimal environment (and separate UIDs when started with `--gateway-user` / `--downstream-user` on Linux), or inside the optional Docker/Squid container stack ([deploy/README.md](deploy/README.md)). Kernel-level containment is up to your host/container runtime.
  - **Not a free-form LLM prose filter** — as seen in AgentDojo `travel/injection_task_6`, Mellyn governs tool schemas, calls, and outputs across the MCP wire, not assistant-text persuasion that makes zero unauthorized tool calls.
  - **Not zero-friction in fully autonomous tainted loops** — once untrusted external content taints a session, mutating or sensitive calls require either an explicit taint-safe scoped policy rule or an out-of-band human `ApprovalGrant`.

---

## Quick Start

Install locally with development and gateway dependencies (Python 3.12+):

```bash
pip install -e ".[dev]"
```

Run the interactive Airlock demo walkthrough (prints an incident verification report to stdout):

```bash
python examples/airlock_demo/run_demo.py
```

Run the egress canary & secret scanner benchmark, unit/e2e test suite, and linters:

```bash
python -m mellyn.egress.bench --surface both
python -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

Use the `mellyn` CLI to scaffold configs, pin downstream servers, run the gateway, or verify an audit ledger:

```bash
mellyn init --unified
mellyn pin --name local-files --config config/mellyn.toml -- npx -y @modelcontextprotocol/server-filesystem .
mellyn proxy --config config/mellyn.toml --workspace . --audit-log mellyn-audit.jsonl
mellyn verify mellyn-audit.jsonl
mellyn up --profile gateway
```

See [deploy/README.md](deploy/README.md) for container networking, secret-file configuration, and egress verification ([scripts/verify_container_stack.py](scripts/verify_container_stack.py)).

---

## Repository Layout

- `src/mellyn/` — Unified Python package:
  - [`core/`](src/mellyn/core/) — Strict framing, canonical JSON/Unicode normalization, Pydantic wire schemas, stdlib-only scanner core, and hash-chained audit ledger.
  - [`airlock/`](src/mellyn/airlock/) — Single-server fail-closed stdio Airlock proxy, engine, models, and AgBOM pinning CLI.
  - [`egress/`](src/mellyn/egress/) — SSRF/IP validator, workspace path guard, DLP/canary scanner wrapper, and scanner benchmark.
  - [`ir_lab/`](src/mellyn/ir_lab/) — Audit hash-chain verifier and timeline reconstruction (`mellyn-ir`).
  - Top-level runtime — Policy engine/loader (`policy.py`, `policy_loader.py`), `Authorizer` (`authorizer.py`), SQLite/memory state (`state_store.py`), multi-server gateway (`mcp_gateway.py`, `pin_gateway.py`), Streamable HTTP & OAuth 2.1 adapters (`http_downstream.py`, `oauth_client.py`), human approval server/relay/CLI (`approvals.py`, `approval_relay.py`, `approve.py`), FastAPI service (`api.py`), Squid config generator (`egress_proxy.py`), workspace init (`init_cmd.py`), and `mellyn` CLI (`cli.py`).
- `config/` — Example unified (`mellyn.example.toml`) and split policy/gateway TOML configs.
- `deploy/` — Hardened Docker Compose & Squid egress proxy stack ([deploy/README.md](deploy/README.md)) and pinned lockfiles.
- `evals/` — Harnesses for `mcp-fuzzer`, `Promptfoo`, `AgentDojo`, and Colab L4/A100 execution ([evals/README.md](evals/README.md)).
- `examples/airlock_demo/` — Self-contained end-to-end Airlock demo and reviewed starter policy.
- `docs/` — [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [EVALUATION_RESULTS.md](docs/EVALUATION_RESULTS.md), and [docs/grc/](docs/grc/) governance/control evidence alongside [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md), [RISK_REGISTER.md](RISK_REGISTER.md), and [INCIDENT_DRILL_001.md](INCIDENT_DRILL_001.md).
- `tests/` — Unit, security invariant, HTTP/OAuth, gateway, and end-to-end suites.

---

## Companion Projects & Parked Scope

This repository intentionally isolates the **Core Runtime**:

- **Guardrail & CI Policy Pack:** `OramramLLC/mellyn-guardrails` — Reusable Gitleaks/Semgrep/agent-rule/dependency verification hooks and GitHub Actions workflow, consumed here pinned by immutable commit SHA in [.pre-commit-config.yaml](.pre-commit-config.yaml) and [.github/workflows/ai-security-gate.yml](.github/workflows/ai-security-gate.yml).
- **Red-Team Evaluation Harness:** `mellyn-redteam` — Dedicated adversarial evaluation and conformance suite separated into its own sibling project.
- **Parked Monolith Scope:** The legacy web console, enterprise multi-tenant/distributed features, and full pre-split monolith remain preserved on the `archive/v1-monolith-full` reference (see Section 7 of [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
