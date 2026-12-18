# Getting Started with Mellyn Security (5-Minute Guide)

This guide walks through installing **Mellyn Security**, importing an existing MCP client config into a pinned unified `mellyn.toml`, verifying readiness with `mellyn doctor`, running `mellyn proxy`, and reviewing held calls with zero approval fatigue via `mellyn approve watch` or the loopback web console (`mellyn ui`).

---

## 1. Install

Requires **Python 3.12+** (Gateway/UI/CLI verification components also run with zero third-party dependencies when Pydantic-only Airlock/FastAPI extras are excluded):

```bash
pip install -e ".[dev]"
```

Verify installation:

```bash
mellyn version
mellyn --help
```

---

## 2. Create and Pin `mellyn.toml`

### Path A — Recommended: Import an Existing Client Config (`mellyn import`)

`mellyn import` reads **Claude Desktop / Cursor / Claude Code** (`mcpServers`) or **VS Code** (`servers`) JSON configs, strips all secrets, inspects each server inside a quarantine, pins exact AgBOM tool digests, and emits a self-validated `mellyn.toml` (`schema_version = 2`):

```bash
mellyn import ~/.cursor/mcp.json --output mellyn.toml --workspace . --approve-safe
```

What `mellyn import` enforces automatically:

- **Source file is never modified** — only the new `mellyn.toml` output is written (and copy-pasteable client JSON is printed to stdout).
- **Secrets stripped from both `env` and `headers`** — raw secret values are never copied into `mellyn.toml` or printed. Safe env var names go into `pass_env` alongside an `export VAR=...` checklist; `Authorization: Bearer ...` headers become `[servers.oauth]` (`flow = "bearer_env"`).
- **Quarantined inspection runs without secrets by default** — unvetted servers receive zero source secrets on first inspection. If a server refuses `initialize` or `tools/list` without an API key, either export it in your shell and re-run with `--allow-env VAR`, or explicitly pass one named variable from the source JSON during inspection only via `--inspect-with-source-env VAR`.
- **Floating package warnings** — unversioned or floating-tag invocations (`npx -y pkg@latest`, unversioned `npx`/`uvx`/`pipx`, `docker run image:latest`) emit an advisory warning because AgBOM tool pins catch schema changes, not upstream code changes between runs.
- **Fail-closed `--approve-safe`** — refuses auto-classifying safe read/workspace-write tools if any server definition or `instructions` field triggers a security or hidden-Unicode warning.

### Path B — Manual Pinning (`mellyn pin`) or Unified Scaffolding (`mellyn init --unified`)

Pin a single downstream server directly into `mellyn.toml`:

```bash
mellyn init --unified
mellyn pin --name local-files --config config/mellyn.toml -- npx -y @modelcontextprotocol/server-filesystem@0.6.2 .
```

> **Note on `mellyn init`:** Default split v1 configs (`mellyn-policy.toml` + `mellyn-gateway.toml`) are deprecated and kept only for v1.x CLI compatibility. Prefer `mellyn import` or `mellyn init --unified`.

---

## 3. Preflight Check (`mellyn doctor`)

Before launching the proxy, run `mellyn doctor` (read-only, zero mutation, never reads or prints secret values):

```bash
mellyn doctor --config mellyn.toml --workspace . --strict
```

`mellyn doctor` checks:

1. Unified `mellyn.toml` (or legacy v1) syntax and strict policy schema.
2. `[runtime].mode` (`enforce` vs `observe`) and non-symlink workspace root directory.
3. Stdio executable availability on `PATH` and remote `https://` URLs.
4. AgBOM tool pin coverage and floating `npx` / `uvx` / `pipx` / `docker run` package tags.
5. Presence (set vs unset, never values) of all required `pass_env` and OAuth `*_env` variables.
6. Audit ledger hash-chain verification (or parent-directory writability before first run).
7. Optional loopback TCP reachability against `--approval-url http://127.0.0.1:<port>`.

Exit codes: `0` healthy, `1` warnings under `--strict`, `2` check failed.

---

## 4. Run the Gateway & Handle Approvals Without Prompt Fatigue

Export any credentials printed in step 2 (plus optional HMAC ledger signing and HITL approver keys), then start `mellyn proxy`:

```bash
mellyn proxy --config mellyn.toml --workspace . --audit-log mellyn-audit.jsonl
```

Look on `stderr` for the active loopback approval endpoint printed at startup.

### Tiered Session Taint & Interactive Terminal Watcher (`mellyn approve watch`)

Mellyn separates **`CLEAN`**, **`WORKSPACE`**, and **`EXTERNAL`** taint:

- Reading local workspace files raises taint to `WORKSPACE` (allowing benign non-executable doc writes while gating external egress/exec).
- Reading untrusted external content (web fetches, issues, third-party MCP servers) raises taint to `EXTERNAL`.

Start the interactive watcher in a second terminal:

```bash
mellyn approve --url http://127.0.0.1:<port> watch
```

For each held call, the watcher displays ANSI-neutralized provenance, risk/taint badges, sensitive targets, `sha256` prefix, and any eligible **server-derived scoped lease**:

- `[a]pprove once` — single-use exact-call grant (`arguments_sha256` verified).
- `[l]ease` — bounded directory/extension lease (only offered when eligible and session taint is `CLEAN`/`WORKSPACE`; capped at 25 uses / 1 hour, refuses root/wildcard `**` and executable/config paths, **stops automatically if `EXTERNAL` content enters the session**, and logs `lease_granted` fail-closed to the ledger).
- `[r]eject`, `[s]kip`, `[q]uit`.

Measure historical approval volume offline directly from the verified hash-chained ledger:

```bash
mellyn approve stats --audit-log mellyn-audit.jsonl
```

### Session Goal & Call History (`--goal`)

Start the gateway with `mellyn proxy --goal "Email the Q3 report to marcus@example.com"` to tell approvers what the session is for. Targets in a held call that the goal does not mention are marked `UNSEEN IN GOAL`, and the watcher then asks you to type `approve` instead of accepting one key. To use a different goal, pass `--goal` to `mellyn approve` or `mellyn ui`; it replaces the gateway's goal in that view. The check is a plain text match, so treat it as a hint: a target that is in your goal is not proof that the call is safe.

Each held call also lists the last 8 calls the gateway sent in that session, one per line, with a count of older ones. `[returned an error]` and `[no valid reply, may have run]` mark calls that did not succeed or never answered. Argument values in quotes are the agent's own text. If a call has more than 12 sensitive targets, the rest are counted rather than listed, so read the full arguments before you approve.

---

## 5. Loopback Web Console (`mellyn ui`)

### Read-Only Default (Audit Explorer & Guided Onboarding)

```bash
mellyn ui --config mellyn.toml --audit-log mellyn-audit.jsonl
```

Open the exact URL printed in the terminal (containing the one-time `#code=...` fragment). By default `mellyn ui`:

- Binds strictly to `127.0.0.1` (exclusive bind on Windows).
- Exposes read-only **Audit Explorer** (chain verification, live SSE tail, incident timeline) and **Guided Onboarding** (capability diff preview + terminal CLI command builder).
- Leaves `/api/v1/approvals/*` disabled (`404`) and enforces a finite session TTL (`--session-ttl`, default `3600` seconds).

### Opt-In Number-Matched Approvals Tab

To review and act on held calls in the browser, opt in explicitly with both `--approval-url` and `--approver-key-env` (or non-symlink `--approver-key-file`):

```bash
mellyn ui \
  --config mellyn.toml \
  --audit-log mellyn-audit.jsonl \
  --approval-url http://127.0.0.1:<port> \
  --approver-key-env MELLYN_APPROVER_KEY \
  --session-ttl 3600 \
  --max-approvals-per-minute 10
```

Browser approvals require **number matching** (typing at least 6 hex characters of the pending call's `arguments_sha256`), enforce the sliding 60-second approval rate cap (`429` when exceeded; rejections are never throttled), forbid leases when taint is `EXTERNAL`, and terminate SSE streams + clear session cookies immediately when `--session-ttl` expires.

---

## 6. Verify Audit Integrity & Next Steps

Verify the hash-chained ledger (optionally with a monotonic checkpoint and HMAC key):

```bash
mellyn verify mellyn-audit.jsonl --checkpoint audit.checkpoint.json --hmac-key-env MELLYN_AUDIT_HMAC_KEY
```

Further reading:

- Architecture, 6-layer package DAG, and trust boundaries: [ARCHITECTURE.md](ARCHITECTURE.md)
- Threat model and security test traceability matrix: [THREAT_MODEL.md](THREAT_MODEL.md)
- Deterministic benchmarks and epistemic scope: [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md)
- Containerized Squid egress isolation stack: [deploy/README.md](../deploy/README.md)
