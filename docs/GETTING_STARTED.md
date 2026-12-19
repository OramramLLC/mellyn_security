# Getting Started with Mellyn Security

This guide takes you from a fresh clone to a working setup: import your MCP client's config, check it, connect your client
through Mellyn, and approve held calls. To see Mellyn work before you set anything up, run the
[demo in the README](../README.md#try-it).

---

## 1. Install

Requires **Python 3.12+**.

```bash
git clone https://github.com/OramramLLC/mellyn_security.git
cd mellyn_security
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
mellyn --help
```

Add `".[dev]"` instead of `.` if you also want to run the tests. If `python` opens the Microsoft Store on Windows, use `py`.

The `mellyn` command exists only while this environment is active. In your MCP client's config, use its full path instead
(`which mellyn`, or `(Get-Command mellyn).Source` in PowerShell).

---

## 2. Create and Pin `mellyn.toml`

### Path A — Recommended: Import an Existing Client Config (`mellyn import`)

`mellyn import` reads **Claude Desktop / Cursor / Claude Code** (`mcpServers`) or **VS Code** (`servers`) JSON configs, strips all secrets, inspects each server inside a quarantine, pins exact AgBOM tool digests, and emits a self-validated `mellyn.toml` (`schema_version = 2`):

```bash
mellyn import "$HOME/.cursor/mcp.json" --output mellyn.toml --workspace . --approve-safe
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
mellyn doctor --config mellyn.toml --workspace . --audit-log mellyn-audit.jsonl --strict
```

Without `--audit-log` (or `[runtime].audit_log` in `mellyn.toml`), doctor warns that no durable log is configured, and
`--strict` turns that warning into exit code `1`. Once the log has entries, add `--checkpoint` as well (see
[section 4](#4-turn-on-approvals)), or doctor warns that the end of the log is unproven.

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

## 4. Turn On Approvals

Some calls are held until a person approves them. Until you set up an approver key, those calls are denied, and the gateway
prints `Approvals disabled` when it starts.

**1. Create the keys, outside your workspace.** The approver key must stay where the agent can't read it:

```bash
mellyn init --unified --dir "$HOME/.mellyn"
```

This prints a `MELLYN_APPROVER_KEY` once. Save it in a password manager. It also writes `$HOME/.mellyn/.env`, which holds
only a server-side secret and key digests, plus a sample config that you can ignore here. To store the approver key in a
file instead, keep it outside the workspace too.

**2. Point your MCP client at Mellyn.** The client starts the gateway, so you don't run `mellyn proxy` yourself. Replace the
original servers with one entry. Start from what `mellyn import` printed, replace `"mellyn"` with its full path from section 1, and add the last four `args` and the `env`
block:

```json
{
  "mcpServers": {
    "mellyn": {
      "command": "/full/path/to/mellyn",
      "args": [
        "proxy",
        "--config", "/full/path/to/mellyn.toml",
        "--workspace", "/full/path/to/workspace",
        "--audit-log", "/full/path/to/mellyn-audit.jsonl",
        "--checkpoint", "/full/path/to/audit.checkpoint.json",
        "--approval-port", "8765"
      ],
      "env": {
        "MELLYN_API_KEY_PEPPER": "copy from $HOME/.mellyn/.env",
        "MELLYN_APPROVER_KEY_DIGEST": "copy from $HOME/.mellyn/.env"
      }
    }
  }
}
```

The gateway reads these two values from its environment, not from the `.env` file. Never put the approver key itself here.
Leaving the original servers in the client config would let the agent go around Mellyn. `--approval-port` fixes the port;
without it, a free one is chosen and printed on the gateway's `stderr`, which many clients hide.

**3. Restart the client, then watch for held calls** in a second terminal:

```bash
mellyn approve --url http://127.0.0.1:8765 watch --by alice
```

It asks for the approver key. `--by` is the name recorded in the audit log. When you approve a held call, the agent has to
retry it; the approval covers that one call with those exact arguments, once.

### What Gets Held, and Your Choices

Mellyn separates **`CLEAN`**, **`WORKSPACE`**, and **`EXTERNAL`** taint:

- Reading local workspace files raises taint to `WORKSPACE` (allowing benign non-executable doc writes while gating external egress/exec).
- Reading untrusted external content (web fetches, issues, third-party MCP servers) raises taint to `EXTERNAL`.

For each held call, the watcher displays ANSI-neutralized provenance, risk/taint badges, sensitive targets, `sha256` prefix, and any eligible **server-derived scoped lease**:

- `[a]pprove once` — single-use exact-call grant (`arguments_sha256` verified). If the session has `EXTERNAL` taint, or a target doesn't appear in the goal, the watcher says so and you must type `approve` to continue; anything else cancels and leaves the call pending.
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

### Opt-In Approvals Tab

To review and act on held calls in the browser, opt in explicitly with `--approval-url` and the approver key. Prefer `--approver-key-file` (a regular file outside the workspace, not a link): an agent started from the same shell would inherit a `MELLYN_APPROVER_KEY` variable read with `--approver-key-env`.

```bash
mellyn ui \
  --config mellyn.toml \
  --audit-log mellyn-audit.jsonl \
  --approval-url http://127.0.0.1:8765 \
  --approver-key-file /path/to/approver.key \
  --approver-actor alice \
  --session-ttl 3600 \
  --max-approvals-per-minute 10
```

To approve, you type part of what the call does: the host of its first sensitive target, else that target's value (such as the file path), else the tool name. Case and surrounding spaces don't matter. The server checks this against the live call, and refuses a page that is out of date (`409`). This is friction against clicking through, not a login. Decisions are recorded as `ui:<--approver-actor>`, and the browser cannot choose that name. Approvals are capped per 60 seconds (`429` when exceeded; rejections are never throttled), leases are refused when taint is `EXTERNAL`, and the session ends when `--session-ttl` expires.

---

## 6. Verify Audit Integrity & Next Steps

Verify the hash-chained ledger against the checkpoint that the gateway kept:

```bash
mellyn verify mellyn-audit.jsonl --checkpoint audit.checkpoint.json
```

Without a checkpoint, the result is `VALID PREFIX, END UNPROVEN` with exit code `3`: the records present are intact, but
nothing proves that none were cut off the end. `--allow-prefix` accepts that. A plain hash chain shows changes; it doesn't
stop someone with write access from rebuilding the whole file. To cover that, sign the log by setting
`MELLYN_AUDIT_HMAC_KEY` for the gateway, and verify with `--hmac-key-env MELLYN_AUDIT_HMAC_KEY`.

Further reading:

- Architecture, 6-layer package DAG, and trust boundaries: [ARCHITECTURE.md](ARCHITECTURE.md)
- Threat model and security test traceability matrix: [THREAT_MODEL.md](THREAT_MODEL.md)
- Deterministic benchmarks and epistemic scope: [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md)
- Containerized Squid egress isolation stack: [deploy/README.md](../deploy/README.md)
