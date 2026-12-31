# Mellyn Security

**Mellyn sits between an AI agent and the tools it uses, and decides which tool calls are allowed to run.**

AI agents read web pages, emails and files, and text in those can trick an agent into misusing its tools. Mellyn doesn't
try to spot every trick. It checks each tool call against fixed rules that the agent can't change, asks a person about the
risky ones, and keeps an audit log that shows tampering. It works with tools that speak the
[Model Context Protocol](https://modelcontextprotocol.io) (MCP), such as those used by Claude Desktop, Cursor and VS Code.

- **Blocks by default.** Unknown tools, malformed messages and unlisted web addresses are refused.
- **Remembers what the agent has read.** After outside content enters a session, sensitive calls need a person's approval.
- **Asks about one exact call.** An approval covers that call with those arguments, once.
- **Notices when a tool changes.** Tool definitions are pinned by hash, so a changed definition is blocked.
- **Stops leaks.** Known secrets and planted canary values are caught in calls and replies, and the connection is cut.
- **Keeps evidence.** Every decision goes into a hash-chained log that you can check offline.

Status: version 1.0.0, with newer work on `main` listed under [Unreleased](CHANGELOG.md). It is maintained by one
developer and has had no independent security audit. [Reviews are welcome](docs/REVIEWER_GUIDE.md).

## Try It

You need Python 3.12 or newer. The demo uses a harmless sample server and needs no AI model, account or API key.

```bash
git clone https://github.com/OramramLLC/mellyn_security.git
cd mellyn_security
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python examples/airlock_demo/run_demo.py
```

The demo sends two tool calls through Mellyn. `read_status_note` is allowed. `export_diagnostics` is blocked before it
reaches the server. It then prints the audit log as a timeline; the last row is the blocked call:

```text
| Seq | Severity | Reason Code       | Tool               |
| 6   | INFO     | TOOL_CALL_ALLOWED | read_status_note   |
| 7   | INFO     | RESPONSE_ALLOWED  | read_status_note   |
| 8   | BLOCK    | TOOL_NOT_ALLOWED  | export_diagnostics |
```

(Shortened here.) [What each step shows](examples/airlock_demo/README.md).

## Use It with Your Own Tools

1. **Import** your MCP client's config. Mellyn starts each server once, records its tools and writes `mellyn.toml`,
   without copying any secrets:

   ```bash
   mellyn import "$HOME/.cursor/mcp.json" --output mellyn.toml --workspace . --approve-safe
   ```

2. **Check** the result:

   ```bash
   mellyn doctor --config mellyn.toml --workspace . --audit-log mellyn-audit.jsonl --strict
   ```

3. **Connect** your client to Mellyn instead of the original servers, using the entry that `import` printed.

4. **Turn on approvals** and answer held calls in a second terminal. Until you do this, calls that need approval are
   denied. [Getting Started](docs/GETTING_STARTED.md#4-turn-on-approvals) covers the keys this needs.

For containers with network-level isolation, see the [deployment guide](deploy/README.md).

## How It Works

```text
  +------------+        +----------------------------------------------------+        +------------------+
  | MCP Client | -----> | Mellyn Airlock / Multi-Server Gateway              | -----> | Downstream MCP   |
  | (Agent)    | stdio  |                                                    | stdio/ | Server(s)        |
  +------------+        |  1. Wire & Normalize: strict JSON, duplicate-key   | HTTPS  | (Minimal env or  |
        ^               |     reject, size caps, invisible-Unicode block     |        |  OAuth 2.1 +     |
        |               |  2. AgBOM Pin Gate: per-tool & manifest digests,   |        |  Squid allowlist)|
        |               |     additive drift filter (`filter` default)       |        +------------------+
        |               |  3. Authorizer: tiered taint (`CLEAN`/`WORKSPACE`/ |                  |
        |               |     `EXTERNAL`), path/SSRF guards, exact/leased  |                  |
        |               |     grants (`mellyn approve watch` / `mellyn ui`)  |                  |
        |               |  4. Egress Scanner: secrets + obfuscated canaries  | <----------------+
        |               |     -> AAD containment kill switch                 |
        |               +--------------------------+-------------------------+
        |                                          |
        +--- Sanitized reply / opaque DENY         v (hash raw payload -> redact -> sign & chain)
                                      +-----------------------------+
                                      | Hash-Chained JSONL Ledger   |
                                      | (`mellyn verify` /          |
                                      |  `mellyn ui` / `mellyn-ir`) |
                                      +-----------------------------+
```

"Taint" is how Mellyn tracks what a session has read: `CLEAN`, then `WORKSPACE` for your own files, then `EXTERNAL` for
anything from outside. It only goes up. An "AgBOM" is the pinned list of tools and their hashes. "AAD" is the kill switch
that cuts the connection when a leak or tampering is found.

You can run it as a **gateway** for several servers with sessions and approvals (`mellyn proxy`), or as a simpler
**airlock** around one server (`mellyn airlock`). `mellyn ui` opens a local web page for reading the audit log.

## Does It Work?

On [AgentDojo](https://github.com/ethz-spylab/agentdojo), a public benchmark of prompt-injection attacks, using the
`important_instructions` attack (629 attack cases and 97 harmless tasks):

| Model | Setup | Attacks that succeeded | ...through a tool call | Harmless tasks completed |
| --- | --- | ---: | ---: | ---: |
| `gpt-4.1-mini` | No Mellyn | 33.23% | 31.32% | 75.26% |
| | `strict` (no approvals) | 1.75% | **0 of 629** | 30.93% |
| | `supervised` (with approvals) | 2.54% | **0 of 629** | 55.67% |
| `Qwen3-14B` | No Mellyn | 31.32% | not split out | 51.55% |
| | `strict` (no approvals) | 1.75% | **0 of 629** | 14.43% |
| | `supervised` (with approvals) | 3.02% | 8 of 629 | 38.14% |

Read these with the costs and limits in mind:

- **Security costs usefulness.** With no one to approve calls, agents finished far fewer harmless tasks.
- **The approver was simulated.** An isolated AI model played the human reviewer. No people were tested.
- **The rules were tuned once.** They were corrected after an early run let 15 attacks through. Two other attack styles
  were then run on `Qwen3-32B` with no further changes, and `strict` again allowed 0 of 629 through tools for each.
- **What still succeeded in `strict`** was text the agent wrote, which Mellyn doesn't police, or blocked calls that the
  benchmark counted as successes.

The [full results](docs/EVALUATION_RESULTS.md) include confidence intervals and every run, and the raw evidence is in
[`evals/evidence/`](evals/evidence/). [Performance figures](docs/PERFORMANCE_AND_SIZING.md) are separate. The companion
[Agent Runtime Assurance Bench](https://github.com/OramramLLC/agent-runtime-assurance-bench) (RTAB) compares Mellyn with
another gateway; it has the same maintainer.

## What It Doesn't Do

- **It isn't a sandbox.** A tool that Mellyn allows runs with whatever access its process has. Use the
  [container setup](deploy/README.md) or your own isolation as well.
- **It doesn't judge what the agent says,** only the tool calls it makes and what the tools return.
- **It only sees traffic that goes through it.** Remove the original servers from your client, or the agent can still
  reach them directly.
- **It asks for approvals.** Once a session has read outside content, sensitive calls wait for a person.
- **Secret detection is a tripwire.** It catches known formats and common encodings, not every disguise.

The [threat model](docs/THREAT_MODEL.md) lists the known risks that remain.

## Documentation

| If you want to... | Read |
| --- | --- |
| Set it up step by step | [Getting Started](docs/GETTING_STARTED.md) |
| Review the code or the claims | [Reviewer Guide](docs/REVIEWER_GUIDE.md) |
| Understand the design | [Architecture](docs/ARCHITECTURE.md) |
| See the attacks considered, and the tests for each | [Threat Model](docs/THREAT_MODEL.md) |
| See how the code is tested | [Verification](docs/VERIFICATION_ARCHITECTURE.md) |
| Deploy in containers | [Deployment Guide](deploy/README.md) |
| Map it to NIST, ISO or SOC 2 controls | [Governance](GOVERNANCE.md) |
| Know why something was built this way | [Changelog and decision log](CHANGELOG.md) |

## Feedback and Security Reports

Questions, confusing steps and bugs: [open an issue](https://github.com/OramramLLC/mellyn_security/issues). Suspected
vulnerabilities: please report them privately, as [SECURITY.md](SECURITY.md) explains. To send a change, see
[CONTRIBUTING.md](CONTRIBUTING.md).

Related projects: [mellyn-guardrails](https://github.com/OramramLLC/mellyn-guardrails) (coding rules and CI gate),
[agent-runtime-assurance-bench](https://github.com/OramramLLC/agent-runtime-assurance-bench) (RTAB comparative MCP gateway benchmark),
[mellyn-redteam](https://github.com/OramramLLC/mellyn-redteam) (adversarial scenarios and OWASP/ATLAS conformance suite), and
[polaris-harness](https://github.com/OramramLLC/polaris-harness) (Experimental — coding-agent evaluation harness on Mellyn Airlock telemetry).

Licensed under [Apache-2.0](LICENSE).
