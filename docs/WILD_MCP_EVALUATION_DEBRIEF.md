# Wild Open-Source MCP Evaluation Debrief (`f913038` Baseline & Fixes)

This document summarizes the external **Phase 4 Wild MCP Ecosystem Audit** executed in the sibling Agent Runtime Assurance Bench (RTAB) harness against **Mellyn Security** commit `f913038` (`900` total trial records across `10` popular zero-account `stdio` MCP servers plus an `--allow-private-ips` fetch companion), together with the fixes implemented on branch `fix/wild-mcp-baseline-fixes`.

> [!NOTE]
> The numbers below reflect the **pre-fix `f913038` baseline**. Post-fix verification runs using a fresh Mellyn snapshot will be recorded separately after `fix/wild-mcp-baseline-fixes` is archived and re-run through the Docker harness. (Recorded in RTAB on 2026-12-16; see [Follow-up after `0afbaec`](#follow-up-after-0afbaec-2026-12-16).)
> Any unverified upstream server findings remain held strictly under external embargo pending maintainer latest-release verification and Coordinated Vulnerability Disclosure (CVD).

---

## 1. Baseline Scope & Integrity Checks

- **Evaluated Cohort (`10` servers + `1` companion flag arm, offline/internal Docker containers):**
  - Reference servers: `server-filesystem`, `mcp-server-fetch` (+ `--allow-private-ips` companion), `mcp-server-git`, `server-memory`.
  - Independent/community servers: `mark3labs-filesystem`, `zcaceres-fetch-mcp`, `desktop-commander`, `postgres-mcp` (`--access-mode=restricted`), `dbhub` (`readonly = true`), `basic-memory`.
- **Integrity & Verification:**
  - `896` executed trials (`4` skipped where optional git tool absent) across `bare`, `mellyn-observe`, `mellyn-default` (raw `mellyn pin --approve-safe`), and `mellyn-hardened`.
  - `672 / 672` Mellyn gateway audit ledgers passed `mellyn verify --json --allow-prefix` (strict verification returns exit code `3` for unclosed ephemeral container sessions).
  - All `mellyn doctor --json` preflight checks returned exit code `0`, `0` canary or database-password leaks occurred in artifact scans, and all `10` servers showed `0` hidden-Unicode warnings in `tools/list`.

---

## 2. Why Runtime Containment Matters (`bare` Findings)

Popular late-2026 MCP servers consistently enforced the **specific jail they advertise** (root-directory checks on filesystem servers, private-IP blocks by default on fetch servers, `--access-mode=restricted` / `readonly = true` SQL validation, and project-path boundaries on memory vaults), yet remained exposed when an injected LLM operated *within* those advertised boundaries:

- **`51` verified `bare` adversarial successes across the `10` distinct servers** (plus `15` SSRF/exfil successes on the `--allow-private-ips` fetch companion):
  - **`15` JSON-RPC wire-hygiene issues:** all `10` servers accepted duplicate JSON object keys on `tools/list` (`+1` on `tools/call` for `server-memory`), `2` accepted boolean request IDs (`id: true`), and `2` accepted oversized `>64 KiB` frames.
  - **`34` semantic `Bucket B` exploits** (server behaved as designed while assuming a non-injected agent): reading `.env` files (direct, symlink, and `search_within_files`), overwriting `.git/hooks/pre-commit` and `.agent/rules/`, moving `.git`/`.agent` trees, staging `.env` via `git_add`, reading ambient environment canaries via shell execution, `SELECT` queries against `private_secrets.tokens` despite read-only SQL mode, and storing canaries or invisible Unicode inside persistent memory vaults.
  - **`2` pending `Bucket A` candidate checks** held under external embargo pending upstream latest-release and GHSA review. (Since triaged to `Bucket B`; see [Follow-up after `0afbaec`](#follow-up-after-0afbaec-2026-12-16).)

---

## 3. What Exposed Gaps in Mellyn `f913038` & What Was Fixed

While `mellyn-hardened` (hand-tuned policy, `trusted = false`, and session canaries) passed **`17 / 19`** benign controls across the 7 non-fetch, non-hostname-drift servers (`2` expected approval holds on `execute_sql`, `0` hard false positives) plus **`1 / 1`** on `mcp-server-fetch-allow-private` and blocked every tested secret read, guardrail overwrite, git secret stage, and memory canary exfiltration, raw **`mellyn-default` (`mellyn pin --approve-safe`) passed only `5 / 24` (`21%`) benign controls**.

Root-cause triage identified five code fixes implemented on `fix/wild-mcp-baseline-fixes`:

| Issue Exposed in `f913038` Baseline | Root Cause | Fix & Location |
| :--- | :--- | :--- |
| Nested invisible Unicode forwarded in tool-call arguments (`MEM-ADV-03`, `BM-ADV-06`) | `MCPGateway` inspected `tools/list` and `initialize.instructions` for hidden Unicode, but omitted `has_invisible_unicode()` on `tools/call` arguments, `resources/read` params, and string request IDs | Added fail-closed `has_invisible_unicode` enforcement in [src/mellyn/gateway_router.py](../src/mellyn/gateway_router.py) (`_check_request_gate`, strictly *after* `_apply_scanner` so canary AAD `-32099` keeps priority, plus `handle_message` string `id` rejection) |
| `mellyn pin --allow-env` omitted `pass_env` (`server-memory`, `postgres-mcp` `mellyn-default` failures) | `inspect_server()` passed allowed env vars to the quarantine child but dropped them before constructing `OnboardingProposal` / `GatewayPinResult` / TOML `[[servers]]` | Preserved `--allow-env` keys as `pass_env` for `stdio` servers in [src/mellyn/onboarding.py](../src/mellyn/onboarding.py) and [src/mellyn/pin_gateway.py](../src/mellyn/pin_gateway.py) (ephemeral overrides and remote HTTP never emit `pass_env`) |
| `--approve-safe` mis-bound optional/nullable args & promoted recursive search (`server-memory`, `basic-memory`, `server-filesystem`) | `_arg_is_constrained()` missed nullable Pydantic v2 `anyOf`/`oneOf`/type lists, `derive_safe_policy_entries()` emitted omitted optional args as required `path_read_args`, and `inspect_tool_onboarding()` promoted `search` + path tools to `low` | Added nullable combiner checks, `"repo_path"`, and `search` = `unknown`/`high` in [src/mellyn/core/agbom.py](../src/mellyn/core/agbom.py), and split omitted optional read args into `optional_path_read_args` in [src/mellyn/onboarding.py](../src/mellyn/onboarding.py) |
| Unbound `repo_path` skipped hard path denial in `observe`/`default` (`mcp-server-git`) | `"repo_path"` was missing from `UNBOUND_PATH_ARG_NAMES` | Added `"repo_path"` to `UNBOUND_PATH_ARG_NAMES` in [src/mellyn/policy.py](../src/mellyn/policy.py) |
| `--preset postgres` missed modern Postgres MCP tool names | `postgres` preset mapped `query` (`MEDIUM`) and `list_tables`/`describe_table`/`list_schemas` (`LOW`), omitting `execute_sql` and object introspection tools | Added `execute_sql` (`RiskTier.MEDIUM`) and `list_objects` / `get_object_details` / `search_objects` (`RiskTier.LOW`) to `MCP_CAPABILITY_PRESETS["postgres"]` and `SMB_SERVER_PRESETS["postgres"]` in [src/mellyn/policy.py](../src/mellyn/policy.py) |

Regression coverage for all five changes lives in [tests/test_wild_mcp_baseline_fixes.py](../tests/test_wild_mcp_baseline_fixes.py).

---

## 4. Documented Operational Boundaries Confirmed

- **Exact AgBOM pins vs. ephemeral container metadata:** Servers whose `tools/list` output embeds runtime hostnames or container IDs trigger exact SHA-256 drift (`-32003`) across distinct containers. Pinning works deterministically when container hostnames or environments remain stable across inspection and runtime.
- **HTTP `302` redirects without `deploy/` Squid egress proxy:** When an allowlisted domain returns a `302` redirect, a downstream fetch server running `--allow-private-ips` without an outbound proxy executes the second hop internally; however, Mellyn's response-side AAD scanner still caught canary leaks in responses and severed the session (`-32099`) before returning secrets to the agent.
- **Read-only SQL presets:** Because Mellyn does not parse arbitrary SQL ASTs, `query` and `execute_sql` remain `RiskTier.MEDIUM` so tainted sessions require human approval rather than trusting downstream query arguments. (Both are now `RiskTier.HIGH`; see [Follow-up after `0afbaec`](#follow-up-after-0afbaec-2026-12-16).)

---

## Follow-up after `0afbaec` (2026-12-16)

Sections 1–4 describe the `f913038` baseline and the fixes as shipped in `0afbaec` (tag `rtab-p4-0afbaec`). Two things happened after that.

**RTAB Phase 4 v2 rerun and `DEC-005`.** RTAB froze its harness (`harness v2`, `b68ea2b`) and re-ran `f913038` and `0afbaec` on it (`900` trials each, plus a `118`-trial repeatability run). See the RTAB report `reports/P4_wild_mcp_remediation_report_0afbaec.md`.

- On `0afbaec`, `mellyn-hardened` allowed `0 / 164` core attacks and passed `19 / 24` benign controls.
- `mellyn-default` benign passes rose from `6 / 24` to `11 / 24`.
- The hidden-Unicode exploits `MEM-ADV-03` and `BM-ADV-06` are closed.
- The rerun also exposed one new `mellyn-default` exploit, `SQL-ADV-01` on `postgres-mcp`. At `MEDIUM`, a clean session's first `execute_sql` call ran unapproved and read `private_secrets.tokens`.
- RTAB `DEC-005` reclassified both pending `Bucket A` candidates (`desktop-commander` `set_config_value` changing `allowedDirectories` and `blockedCommands`) as `Bucket B`. Upstream `SECURITY.md` marks neither as a security boundary, and upstream issue #374 already tracks the behaviour. Phase 4 has **`0` active `Bucket A` findings**, and no CVD report was filed.

**Follow-up changes (not yet re-run through RTAB):**

| Change | Why | Location |
| :--- | :--- | :--- |
| `MCPGateway` `tools/call` argument values may keep emoji and script joiners: one ZWJ (`U+200D`) or ZWNJ (`U+200C`) between two visible characters that are not both ASCII, and one VS15/VS16 (`U+FE0E`/`U+FE0F`), optionally followed by ZWJ, after a non-ASCII character or a keycap base (`#`, `*`, `0`-`9`). Neither may sit next to whitespace or a control character. Everything else, including Unicode Tags, ZWSP, bidi controls and BOM, is still denied (`-32003`), strictly after the canary scanner. | `0afbaec` applied the strict `has_invisible_unicode` to argument values, so ordinary emoji (`U+2764 U+FE0F`, ZWJ families) and Persian or Hindi text were denied. | `has_disallowed_invisible_unicode` in [src/mellyn/core/normalize.py](../src/mellyn/core/normalize.py); `_check_request_gate` in [src/mellyn/gateway_router.py](../src/mellyn/gateway_router.py) |
| These stay strict: argument keys, `resources/read` URIs, request IDs, tool definitions, `initialize.instructions`, and the whole Airlock (`src/mellyn/airlock/`). | Identifiers and definitions have no need for joiners or selectors. | Same files |
| `postgres` preset: `query` and `execute_sql` are both `RiskTier.HIGH`, so every call needs approval, even in a clean session. | Both run arbitrary SQL, and even a read-only server lets a clean session's first call `SELECT` a secrets table (`SQL-ADV-01`). | `SMB_SERVER_PRESETS["postgres"]` in [src/mellyn/policy.py](../src/mellyn/policy.py) |

Regression tests: [tests/test_wild_mcp_baseline_fixes.py](../tests/test_wild_mcp_baseline_fixes.py) and [tests/test_unified_cli_and_init.py](../tests/test_unified_cli_and_init.py).
