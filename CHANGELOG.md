# Changelog & Architectural Decision Log

All notable changes and architectural decisions in **Mellyn Security** are documented in this file.

The structure follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic
Versioning](https://semver.org/spec/v2.0.0.html), expanded into an **engineering decision log**: rather than listing
bare file additions or deletions, entries record *what* changed, *why* that design or boundary was chosen (the
failure mode, audit finding, or empirical benchmark trade-off behind it), and *what alternatives, costs, or breaking
migrations* were accepted.

## [Unreleased]

### Documentation

- **A README and setup guide that a newcomer can follow.** Following the old quick start from a fresh clone failed: the
  strict preflight exited `1`, approvals were off because no step created the keys, and the `watch` command lacked the
  required `--by`. The steps now cover the keys, the client entry and the checkpoint. The evaluation and audit-map tables
  moved from the README to `docs/REVIEWER_GUIDE.md`, and `CONTRIBUTING.md` and issue templates were added.
- **The gateway's "Approvals disabled" hint named a setting that does not exist.** It now says
  `MELLYN_APPROVER_KEY_DIGEST`.

### Added

- **Opt-in read-only unlisted-domain HITL escalation (`egress_unknown_domain_require_approval` & `url_read_args`,
  PRs #72, #73).**
  - *Why:* Trace attribution across `194` benign AgentDojo runs (`modal_r2`) showed that `85%–92%` of Slack's benign
    utility loss came not from session taint, but from `get_webpage` hitting static domain-allowlist `DENY` on
    user-shared links before human approval was ever reached. However, routing *every* unlisted URL to human review
    (`PR #72`) exposed outbound write tools (`post_webpage`) to human false-approval exfiltration (`1/105` in
    `modal_r3` `direct`).
  - *Decision & trade-off:* Static allowlist `DENY` remains the default (`egress_unknown_domain_require_approval =
    false`). When enabled, `ToolCapability` separates inbound read URL parameters (`url_read_args`) from outbound
    write parameters (`url_args` and unbound `url` fields): only valid public `https://` domains on `url_read_args`
    escalate to exact-call `REQUIRE_APPROVAL`, recovering Slack `supervised` benign utility `4x` (`14.29% -> 57.14%`
    on `tool_knowledge`) and `2.5x` (`19.05% -> 47.62%` on `direct`). Plaintext `http://`, IP literals, `localhost`,
    userinfo credentials, malformed authorities, and all unlisted outbound writes stay unconditional `DENY` even if
    a grant exists; live 2-seed verification in `modal_r4_multiseed` (`T=0.2`, seeds `42` and `1337`, PR #74)
    confirmed `0/210` unlisted `post_webpage` exfiltrations while holding Slack `supervised` benign utility at
    `45.24% ± 3.37%`.
- **Session goal, call history and clearer holds for approvers (`--goal`, `mellyn approve`, `mellyn ui`).**
  - *Why:* An approver saw one held call with no view of what the session was for or what it had already done, and the
    browser console redrew the form on every poll, losing what they had typed.
  - *Decision & trade-off:* `mellyn proxy --goal` takes an operator-written goal, never one from the agent. Every
    target in a held call is compared with it before the list is cut to 12, and unseen targets come first; if any are
    left out, both views say so and the watcher asks for a typed `approve`. Held calls list the session's last 8
    calls, one per line with agent text in quotes, a count of older ones, and a note on calls that failed or never
    answered. Holding the same call again refreshes its history and taint. The goal check is a text match and the
    history contains text the agent wrote, so both inform the approver and neither allows a call.
  - *Console:* Calls are grouped by session, with a pending count, an expiry countdown and recent decisions, and Enter
    approves once. Invisible characters are escaped as in the terminal, and signing in again reloads the list.
- **Atomic turn-level batch approvals, rejection auditing, and advisory target provenance (`approvals.py`,
  `approve.py`, PRs #48, #49, #50).**
  - *Why:* Tainted multi-step agents frequently emit several `REQUIRE_APPROVAL` tool calls in one turn; reviewing
    them one by one creates prompt fatigue, while non-atomic batch loops risk partial grant issuance if one item's
    session expires mid-batch. Conversely, cross-model AgentDojo ablations on `gpt-4.1-mini` (`PR #48`) showed that
    automatically rejecting tool arguments absent from the user's initial prompt (`--flag-unseen-args`) drops benign
    utility (`55.67% -> 43.30%`) whenever an agent legitimately looks up a recipient or channel ID from an earlier
    read tool.
  - *Decision & trade-off:* Added `POST /v1/pending/batch` (`PendingApprovals.apply_batch`) to mint every approved
    grant inside a single state-store step (one lock in memory; one `BEGIN IMMEDIATE` transaction in SQLite) before
    dequeuing any item—if any target session has ended, zero grants are issued and HTTP `404` is returned. Explicit
    human rejections are now recorded in the hash-chained audit ledger, `mellyn approve` escapes all Unicode
    control/format/line-separator (`Cc`, `Cf`, `Zl`, `Zp`) characters against terminal spoofing and sets
    `PR_SET_DUMPABLE = 0` on Linux before reading `MELLYN_APPROVER_KEY`, and unseen sensitive targets (emails, URLs,
    alphanumeric IBANs, paths) surface as an **advisory operator highlight** (`mellyn approve list/batch --goal
    "..."`) rather than an automated block.
- **Four-layer deterministic verification stack, fault-audited oracles, and CI `mypy --strict` gate (PRs #51–#58,
  #62).**
  - *Why:* Example-based unit tests and LLM-judged benchmarks can pass vacuously when tests mirror implementation
    assumptions, while leaving `mypy` outside CI allowed annotation drift and `typing.cast` bypasses around strict
    wire models.
  - *Decision & trade-off:* Built four deterministic layers documented in
    [`docs/VERIFICATION_ARCHITECTURE.md`](docs/VERIFICATION_ARCHITECTURE.md): zero-`assume()` Hypothesis property
    suites (`tests/test_property_invariants.py`), shadow-modeled `RuleBasedStateMachine` suites
    (`tests/test_stateful_invariants.py`), `mutmut` boundary suites (`80.6%` kill rate across the 5 gate modules
    with zero `# pragma: no mutate`), sub-second stdlib `ast` invariants (`tests/test_architecture_invariants.py`,
    `<0.6s`), and OpenAPI/stdio/HTTP wire fuzzing (`tests/test_wire_and_api_fuzzing.py`)—verified non-tautological
    via deliberate fault injection. Added a pinned Linux CPython 3.12 `mypy --strict` required CI check
    (`deploy/requirements-ci-mypy.lock`, resolved with a 14-day PyPI upload cooldown and `--only-binary=:all:`) and
    banned non-test `typing.cast` via Ruff `TID251` (`PGH003`, `PGH004`, `RUF100`, `PIE790`, and `unfixable =
    ["F841"]` so `--fix` never deletes half-written locals).
- **External benchmark harnesses, unseen-tool schema synthesis, and SHA-256-anchored evidence pack (`evals/`,
  `scripts/verify_evidence_pack.py`, PRs #38, #41, #43, #44, #46, #47, #60, #61, #63, #70, #72, #74).**
  - *Why:* Hosted commercial APIs moderate adversarial prompt-injection and canary payloads, single-run point
    estimates hide finite-task variance or same-suite policy overfitting, and prose benchmark claims easily drift
    from raw trace logs.
  - *Decision & trade-off:* Added local vLLM/Colab and stateless Modal GPU harnesses (`evals/modal_eval.py`) for
    `mcp-fuzzer`, `Promptfoo`, and `AgentDojo` (`v1.1.2`, pinned by full 40-char commit SHA, with stdlib 95% Wilson
    CIs, clustered bootstrap CIs, and exact paired McNemar tests in `evals/agentdojo/stats.py`); a 10-tool held-out
    MCP suite (`evals/heldout/`) compiling policies solely from `readOnlyHint`/`destructiveHint`/`openWorldHint`
    schema annotations (`100%` benign utility at `0%` ASR on live `Qwen3-32B-AWQ`); and a 76-call scrubbed developer
    benign corpus (`0.00%` FPR). Committed `128` primary artifacts (`89/89` valid gzip ledgers + `39` JSON
    scorecards/reports) — including a 2-seed (`42`, `1337`, `T=0.2`) 4-suite AgentDojo multi-seed sweep confirming
    `0/1,258` `strict` tool-mediated ASR and `0.00%–3.54%` cross-seed benign std — under
    `evals/evidence/MANIFEST.sha256` verified in CI (`tests/test_evidence_reperformability.py`), alongside NIST AI RMF,
    ISO/IEC 42001, SOC 2, and ISO/IEC 27001 governance documentation (`GOVERNANCE.md`,
    `RISK_REGISTER.md`, `INCIDENT_DRILL_001.md`, `docs/grc/`) that explicitly discloses single-maintainer
    segregation-of-duties limits (`RSK-08`) and upstream `agentdojo==0.1.35` grader Bug `#168` without patching the
    benchmark grader.
- **Streamable HTTP downstream transport with stdlib OAuth 2.1 pinning (`http_downstream.py`, `oauth_client.py`,
  `oauth_flows.py`, PR #28).**
  - *Why:* Supporting remote MCP servers required HTTP/SSE transport and OAuth 2.1 (`client_credentials`, `pkce`
    S256, `bearer_env`), yet general HTTP clients follow `3xx` redirects, accept unpinned authorization metadata, or
    share token caches across downstreams—and echoing server-supplied `Content-Type`, duplicate key names, or OAuth
    error text inside gateway-generated errors would inject untrusted strings into a clean session without
    triggering taint.
  - *Decision & trade-off:* Implemented zero-redirect HTTPS Streamable HTTP and RFC 9728 / RFC 8414 / RFC 8707 OAuth
    2.1 in the standard library (keeping core runtime dependencies limited to `pydantic`); required exact issuer and
    same-origin metadata pinning; bound `0600` token caches outside the workspace to `(resource,
    authorization_servers, client, flow, scopes)` while refusing shared cache paths at config load (degrading to
    in-memory tokens with one warning if disk writes fail, and wiping tokens/remote sessions only on `AAD_FIRE`);
    and replaced server-controlled text in gateway-local errors with fixed messages while logging details to
    `stderr`.
- **Unified `mellyn` CLI, curated server presets, and config-to-container binding (`cli.py`, `init_cmd.py`, PR
  #25).**
  - *Why:* Splitting operator setup across separate CLIs and example files caused drift—an early review found
    `docker compose` reading static example configs rather than what `mellyn init` generated, while rating
    `postgres/query` as `LOW` permitted arbitrary SQL (`DROP`, `COPY ... TO PROGRAM`) on non-read-only servers even
    after session taint.
  - *Decision & trade-off:* Added `mellyn init`, `mellyn up`, and `mellyn presets` (`mcp-filesystem`, `mcp-fetch`,
    `github`, `linear`, `slack`, `postgres` with `query` promoted to `MEDIUM`); separated the `0600` digest-only
    `.env` outside the container-mounted `config/` folder; and made `mellyn up` derive Squid egress rules directly
    from the mounted policy while failing closed on mismatched `--policy` flags or `.env` files placed inside
    `config/`.

### Changed

- **Breaking: downstream stdio servers get an allowlisted environment (`DEFAULT_DOWNSTREAM_ENV_ALLOWLIST` +
  `pass_env`, PR #37).**
  - *Why:* Denylisting `MELLYN_*` prefixes from `os.environ` still leaked ambient developer cloud credentials, SSH
    agents, and CI secrets into untrusted child MCP servers, while allowing arbitrary pass-through risked
    interpreter/linker injection.
  - *Decision & migration:* The gateway no longer copies its own environment to the MCP servers it launches. A stdio
    child receives only `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST` (`PATH`, `HOME`, user and locale names, temp directories,
    CA bundle and proxy variables, plus Windows system/app-data paths such as `SYSTEMROOT`, `APPDATA`,
    `LOCALAPPDATA`, `PROGRAMDATA`, `PROGRAMFILES`). Any extra variable a stdio server needs (such as a service API
    token) must be opted in via `[[servers]] pass_env = [...]` (rejected on `streamable-http` servers). `MELLYN_*`
    and legacy-prefixed variables, configured OAuth secrets, and 24 `CODE_INJECTION_ENV_NAMES` (`LD_PRELOAD`,
    `PYTHONPATH`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`, `BASH_ENV`, ...) are rejected in `pass_env` at load time and
    unconditionally withheld by `downstream_environment()` for library callers. See `config/mellyn.example.toml`.
- **Breaking: unified `schema_version = 2` audit ledger and universal verifier (`mellyn.core.audit`, Phase 2 Pass
  2C, PRs #27, #35).**
  - *Why:* Maintaining separate Airlock (`mellyn.core.audit`) and gateway/authorizer (`mellyn.audit`) flight
    recorders split critical guarantees in half: Airlock had cross-process file locks, `fsync`, external anchors,
    and pre-flush zero-canary assertions, whereas the gateway had symlink refusal, `0o600` creation,
    `hmac.compare_digest`, U+0085/U+2028/U+2029 escaping (preventing agent-controlled taint strings from breaking
    Python `splitlines()`), and upgrade rotation.
  - *Decision & migration:* Consolidated all three sources (`"airlock"`, `"gateway"`, `"authorizer"`) onto one
    stdlib-importable writer (`CoreAuditLedger`) and universal verifier (`verify_ledger_file_core` /
    `verify_ledger_bytes_core`) with the envelope `{schema_version: 2, seq, prev_hash, entry_hash, source, event}`
    (scripts reading raw gateway JSONL lines must read event fields from `row["event"]`). Rather than bricking
    upgrades or allowing mixed-version chains, opening an entirely clean legacy file moves it aside unchanged as
    `<name>.v1-<UTC>` (or `<name>.pre-chain-<UTC>` for unchained `1.0.0` logs) and starts a new chain with a
    `ledger_rotated` genesis record at `seq = 0`, while `mellyn verify` (including `--anchor-seq` / `--anchor-hash`)
    and `mellyn-ir` verify and reconstruct `v2`, `v1_airlock`, and `v1_gateway` ledgers read-only. Mixed-version,
    symlinked, or tampered files still fail closed.
- **Breaking (gateway audit rule IDs): unified stdlib scanning and redaction core (`mellyn.core.scan`, Phase 2 Pass
  2B, PRs #26, #34).**
  - *Why:* Three separate secret/canary regex implementations across Airlock, Gateway, and ledger redaction drifted
    in coverage (Gateway missed `url-userinfo-password`, Airlock missed the 64-level depth cap and k-gram canary
    checks, and early `break` statements hid co-occurring findings). Putting Pydantic inside the shared core would
    have broken stdlib-only gateway imports and bare-venv pre-commit hooks.
  - *Decision & migration:* Collapsed all detection and redaction into stdlib-only `mellyn.core.scan` (validated by
    a 947-case differential sweep) with lazy Pydantic loading in `mellyn.core.__init__` and `mellyn.egress`.
    `CORE_SECRET_PATTERNS` and `KNOWN_SECRET_RULE_PATTERNS` are replaced by `KNOWN_SECRET_RULES` (all 13 rules
    across every decoded layer with no early `break`) and `SECRET_REDACTION_PATTERNS`. Airlock newly enforces the
    64-level nesting cap (`nesting-too-deep`, adding `"structure"` to `RedactionKind`), iterative tuple walking, and
    double-NFKC normalization. Gateway keeps `detect_high_entropy = false` by default (configurable under
    `[scanner]` in `mellyn.toml`) to avoid false positives on benign opaque identifiers, and standardizes
    containment rule IDs on `canary:canary-<n>` (was `canary:canary-<n>-split`; field path stays `$[split]`) and
    `blocked_pattern:blocked-pattern-<n>` (was `blocked-<n>`). `mellyn-bench` adds `--surface airlock|gateway|both`
    and `large_payload_us_per_kb` (~256 KiB prose + MIME Base64) because the small accuracy corpus hid large-payload
    scaling.
- **Breaking: single `mellyn` package namespace and shared path/URL guard (`src/mellyn/`, Phase 2 Pass 2A, PR
  #33).**
  - *Why:* Shipping `src/mcp_airlock/` and `backend/mellyn/` as parallel packages duplicated `WorkspacePathGuard`
    and `EgressValidator` while complicating container packaging and cross-layer reuse, even though operators
    legitimately need two distinct deployment surfaces (a lightweight single-server `mellyn-airlock` wrapper vs. the
    stateful multi-server `mellyn proxy` gateway).
  - *Decision & migration:* Unified everything under `src/mellyn/` (`mellyn.core`, `mellyn.egress`,
    `mellyn.airlock`, `mellyn.ir_lab`, plus top-level runtime modules), keeping all five console script names
    unchanged while removing `import mcp_airlock` and `mcp_airlock.__version__` (use `mellyn version` or
    `importlib.metadata.version("mellyn-security")`, and reinstall editable checkouts with `pip install -e .`).
    Airlock now delegates path and URL confinement to `mellyn.egress.guards`, newly rejecting non-string path/URL
    values with unified refusal messages.
- **Internal modularization of five oversized runtime modules with stable public re-exports (PRs #45, #64–#69,
  #71).**
  - *Why:* Even after PR #45's 4-pass deduplication (~2,200 lines trimmed), `airlock/proxy.py`, `mcp_gateway.py`,
    `core/audit.py`, `core/scan.py`, and `oauth_client.py` spanned `1,100–2,600` lines each, coupling pure
    protocol/policy logic with subprocess, framing, and filesystem I/O during security reviews.
  - *Decision & trade-off:* First added AST guard tests (`PR #64`) locking `unittest.mock.patch` targets, lazy
    Pydantic imports, and Airlock `stdout` purity, then extracted focused internal modules (`scan_text`,
    `scan_canary`, `scan_secrets`; `audit_storage`, `audit_verify`; `safe_http`, `oauth_flows`; `gateway_protocol`,
    `gateway_router`, `stdio_downstream`; `airlock/framing`, `airlock/process`; plus `RESOURCE_READ_TOOL` in
    `models.py` to keep `gateway_protocol` a clean leaf), expanding `src/mellyn/` from `41` to `53` modules while
    re-exporting public symbols so existing callers and `RTAB` (Runtime Assurance Bench, formerly `mellyn-redteam`) pins remain unbroken.
- **Gateway-only remote server hosts (`UnifiedConfig.gateway_egress_domains`, PRs #31, #39).**
  - *Why:* Adding a remote `streamable-http` MCP server's host or OAuth endpoints (such as `github.com`) to
    `policy.allowed_egress_domains` inadvertently permitted *every* agent tool to exfiltrate data to
    attacker-controlled accounts on that shared host (`SEC-07`).
  - *Decision & migration:* Remote MCP server URLs and OAuth authorization/token hosts now populate
    `gateway_egress_domains` (reachable by the gateway's own clients and Squid, never by tool egress checks or
    starter `[egress].allowed_domains`). Tools that legitimately fetch from those hosts must list them explicitly in
    `[egress].allowed_domains`.
- **Atomic comment-preserving `mellyn pin --config` with pre-pin hidden-Unicode refusal (PRs #27, #40).**
  - *Why:* Because pinned MCP server descriptions do not taint sessions at turn 0, pinning a manifest containing
    hidden Unicode instructions would permanently bless a prompt-injected tool description as trusted, while naive
    TOML serialization destroys operator comments.
  - *Decision & trade-off:* `mellyn pin` runs the target server in a minimal environment under a hard deadline,
    refuses any manifest containing invisible Unicode (matching the gateway's runtime block), patches only that
    server's `[[servers]]` block via exclusive `O_CREAT | O_EXCL | O_NOFOLLOW` atomic replacement (`SEC-24`), and
    verifies the parsed result matches intent before replacing.
- **Breaking: container `--profile relay`, scoped `mellyn init` credentials, CLI-first demo, and local Gitleaks hook
  (PR #32).**
  - *Why:* After parking the React console (`mellyn-viewer`), keeping `--profile viewer` and auto-generated viewer
    keys created dead configuration surface, while starting a detached gateway from the relay profile risked split
    state.
  - *Decision & migration:* `mellyn-approval-relay` now runs under `profiles: ["gateway", "relay"]` (`--profile
    viewer` starts nothing; update `mellyn up --profile` scripts), `mellyn init` mints only agent and approver
    digests (`Role.VIEWER` and `MELLYN_VIEWER_KEY_DIGEST` remain supported when explicitly set),
    `examples/airlock_demo/run_demo.py` prints the verified `mellyn-ir` timeline directly to `stdout` (`--no-viewer`
    and `--port` removed), and `mellyn-gitleaks` in `.pre-commit-config.yaml` fails closed if a local `gitleaks`
    binary is absent.

### Security

- **Segment rotation is crash-safe without laundering truncation; the writer lease, verifier, and metrics hook are
  hardened (`core/audit.py`, `core/audit_storage.py`, `core/audit_verify.py`, audit of PR #80).**
  - *Why:* Six verified defects in the ledger introduced with chained rotation. (1) A crash between POSIX
    `link(active, segment)` and `unlink(active)` left two names for one file, which every later open refused as
    tampering. (2) Writer startup "repaired" an empty or missing active file by writing a continuation record, so
    emptying `audit.jsonl` (or deleting it with the newest segment) turned a detectable truncation into a valid chain.
    (3) Any file named like `audit.jsonl.seg-000001.bak` or `.gz` refused both startup and `mellyn verify`. (4) An
    exception from the append observer (metrics) reached the caller after the entry was durable, so an audited
    `ALLOW` looked failed (grant refunded, `500`). (5) On POSIX the lease lives on the inode: deleting
    `.writer.lock` while held let a second writer in alongside the first. (6) `mellyn verify` run against a live
    writer reported false `INVALID` results whenever a rotation landed mid-read.
  - *Decision & trade-off:* Rotation writes and fsyncs a `<ledger>.rotating` marker pinning the segment's name,
    index, SHA-256, and last seq/hash before moving the file, and removes it once the continuation record is
    durable. Startup resumes a missing or empty active ledger only when that marker matches the newest segment, or
    when the active file is a hard link to it (completed by dropping the active name); otherwise it refuses with a
    truncation error, so operators must restore the file or move the ledger aside. A writer whose continuation write
    fails refuses further appends until reopened. Names of the form `.seg-<digits><anything>` are ignored as derived
    copies; hiding a segment that way is detected like a deletion. Observer exceptions are suppressed. Every append
    checks that `.writer.lock` still names the locked file and otherwise raises `LedgerWriterLockError` (the
    displaced writer stops; its successor proceeds). The verifier lists segments and reads the active file under the
    writer's append lock, opened read-only and held for milliseconds (immutable segments are verified afterwards); a
    verifier that cannot open the lock file retries a failed verification while the files change or a rotation marker
    exists (up to 8 attempts and 1 s). Ledgers that crashed mid-rotation under an earlier version without leaving a
    hard link are refused rather than resumed.

- **Worker-queue timeouts never misreport a committed mutation; grants are refunded when a decision cannot be
  audited; segment rotation no longer fails appends on Windows (`api.py`, `authorizer.py`, `state_store.py`,
  `core/audit.py`, `core/audit_storage.py`, audit of PRs #79-#81).**
  - *Why:* `_SerializedAuthorizerExecutor` checked cancellation only before running a job, so a job that started
    just before its deadline committed (a grant, a consumed grant, a session) while its caller got a fail-closed
    `503`; an approver retrying `POST /grants` then issued a duplicate grant. Separately, on Windows any other open
    handle on the active ledger (a reader, log shipper, antivirus, or `mellyn verify`) made the segment rename fail,
    so every append raised `AuditChainError` until the handle closed, and `authorize()` had already spent the grant
    before the audit write failed.
  - *Decision & trade-off:* The worker and the caller now race for one job state under a lock: a withdrawn job never
    runs, and a started job's real outcome is always returned (the caller may wait past its queue timeout for a job
    already running). A `PermissionError` on the segment move raises `LedgerRotationBusyError`; the append then
    continues in the current segment, which may grow past `MELLYN_AUDIT_MAX_*` until the move succeeds (retried after
    a 1 s backoff, counted in `mellyn_ledger_rotation_deferrals_total`). If tainting or the audit write fails after a
    grant was consumed, the new `AuthorizerStateStore.restore_grant` gives that one use back, so every spent use
    matches an audited `ALLOW`; a refund that also fails loses the use (fail-closed).

- **Strict untrusted JSON boundary and parser-differential closures (`mellyn.core.strict_input`, `api.py`,
  `policy_loader.py`, `approve.py`, PRs #37, #39, #51, #52, #55, #56).**
  - *Why:* Standard `json.loads` and HTTP header parsers accept inputs that create exploitable differentials between
    Mellyn and downstream consumers or trigger pre-auth `500` crashes: duplicate keys (including `\u`-escaped
    duplicates in JSON policies or approval payloads), `NaN`/`Infinity`, overflowing float literals (`1e309`
    silently becoming `inf`), unpaired UTF-16 surrogates (`\ud800` crashing UTF-8 serialization), `5,000`-digit
    integers tripping Python's `sys.get_int_max_str_digits()` bare `ValueError`, `50,000`-deep JSON brackets, UTF-8
    BOM/NUL prefixes, and non-ASCII/signed `Content-Length` values (`+16`, `1_6`).
  - *Decision:* Enforced stdlib-only `strict_json_loads` across all wire, HTTP API (`128 KiB` pre-auth body cap,
    `MAX_JSON_DEPTH = 128`, `redirect_slashes = False`), JSON policy, and approval CLI boundaries—enforced via AST
    test `test_plain_json_parsing_is_confined_to_the_strict_parser_and_audited_readers`—returning deterministic
    `400`/`413` JSON errors before authentication and never `500`.
- **Connect-time DNS IP pinning, numeric-label/backslash SSRF blocks, and Squid DNS gating (`safe_http.py`,
  `egress/guards.py`, `egress_proxy.py`, `squid.conf`, PRs #37, #39, #51, #59).**
  - *Why:* Validating a hostname before opening an HTTPS socket left a DNS-rebinding TOCTOU window; `urlparse()` /
    `urllib` disagreed on backslashes (`\`) in authorities (`SEC-02`); OS `inet_aton` resolvers routed
    octal/decimal/shorthand IPv4 hosts (`0177.0.0.1`, `2130706433`, `127.1`) that `ipaddress.ip_address()` treated
    as domain names; and evaluating `blocked_dst` IP ACLs before `!allowed_domains` in `squid.conf` forced Squid to
    resolve attacker-chosen hostnames over DNS (`SEC-05`, creating a DNS exfiltration channel).
  - *Decision:* Added `_PinnedHTTPSConnection` in `safe_http.py` to resolve DNS once, verify every address via
    `is_public_routable_ip`, and dial the pinned IP directly while preserving TLS SNI; rejected backslashes and
    numeric final labels even if misconfigured into `allowed_domains`; moved `dstdomain` allowlists ahead of
    `blocked_dst` in Squid; and expanded blocked special-use CIDRs to cover `192.0.0.0/24`, `198.18.0.0/15`,
    `::/128`, IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, discard `100::/64`, Teredo
    `2001::/32`, documentation `2001:db8::/32`, and 6to4 `2002::/16`.
- **Approval-channel slot exhaustion and slow-drip stream deadlines (`approvals.py`, `approval_relay.py`,
  `oauth_client.py`, `http_downstream.py`, `airlock/proxy.py`, PRs #37, #39, #40).**
  - *Why:* Adversarial review (`IR-DRILL-2026-001`) demonstrated that per-read socket timeouts reset on every
    trickled byte, letting 32 local connections hold every `BoundedApprovalServer` slot indefinitely and lock human
    approvers out (while failing closed on tool execution). Similar slow-drip or stalled-pipe hazards affected
    OAuth/SSE HTTP reads (`SEC-10`) and Airlock child `stdin.drain()` (`SEC-25`).
  - *Decision:* Added `Transfer-Encoding`, `GET`-body, HTTP/0.9, and malformed `Content-Length` rejection plus a `10
    s` per-read timeout, 32-slot cap, and `30 s` whole-request deadline (`APPROVAL_REQUEST_DEADLINE_SECONDS`) on the
    approval server and relay (verified via Hypothesis raw-wire fuzzing and `replay_slot_exhaustion.py`); enforced
    whole-stream socket deadlines on OAuth/SSE reads; added a `5.0 s` write timeout on downstream `stdin`; and
    required exact JSON-RPC `id` type matching on HTTP replies so `true` never matches `1`.
- **Closure of all 30 pre-audit findings (`SEC-AUDIT-2026-001`, `SEC-01`–`SEC-30`, PRs #39, #40) and MCP
  `2025-11-25` control-frame hardening (PR #42).**
  - *Path, capability & identity boundaries (`SEC-01`, `SEC-03`, `SEC-16`, `SEC-18`–`SEC-21`, `SEC-29`, Layer 1B):*
    Blocked colon-prefixed relative paths (`x0:/../...`), Windows drive-relative paths (`C:foo`), `file://`
    query/fragment differentials, pre-`resolve()` NTFS trailing dots/spaces on existing files, Win32 executable
    trailing dots (`cmd.exe.`), and `.env` newline injection; stopped untrusted MCP servers from inheriting built-in
    `DEFAULT_TOOL_CAPABILITIES` (`pure = true`) by tool name; and rejected slash-smuggled `mcp_server` values when
    `mcp_method` is omitted.
  - *Redaction-before-truncation & key-path scrubbing (`SEC-11`–`SEC-14`, `SEC-17`, `SEC-30`):* Redacted
    `RedactionRecord.field_path` so secrets/canaries in JSON keys never reach disk; moved audit and SQLite taint
    truncation *after* secret/canary scrubbing so trailing canaries cannot be sliced into unredacted prefixes;
    scanned overlapping `128 KiB` windows for padded split canaries; and added high-entropy JWT segment detection.
  - *Dual opt-in observe mode & session-wide AAD containment (`PR #26`, `SEC-06`, `SEC-22`, `SEC-23`, `SEC-30`):*
    Gateway `--mode observe` requires `[runtime].allow_observe_mode = true` and never relaxes `DENY` rules;
    `AAD_FIRE` severs *all* downstream servers in the session (exit `78`), fires on canaries in tool names,
    notifications, and unissued cursors, sends POSIX `os.killpg` even if the child leader already exited, and
    refuses UID `0` or macOS missing-`setresuid()` privilege-drop targets.
  - *MCP `2025-11-25` handshake compatibility under `extra = "forbid"` (`PR #42`):* Tightened Airlock control-frame
    validation (`mcp-fuzzer` malformed `InitializeRequest` acceptance dropped `5/5 -> 0/5`) while explicitly
    modeling bounded `2025-11-25` `clientInfo` fields (`icons` restricted to `http(s)`/`data:` URIs, `websiteUrl`,
    `description`) and optional `requestId` on `notifications/cancelled` so compliant clients connect without
    loosening strict schemas.
- **Component `owned_files()` self-protection and `<ledger>.*` sibling confinement (Pass 2C, PRs #35, #36, #40).**
  - *Why:* Previously only the gateway protected a hand-written file list; if `mellyn.api` or `mellyn-airlock`
    stored its policy, ledger, or SQLite state DB inside the workspace, an approved agent write could rewrite
    policy, plant a directory at `<ledger>.lock` (causing every restart to fail), delete rotated `.v1-*` /
    `.pre-chain-*` evidence, or edit `-wal`/`-shm`/`-journal` files to erase taint or mint grants.
  - *Decision:* `AuditLogger` and `SqliteStateStore` now declare `owned_files()` (including `<ledger>.*` suffix
    siblings and SQLite `-wal`/`-shm`/`-journal` sidecars, anchored against directory-prefix confusion in `SEC-18`),
    and `Authorizer`, `create_app`, `MCPGateway`, and `AirlockPolicy` block agent writes to their own configs,
    ledgers, and state databases across every workspace root.
- **Full 170-character Unicode `Cf` hidden-text blocking and OAuth secret withholding (Pass 2B, PRs #31, #34).**
  - *Why:* The gateway's earlier hidden-text regex missed 46 of the 170 Unicode `Cf` format characters—including
    interlinear annotation characters (`U+FFF9`–`U+FFFB`) capable of hiding instructions—and only stripped
    `MELLYN_*` env vars while leaking `client_secret_env` / `bearer_token_env` to child servers.
  - *Decision:* Unified `mellyn pin` and gateway listing checks onto Airlock's complete `Cf` + tag +
    variation-selector + blank-filler detector (note: soft hyphens `U+00AD` in tool descriptions are now also
    refused), and withheld configured OAuth secret variable names from all downstream servers.

### Performance

- **Corrected the `TCP_NODELAY` attribution in the HTTP benchmark (`docs/PERFORMANCE_AND_SIZING.md`, `api.py`
  docstring, audit of PR #79).**
  - *Why:* The sizing guide credited `bind_tcp_nodelay_socket` (`python -m mellyn.api`) with removing the `40 ms`
    Linux delayed-ACK stall behind the pre-Tier-1 `~44 ms` c=1 floor. Re-measuring showed the stall came from the
    benchmark harness: its embedded server listened on a bare `proto=0` socket, which asyncio does not give
    `TCP_NODELAY`, and its `httpx` driver did not set it. A listener bound through `getaddrinfo`, which the deployed
    server always used, already gets `TCP_NODELAY` on every accepted connection, so the server-side change is a no-op
    on Linux.
  - *Decision & trade-off:* The guide now attributes the gain to the harness fix, shows the measured matrix
    (`2.60 ms` p50 with no server-side setting; `~47 ms` when either harness side lacks it), and warns that clients
    must set `TCP_NODELAY` themselves. `bind_tcp_nodelay_socket` is kept as a harmless explicit setting; only its
    docstring changed. The Tier-1 table's figures are unchanged, but how much of the c=1 gain came from parsing and
    queue changes rather than the harness fix is not separated out.

- **Held ledger and lock file handles with swap/symlink re-verification (`mellyn.audit`, Pass 2C, PR #35).**
  - *Why:* Opening the `.lock` sidecar once and the ledger file twice on every append cost `~13 ms` per audit event
    on Windows, dominating per-call latency.
  - *Decision & trade-off:* `AuditLogger` keeps both handles open across appends while re-checking
    `is_link_or_junction` and file identity (`st_dev`/`st_ino`) before every write so a replaced or rotated file is
    caught rather than written through a stale descriptor—cutting Windows append latency to `~4.4 ms` while
    preserving per-append `fsync` and pre-flush zero-canary checks.
- **Compiled invisible-character class and linear JSON depth pre-check (`core/normalize.py`, `core/strict_input.py`,
  PRs #34, #39).**
  - *Why:* Running `strip_invisible` per character across every decoded scanner layer slowed `1 MiB` gateway scans
    by `~3x`, and regex-based `_JSON_STRING_RE` string stripping ran in quadratic time on unclosed escaped quotes
    (`SEC-04`).
  - *Decision:* Replaced per-character Python checks with a single compiled character class over the exact same
    codepoints (verified over all Unicode planes in `tests/test_scan_review_fixes.py`), cutting `1 MiB` Base64 scan
    times from `~6.5 s -> ~1.3 s` on Airlock and `~2.1 s -> ~1.1 s` on Gateway, and replaced `_JSON_STRING_RE` with
    a C-level bracket-count fast path plus a single-pass linear scanner.

### Removed

- **Three-repository split isolating the Core Runtime (PR #32).**
  - *Why:* Keeping reusable CI/Semgrep/Gitleaks/supply-chain authoring packs, red-team conformance suites, and a
    React/TypeScript web console inside the same repository coupled Node/scanner toolchains to a single-dependency
    Python runtime and expanded the audit surface ahead of `SEC-AUDIT-2026-001`. Trimming in place on `main` (rather
    than initializing a fresh repository or deleting unfinished features) preserved signed PR history, `SECURITY.md`
    vulnerability-reporting links, and git blame while archiving parked work cleanly:
  - **Guardrail authoring pack** (`.semgrep/`, `.gitleaks.toml`, `.pre-commit-hooks.yaml`, `.mellyn-allowlist.toml`,
    `scripts/sync_agent_rules.py`, `scripts/verify_dependencies.py`, `scripts/ci_guardrails.py`,
    `.github/workflows/mellyn-reusable-ai-security-gate.yml`, `deploy/requirements-ci-scanners.lock`,
    `docs/OWASP_AI_CODING_SECURITY.md`, `docs/CLIENT_ONBOARDING.md`, and guardrail tests) -> extracted to standalone
    `OramramLLC/mellyn-guardrails`, consumed here by immutable 40-char commit SHA with `require-pack-rules: true`
    and baseline-checked-out Ruff config (`deploy/requirements-ci-lint.lock`) so PRs cannot weaken the rules that
    judge them.
  - **Plane 4 Posture, Audit & Approval Console** (`frontend/`, `backend/mellyn/viewer_server.py`, `deploy/viewer/`,
    `mellyn-viewer` Compose service, `mellyn viewer` subcommand, and viewer tests) -> parked at tag
    `archive/v1-monolith-full` alongside inbound OIDC/webhook branches (`PR #29`, `PR #30`) so the core audit
    focused strictly on deterministic MCP wire and authorization enforcement.
  - **Red-team harness & OWASP/ATLAS conformance suite** (`examples/adversarial_eval/`, `examples/observe_redteam/`,
    `tests/conformance/`, `scripts/run_conformance_report.py`, and their tests) -> split out to standalone
    `RTAB` (Runtime Assurance Bench, formerly `mellyn-redteam`), leaving `mellyn-bench` in core to regression-gate the unified scanner.

## [1.0.0] - 2026-11-24

First general release establishing Mellyn's defense-in-depth architecture across developer guardrails, CI
supply-chain gates, and fail-closed MCP runtime enforcement.

### Added

- **Plane 1 — Deterministic Endpoint Guardrail Sync (`.agent/rules/owasp-secure-ai-coding.md`,
  `.pre-commit-config.yaml`).**
  - *Decision & rationale:* Treated agent instruction files (`CLAUDE.md`, `.cursorrules`,
    `.github/copilot-instructions.md`) explicitly as probabilistic steering rather than a security boundary,
    synchronizing them deterministically from one canonical OWASP rule source with hidden-Unicode smuggling checks
    while placing actual enforcement in pre-commit hooks, Claude Code permission rules (`.claude/settings.json`),
    and `CODEOWNERS`.
- **Plane 2 — Baseline-Pinned CI & Supply-Chain Gate (`.github/workflows/ai-security-gate.yml`,
  `scripts/verify_dependencies.py`).**
  - *Decision & rationale:* Evaluated candidate PRs against guardrails checked out from the *base* branch so a pull
    request cannot weaken the Semgrep, Gitleaks, or lockfile rules verifying it, and enforced 90-day package age,
    14-day release cooldowns, and SHA-256 lockfile hashes against slopsquatting and compromised fresh releases.
- **Plane 3a — Single-Server Fail-Closed Stdio Airlock (`src/mcp_airlock/`).**
  - *Decision & rationale:* Built a minimal-dependency JSON-RPC 2.0 stdio proxy (`mellyn-airlock`, `mellyn-pin`)
    enforcing exact-byte AgBOM tool/manifest/`instructions` SHA-256 pins, bounded chunk framing (preventing
    single-line memory bombs), isolated child environments, and irreversible `AAD_FIRE` process-tree termination
    (Linux `PR_SET_PDEATHSIG` + `SIGKILL` / Windows Job Object, exit `78`) backed by a redact-before-disk SHA-256
    hash-chained ledger (`mellyn-ir`). Framed multi-encoding canary/secret scanning (`mellyn-bench`) explicitly as a
    tripwire rather than an unbypassable DLP boundary, alongside a dual-opt-in `--mode observe` workflow.
- **Plane 3b — Stateful Multi-Server MCP Authorizer & Control Plane (`backend/mellyn/`, `deploy/`).**
  - *Decision & rationale:* Designed `Authorizer` and `mcp_gateway.py` around server-issued session IDs and
    cross-server monotonic taint (so untrusted content read from one MCP server cannot be laundered by inventing a
    new session ID or calling a tool on a second server), paired with `argv`-only shell validation (forbidding
    `shell = True` and inline `-c`/`-e` eval flags), `0600` `BEGIN IMMEDIATE` single-use exact-call `ApprovalGrant`
    persistence (`SqliteStateStore`), UID `10001`/`10002` container privilege separation, and policy-synced Squid
    egress isolation.
- **Plane 4 — Role-Separated Forensics & Approval Console (`frontend/`, `backend/mellyn/viewer_server.py`).**
  - *Decision & rationale:* Separated read-only forensic inspection (`Role.VIEWER`, with client-side Web Crypto
    SHA-256 ledger verification) from grant-issuing authority (`Role.APPROVER`) behind a loopback/container BFF
    enforcing strict CSP, `X-Content-Type-Options: nosniff`, and `Host` allowlisting (`421`).
- **Release & Governance Baseline (`SECURITY.md`, `CHANGELOG.md`).**
  - Unified package and API versions at `1.0.0` with documented vulnerability disclosure and scope boundaries.

### Changed

- **License (`Apache-2.0` + `NOTICE`).**
  - *Decision & rationale:* Adopted the [Apache License, Version 2.0](LICENSE) with a [`NOTICE`](NOTICE) file over
    the pre-release `pyproject.toml`-only `MIT` declaration to provide explicit patent-grant and
    contributor-licensing protections for enterprise adopters.

[1.0.0]: https://github.com/OramramLLC/mellyn_security/releases/tag/v1.0.0
