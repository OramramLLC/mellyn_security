# Mellyn Security — Verification Architecture & Invariants

Mellyn does not claim "perfect security" or rely on LLM-judged evaluations to verify runtime enforcement gates. Every deterministic trust boundary in `src/mellyn/`—wire deserialization, Unicode/canary scanning, egress validation, workspace path containment, AgBOM tool-manifest pinning, monotonic session taint, human approval grants, and the `AirlockProxy` circuit breaker—is verified through four orthogonal, reproducible layers.

To prevent tautological tests (where AI-authored tests merely mirror AI-authored implementation bugs), test oracles are constructed independently of production helpers and audited via **deliberate live fault injection** against `src/mellyn/`.

---

## 1. Defense-in-Depth Verification Stack

| Layer | Suite / Mechanism | Target Surface | Determinism, Coverage & CI Gate |
| :--- | :--- | :--- | :--- |
| **Layer 1A: Stateless Property Fuzzing** | [`tests/test_property_invariants.py`](../tests/test_property_invariants.py) (Hypothesis `@given`, zero `assume()`) | Canonical JSON wire equivalence, duplicate-key & non-finite rejection, 11 canary encodings, invisible/bidi/tag Unicode tightening, DNS/IP egress, symlink/ADS path guards, batch-approval atomicity, tamper-evident audit hash chains | `derandomize=True`; fails closed in CI if Hypothesis is missing (`MELLYN_REQUIRE_API_TESTS=1`) |
| **Layer 1B: Stateful Machine Fuzzing** | [`tests/test_stateful_invariants.py`](../tests/test_stateful_invariants.py) (`RuleBasedStateMachine` + independent shadow models) | `Authorizer` + `PendingApprovals` (monotonic taint, exact 5-tuple grant conservation, boundary TTL expiry, session eviction, interleaved faulty batches) and `AirlockProxy` (irreversible `AAD_FIRE` latch, AgBOM discovery gates, stdio purity) | `60` traces × `35` transitions default (`12` × `18` under `HYPOTHESIS_PROFILE=mutmut`); synthetic clock on `AuthorizerStateMachine`; in-process async watchdog on `AirlockProxyStateMachine` |
| **Layer 2: Scoped Mutation & Boundary Suites** | `mutmut 3.8.1` (scoped verification pass) + `tests/unit/test_*_boundaries.py` (`+1,821` lines) | `egress/guards.py` (`253→313/458`), `policy.py` (`390→492/611`), `approvals.py` (`692→930/1076`), `airlock/engine.py` (`807→1072/1357`), `authorizer.py` (`604→780/950`) | `+841` mutants killed (`3,587 / 4,452` = `80.6%` across the 5 core gate modules in a scoped pass, rather than a continuous per-PR gate across all `54` modules); remaining survivors are message-only, ID-entropy, or equivalent; zero `# pragma: no mutate` in `src/` |
| **Layer 3: Static AST & Strict Type Gates** | [`tests/test_architecture_invariants.py`](../tests/test_architecture_invariants.py) (stdlib `ast`) + `mypy --strict` + `ruff` | All `54` modules under `src/mellyn/` | Runs in `<0.6s` with zero third-party deps; `mypy --strict` enforced across `54/54` files in CI with `--require-hashes --no-deps` |
| **Layer 4: Protocol, OpenAPI & Wire Framing Fuzzing** | [`tests/test_wire_and_api_fuzzing.py`](../tests/test_wire_and_api_fuzzing.py) (Hypothesis + ASGI + in-memory byte streams) | `api.py` OpenAPI contract & pre-auth HTTP boundaries; `ApprovalHTTPServer` raw HTTP wire framing (`HTTP/0.9`, host/header/framing smuggling); `airlock/proxy.py` stdio line framing (`\r`, `\u2028`, `\u2029`), arbitrary UTF-8 chunking, oversized frames, JSON-RPC batch/notification smuggling | Zero `500` responses under hostile payloads; decoupled `HAS_WIRE_DEPS` vs. `HAS_API_DEPS` local/CI guards |

---

## 2. Non-Negotiable Static & Runtime Invariants

### A. Static Architectural Invariants (`tests/test_architecture_invariants.py`)
Enforced on every commit in `<0.6s` via full-tree AST inspection (covering top-level, inline function, aliased, and `TYPE_CHECKING` nodes):

1. **Strict Acyclic Package DAG (Absolute Imports Only):**
   - `mellyn.core` imports nothing from `egress`, `airlock`, `ir_lab`, or top-level `mellyn.*`.
   - `mellyn.egress` imports only from `egress` and `core`.
   - `mellyn.airlock` imports only from `airlock`, `egress`, and `core`.
   - `mellyn.ir_lab` imports only from `ir_lab` and `core`.
2. **Strict Wire Models (`core` & `airlock`):**
   - Every Pydantic `BaseModel` subclass enforces effective `ConfigDict(extra="forbid", strict=True, frozen=True)`.
   - Zero `Any` annotations permitted on wire/model fields (`ANY_FIELD_ALLOWLIST = frozenset()`), and recursive `type JsonValue` is AST-verified free of `Any` and `object`.
3. **Canonical Untrusted JSON Boundary:**
   - Direct `json.loads()` / `json.load()` calls are banned across all wire, proxy, egress, policy, and HTTP modules. Only `strict_input.py` (stdlib-only, locked to `object_pairs_hook`, `parse_constant`, and `parse_float`) parses untrusted JSON, with an `assertNoStaleEntries`-locked allowlist of 4 internal ledger/CLI readers.
4. **MCP Stdio Transport Purity:**
   - `src/mellyn/airlock/proxy.py` is AST-verified free of `print()` calls, unconfigured `logging.StreamHandler()`, and `sys.stdout` writes outside the dedicated JSON-RPC transport writer.
5. **Subprocess Environment Isolation:**
   - `shell=True` and `create_subprocess_shell` are forbidden repo-wide. Every subprocess spawn must pass an explicit minimal `env=` mapping not derived from `os.environ` (save one explicitly allowlisted CLI bootstrapper `mellyn/init_cmd.py:run_up`).

### B. Stateful & Wire Security Invariants
1. **Monotonic Session Taint:** Once a session ingests untrusted tool output or is explicitly marked tainted, `is_tainted(session_id)` never reverts to `False` and `get_taint_count` never decreases across any sequence of benign calls, approvals, batch rollbacks, or denials; expired/evicted sessions fail closed rather than resurrecting untainted.
2. **Exact 5-Tuple Grant Conservation:** Human approval grants bind strictly to `(session_id, mcp_server, effective_mcp_method, tool_name, arguments_sha256)`—where omitted `mcp_method=None` normalizes canonically (`tools/call` vs. `resources/read`) so HTTP API grants match `MCPGateway`, while cross-operation replay stays denied. Mutating any coordinate (including `mcp_server=None` vs. named server), reaching `remaining_uses == 0`, or hitting exact `now == expires_at` rejects replay.
3. **Hard-Boundary Dominance:** Canary/secret exfiltration in untrusted arguments, non-allowlisted or IP-literal egress, workspace path escape, and unknown MCP servers evaluate to `Decision.DENY` across all policy modes (`strict`, `balanced`, `supervised`), even if a matching human `ApprovalGrant` was pre-issued.
4. **Irreversible `AAD_FIRE` Circuit Breaker:** Once `AirlockProxy.aad_fired` latches `True` (on canary egress/ingress, AgBOM manifest drift, invisible Unicode injection, or protocol tripwire), no subsequent `tools/call`, `tools/list`, or fresh MCP `initialize` handshake can unlatch the session or forward traffic downstream.
5. **Line-Splitter & Batch Smuggling Resistance:** MCP stdio framing splits strictly on `\n` (stripping optional `\r`), never splitting mid-frame on bare `\r`, `\u2028`, or `\u2029` (`str.splitlines()` differentials), and rejects JSON-RPC batch arrays (`[...]`), `id` type confusion (`bool`/`float`/containers), and oversized frames within bounded memory.

---

## 3. Oracle Verification (Live Fault-Injection Audit)

To verify that property strategies and shadow state machines actually hit boundary states rather than passing vacuously, we injected targeted one-line faults into `src/mellyn/` and verified deterministic catches before reverting:

- **Off-by-one TTL boundary (`models.py`):** Mutating `check_time < self.expires_at` → `<=` caught by `AuthorizerStateMachine` at exact `advance_clock(boundary_kind='grant', offset=0)`.
- **Null-server wildcard bleed (`models.py`):** Allowing `mcp_server=None` grants to match named servers caught in 1 transition by `replay_grant_with_coordinate_mutation(change='server')`.
- **Non-monotonic taint reset (`authorizer.py`):** Clearing taint inside `issue_grant` caught immediately by `AuthorizerStateMachine` shadow taint invariant.
- **Default-argument & inclusive-queue flips (`authorizer.py`, `approvals.py`, `airlock/engine.py`):** Flipping `record_taint_on_allow: bool = False`, `len(self._pending) > self.max_pending`, and `resource_read: bool = True` killed immediately by unit boundary suites (`<3s`–`6.2s` each) and independently confirmed by `AuthorizerStateMachine`.
- **Resettable `AAD_FIRE` on re-init (`airlock/proxy.py`):** Clearing `self._aad_fired = False` on `initialize` caught by `AirlockProxyStateMachine` post-seal recovery rules.
- **CR frame-splitting & JSON-RPC batch smuggling (`airlock/proxy.py`):** Splitting frames on `\r`, relaxing `max_bytes`, or forwarding `[...]` batch arrays caught by `TestAirlockWireFuzzing` with shrunk minimal counterexamples (`pieces=['\r']`, `size=1025`).

---

## 4. Production Bugs Uncovered & Fixed by This Suite

Building Layers 1A–4 uncovered **9 real defects** in `src/mellyn/` prior to external release:

1. **Missing-Authority `https:` Crash (`egress/guards.py`, Layer 1A):** `https:a.example/` triggered an unhandled `IndexError` on `split("://", 1)[1]` instead of returning `(False, reason)`. Fixed with a fail-closed `startswith("https://")` guard.
2. **Overflowing Float Literal Bypass (`core/strict_input.py`, Layer 1A):** JSON numbers like `1e309` bypassed `parse_constant` in Python's `json.loads` and parsed silently into `float("inf")`. Fixed via `parse_float=_parse_finite_float` (preserving stdlib-only imports).
3. **Escaped Lone UTF-16 Surrogates (`core/strict_input.py`, Layer 1B):** Python's `json.loads(b'"\\ud800"')` accepted unpaired UTF-16 escapes that later crashed UTF-8 wire serialization (`exact_json_bytes`). Fixed with `_POSSIBLE_SURROGATE` + `_check_unicode_strings()` raising `StrictJsonError`.
4. **Windows Existing-File Trailing Dot/Space Bypass (`egress/guards.py`, Layer 1B):** On NTFS, `Path("file.txt.").resolve()` silently strips trailing dots and spaces on *existing* files before post-`resolve()` validation ran. Fixed with pre-`resolve()` segment validation (plus POSIX `\` + `..` traversal rejection).
5. **Alternate IPv4 Notation Allowlist Bypass (`egress/guards.py`, Layer 1B/3):** Integer (`2130706433`), shorthand (`127.1`), and octal (`0177.0.0.1`) IPv4 forms are rejected by Python's `ipaddress.ip_address()` as "not an IP" yet resolved by OS `inet_aton` stacks—meaning a misconfigured operator allowlist entry could permit loopback/metadata egress. Fixed via `_NUMERIC_FINAL_LABEL_RE`.
6. **Duplicate-Key Policy & CLI Deserialization (`policy_loader.py`, `approve.py`, Layer 3):** Stdlib `json.loads` allowed silent last-key-wins shadowing in JSON policy files and approval payloads. Migrated both onto `strict_json_loads`.
7. **Unreachable Resource-Exemption Branch (`policy.py`, Layer 2):** Mutation analysis exposed dead code (`tname == "resources"` after `key.partition("/")` on `"srv/resources/read"`). Removed cleanly.
8. **Pre-Auth HTTP `500` via Integer String DoS Guard (`core/strict_input.py` & `api.py`, Layer 4):** Payloads containing `5,000`-digit integers (`"9" * 5000`) tripped Python's `sys.get_int_max_str_digits()` limit inside `json.loads`, raising a bare `ValueError` outside `JSONDecodeError` that surfaced as an unhandled HTTP `500` in `api.py`. Fixed by catching and wrapping digit-limit `ValueError` into `StrictJsonError` (`400`).
9. **Non-JSON `307` Trailing-Slash Redirect (`api.py`, Layer 4):** FastAPI's default `redirect_slashes=True` emitted `307 Temporary Redirect` with an empty non-JSON body on `/v1/sessions/`. Fixed with `redirect_slashes=False` (`404` strict JSON).

---

## 5. Explicit Blind Spots & Out-of-Scope Boundaries

Reviewers evaluating Mellyn should note what this test suite **does not** prove:

- **Semantic Prompt Injection Within Allowed Capabilities:** If a workflow legitimately permits an agent to call an allowlisted tool on an allowlisted domain without tripping canaries, secret patterns, or taint-escalation rules, deterministic gates cannot divine malicious *intent* inside valid parameters.
- **DNS Rebinding / TOCTOU in External Downstream Processes:** Mellyn's own outbound HTTP/HTTPS transports (`oauth_client.py` `build_safe_opener`, `http_downstream.py`) now enforce single-resolution connect-time IP pinning (`_PinnedHTTPSConnection` + `is_public_routable_ip`) while preserving TLS SNI. External third-party downstream MCP servers launched as child processes are still mitigated at the network boundary by the Squid egress proxy (`Mellyn` validates URLs and allowlists before forwarding, not third-party server internal sockets).
- **OS Kernel Sandboxing of Downstream MCP Servers:** Mellyn isolates downstream subprocess environment variables (`env=`) and mediates MCP wire traffic, but a compromised local MCP binary executing on the host OS is not filesystem- or syscall-sandboxed by Python alone (use container/namespace isolation alongside Mellyn).
- **Intra-Procedural `env=` AST Check:** `tests/test_architecture_invariants.py` traces direct `env=` expressions and local variable assignments inside the spawning function (`mellyn/init_cmd.py:run_up` allowlisted), not cross-function helper return values.
- **Loopback `ApprovalHTTPServer` Raw Wire vs. Async Concurrency:** Both `api.py` (`TestOpenApiBoundaryFuzzing`) and `ApprovalHTTPServer` (`TestApprovalHttpWireFuzzing` in `tests/test_wire_and_api_fuzzing.py`) now receive Hypothesis HTTP boundary/wire fuzzing with fixed JSON error responses and HTTP/0.9 rejection. Multi-client slowloris concurrency/deadline caps rely on unit socket tests in `tests/test_pre_audit_review_fixes.py` rather than in-memory fuzzing.

---

## 6. Reproducing Every Gate Locally

```bash
# 1. Install hash-verified test & typecheck dependencies (14-day PyPI upload cooldown)
#    Note: requirements-ci-mypy.lock pins Linux x86_64 CPython 3.12 wheels; on macOS/Windows use `pip install -e ".[dev]"`.
python -m pip install --require-hashes --no-deps -r deploy/requirements-ci-tests.lock
python -m pip install --require-hashes --no-deps -r deploy/requirements-ci-mypy.lock

# 2. Static AST architecture invariants (<1s, zero third-party deps required)
python -m unittest tests.test_architecture_invariants -v

# 3. Formatter & strict typecheck across all 54 source modules
ruff check src tests
ruff format --check src tests
python -m mypy --strict src/mellyn

# 4. Fast deterministic fuzz profile (~17s total across Layers 1A, 1B, and 4)
MELLYN_REQUIRE_API_TESTS=1 HYPOTHESIS_PROFILE=mutmut python -m unittest tests.test_property_invariants tests.test_stateful_invariants tests.test_wire_and_api_fuzzing -v

# 5. Full test & deep stateful/wire verification suite
MELLYN_REQUIRE_API_TESTS=1 python -m unittest discover -s tests -v
```
