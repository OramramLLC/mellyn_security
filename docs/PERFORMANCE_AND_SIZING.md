# Mellyn Security — Performance, Cost-of-Security & Sizing Guide

This document quantifies the latency, throughput, memory, and storage cost of running **Mellyn Security** across its three runtime layers (`Authorizer`, `CoreAuditLedger`, `mellyn.core.scan`) and two deployment surfaces (**Airlock Stdio Proxy** and **Authorizer HTTP Control Plane**), using the reproducible benchmark suite in `evals/loadtest/` ([evals/README.md](../evals/README.md)).

---

## 1. Executive Summary (Headline Cost of Security)

| Surface / Metric | Measured Result (Linux `enterprise` Preset) | Key Caveat / Operating Rule |
| --- | --- | --- |
| **Standalone Airlock (`mellyn-airlock`)** | **`+6.38 ms` p50 / `+19.94 ms` p99** added per tool call; **`934.3 calls/s`** across `20` concurrent sessions (`1,000` calls, `0` errors) | `+364.3 ms` one-time handshake AgBOM check per session; **`2/2`** concurrent AAD canary kills contained with **`0`** sibling errors and **`22/22`** valid ledgers (`20,360 entries/s` verify) |
| **Authorizer HTTP (`python -m mellyn.api`, separate process, durable)** | **`448.8 RPS`** (`1.84 ms` p50) at `c=1`; **`856.5 RPS`** (`9.52 ms` p50 / `13.37 ms` p99) at `c=8`; **`734.0–763.6 RPS`** (`22.1–55.8 ms` p50) at `c=32–64` | **`0` errors, `0` HTTP `429`s**; **`76.40 MiB`** server-only RSS; **`6,559/6,559`** hash-chained entries verified `VALID` (`180 KiB` SQLite DB, `5.7 MiB` JSONL, `0600` perms) |
| **Core `Authorizer` Engine (durable SQLite + `fsync` ledger)** | **`3,102.3 ops/s`** (`0.310 ms` p50 / `0.571 ms` p99) on `clean_allow`; **`4,705.9 ops/s`** (`0.204 ms` p50) in memory | Single-writer `CoreAuditLedger` achieves **`9,194.6 entries/s`**; sharing one `audit.jsonl` across two writer processes drops to **`23.2 entries/s`** at `1,000` entries |
| **Payload Scanner (`scan_value`)** | **`109.6 µs/KiB`** plain JSON (`0` canaries); **`28.4 ms`** for `64 KiB` JSON (`5` canaries) | Multi-canary shared preparation cut `256 KiB` Base64 (`20` canaries) from **`12,254.7 ms → 1,011.0 ms`** (`~10×–12×` faster); keep active canaries at `1–5` |
| **Forensic Ledger Verification (`mellyn verify`)** | **`20,360–22,800 entries/s`** (`~45 s` per `1,000,000` entries); **`~638–899 B/entry`** on disk | Strictly **one writer process per `audit.jsonl` file** |

---

## 2. Test Environments & Honest Methodology Caveats

- **Primary Linux Environment (`enterprise` preset):** `Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43`, `24` CPUs, Python `3.14.4`, local ext4 filesystem.
- **Conservative Windows Workstation Baseline (`quick` preset):** `Windows-11-10.0.26300-SP0`, `24` CPUs, Python `3.12.10`, NTFS.
- **Three Disclosure Caveats:**
  1. **WSL2 virtual ext4 flush caching:** WSL2 buffers host-level disk flushes more aggressively than network-attached cloud block storage (for example AWS EBS `gp3`/`io2` or GCP Persistent Disk SSD). Before committing to contractual SLAs on cloud VMs, re-run `python -m evals.loadtest.run_loadtest --preset enterprise` on the target cloud host/volume.
  2. **Windows NTFS / Defender overhead:** On Windows 11 NTFS, per-entry `os.fsync()` and antivirus file-open scanning reduced single-node durable Authorizer throughput from `3,102.3 ops/s` (Linux) to `193.8 ops/s` (`5.115 ms` p50), making Windows numbers a conservative local-workstation lower bound.
  3. **Uncommitted local benchmark outputs:** Raw `evals/loadtest/` JSON artifacts from these local WSL2/Windows benchmark runs are **not** committed to `evals/evidence/MANIFEST.sha256` (unlike the security evaluation artifacts); re-run the Section 7 commands on target hardware to reproduce and archive measurements.

---

## 3. Component Cost Breakdown (Linux `enterprise` Preset)

### 3.1 `Authorizer` Persistence Tiers (`200` iterations per cell)

| Persistence Tier | Decision Path | Throughput (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `in_memory` | `clean_allow` | 4,705.9 | 0.204 | 0.260 | 0.369 | 0.372 |
| `in_memory` | `tainted_require_approval` | 3,824.8 | 0.243 | 0.343 | 0.480 | 0.611 |
| `in_memory` | `hard_deny` | 4,708.2 | 0.199 | 0.296 | 0.410 | 0.448 |
| `sqlite_no_fsync_audit` | `clean_allow` | 3,429.6 | 0.273 | 0.409 | 0.500 | 0.676 |
| `sqlite_no_fsync_audit` | `tainted_require_approval` | 3,088.3 | 0.317 | 0.362 | 0.432 | 0.680 |
| `sqlite_no_fsync_audit` | `hard_deny` | 3,683.7 | 0.259 | 0.363 | 0.393 | 0.521 |
| `durable_sqlite_plus_fsync_audit` | `clean_allow` | 3,102.3 | 0.310 | 0.412 | 0.571 | 0.603 |
| `durable_sqlite_plus_fsync_audit` | `tainted_require_approval` | 2,764.9 | 0.350 | 0.459 | 0.521 | 0.531 |
| `durable_sqlite_plus_fsync_audit` | `hard_deny` | 3,143.1 | 0.300 | 0.441 | 0.566 | 0.620 |

### 3.2 Payload Scanner Scaling ([`src/mellyn/core/scan.py`](../src/mellyn/core/scan.py) & [`src/mellyn/core/scan_canary.py`](../src/mellyn/core/scan_canary.py))

Shared multi-canary preparation (`_PreparedPlain`, `_PreparedVariant`, `_PreparedCanaryText`) plus C-speed regex guards (`_WHITESPACE_RE`, `_PERCENT_ESCAPE_RE`) decode and normalize Base64/hex/percent/escape views **once per payload** across all configured canaries (cutting Windows 256 KiB Base64 × 20-canary latency from `12,254.74 ms` to `1,234.09 ms`, and `1,010.97 ms` on Linux):

| Payload Kind | Size (KiB) | Canaries | p50 (ms) | p99 (ms) | Cost (µs/KiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `benign_json` | 1 | 0 | 0.121 | 0.169 | 116.0 |
| `benign_json` | 1 | 5 | 0.619 | 1.076 | 593.5 |
| `benign_json` | 1 | 20 | 1.375 | 1.604 | 1,318.4 |
| `benign_json` | 16 | 0 | 1.763 | 2.170 | 109.9 |
| `benign_json` | 16 | 5 | 6.761 | 7.629 | 421.4 |
| `benign_json` | 16 | 20 | 14.202 | 16.210 | 885.2 |
| `benign_json` | 64 | 0 | 7.034 | 7.107 | 109.8 |
| `benign_json` | 64 | 5 | 28.403 | 29.015 | 443.5 |
| `benign_json` | 64 | 20 | 62.803 | 63.760 | 980.6 |
| `benign_json` | 256 | 0 | 28.068 | 28.277 | 109.6 |
| `benign_json` | 256 | 5 | 114.812 | 115.785 | 448.4 |
| `benign_json` | 256 | 20 | 251.113 | 257.488 | 980.7 |
| `base64_utf8` | 1 | 0 | 0.282 | 0.402 | 267.4 |
| `base64_utf8` | 1 | 5 | 2.040 | 2.540 | 1,934.2 |
| `base64_utf8` | 1 | 20 | 4.165 | 5.099 | 3,949.0 |
| `base64_utf8` | 16 | 0 | 4.666 | 5.550 | 290.6 |
| `base64_utf8` | 16 | 5 | 30.000 | 32.286 | 1,868.6 |
| `base64_utf8` | 16 | 20 | 58.377 | 62.014 | 3,636.1 |
| `base64_utf8` | 64 | 0 | 19.150 | 19.800 | 299.0 |
| `base64_utf8` | 64 | 5 | 133.772 | 134.195 | 2,088.4 |
| `base64_utf8` | 64 | 20 | 242.128 | 248.247 | 3,780.0 |
| `base64_utf8` | 256 | 0 | 76.398 | 76.939 | 298.4 |
| `base64_utf8` | 256 | 5 | 530.885 | 536.692 | 2,073.3 |
| `base64_utf8` | 256 | 20 | 1,010.965 | 1,012.488 | 3,948.2 |

### 3.3 Audit Ledger `fsync` & Cross-Process Contention Cliff ([`src/mellyn/core/audit.py`](../src/mellyn/core/audit.py))

| Ledger Mode | Seed Entries | Appended | Throughput (entries/s) | p50 (ms) | p99 (ms) | Bytes/Entry | Verify (entries/s) | Chain Valid |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `in_memory` | 0 | 200 | 10,949.7 | 0.084 | 0.217 | 0.0 | — | — |
| `single_writer_keep_open_fsync` | 0 | 200 | 9,194.6 | 0.102 | 0.184 | 637.4 | 22,072.6 | PASS |
| `single_writer_reopen_fsync` | 0 | 200 | 8,184.9 | 0.105 | 0.391 | 637.4 | 21,793.6 | PASS |
| `two_writer_contention_seed_200` | 200 | 20 | 107.6 | 9.645 | 11.352 | 637.5 | 22,800.3 | PASS |
| `two_writer_contention_seed_1000` | 1,000 | 20 | **23.2** | 45.323 | 47.629 | 638.7 | 22,530.0 | PASS |

When two writers alternate appends on the same `audit.jsonl`, `_fd_unchanged_since_last_write` sees the external size advance and runs `_adopt_verified_tail()` from line `0` (`O(N)` per interleaving append), causing the **`396×`** drop from `9,194.6` to `23.2 entries/s` at `1,000` lines. Always assign **one dedicated ledger file per writer process**.

---

## 4. Authorizer HTTP Control Plane Scaling ([`src/mellyn/api.py`](../src/mellyn/api.py))

Mixed enterprise workload (`65%` clean `ALLOW`, `15%` tainting, `10%` `HIGH`-tier `REQUIRE_APPROVAL` → approver `POST /grants` → `ALLOW` retry, `5%` hard `DENY`, `5%` `~40 KiB` arguments; `68` to `4,383` HTTP requests per step):

- **Tier-1 HTTP optimizations included:**
  1. `_StrictJsonBodyLimitMiddleware` + `_PreParsedJsonRoute`: single-pass `strict_json_loads` with zero duplicate Starlette/FastAPI JSON decoding.
  2. `_canonicalize_arguments` + `arguments_json`/`args_sha256` pass-through ([`src/mellyn/authorizer.py`](../src/mellyn/authorizer.py), [`src/mellyn/models.py`](../src/mellyn/models.py), [`src/mellyn/audit.py`](../src/mellyn/audit.py)): single-pass `canonical_json(arguments)` across size validation, grant matching, and audit hashing.
  3. `_SerializedAuthorizerExecutor` + `async def` routes: bounded single-worker priority queue (`max_agent_in_flight = 64`, `max_approver_in_flight = 16`, approvers prioritized over agents for `RSK-07` availability, ghost-mutation cancellation guard, non-blocking `/healthz`).
  4. `TCP_NODELAY` on **both ends of the benchmark harness** ([`evals/loadtest/http_load.py`](../evals/loadtest/http_load.py)): the embedded server's listening socket and the `httpx` load driver. This is a fix to the harness, not a server speed-up: see the note under the embedded comparison below. `python -m mellyn.api` ([`Dockerfile`](../Dockerfile)) also sets `TCP_NODELAY` on its listener via `bind_tcp_nodelay_socket`, but on Linux that changes nothing, because asyncio already enables it on every connection accepted from a listener bound through `getaddrinfo` (as uvicorn's own `--host/--port` bind was before).

### Separate-Process Durable HTTP Run (`python -m mellyn.api` + External `httpx` Load Driver)

| Concurrency | HTTP Reqs | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Allow / Approval / Deny | Errors / 429 | Client RSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: |
| 1 | 68 | **448.8** | **1.837** | 2.544 | 9.739 | 47 / 5 / 3 | 0 / 0 | 60.66 |
| 8 | 547 | **856.5** | **9.520** | 11.983 | **13.374** | 376 / 41 / 24 | 0 / 0 | 63.47 |
| 32 | 2,193 | **763.6** | **22.088** | 121.798 | 197.928 | 1,516 / 161 / 84 | 0 / 0 | 75.47 |
| 64 | 4,383 | **734.0** | **55.774** | 243.356 | 374.939 | 3,038 / 320 / 162 | 0 / 0 | 102.85 |

- **Server-only footprint after the full `7,191`-request / `6,559`-event sweep:** **`76.40 MiB`** RSS, **`5.7 MiB`** `audit.jsonl` (`6,559` entries, mode `0600`), **`180 KiB`** `state.db` (mode `0600`), and `mellyn verify` reported **`VALID`** (`last_seq=6558`).

### Embedded Single-Process Comparison (Pre-Tier-1 vs. Post-Tier-1 Durable)

| Concurrency | Pre-Tier-1 RPS | Pre-Tier-1 p50 / p99 | Post-Tier-1 Embedded RPS | Post-Tier-1 Embedded p50 / p99 |
| ---: | ---: | --- | ---: | --- |
| 1 | 22.6 | `43.98 / 47.90 ms` | **512.8** | **`1.87 / 2.88 ms`** |
| 8 | 158.0 | `48.21 / 63.87 ms` | **398.4** | **`20.91 / 26.05 ms`** |
| 32 | 169.1 | `81.30 / 1,127.34 ms` | **379.0** | **`89.36 / 104.75 ms`** |
| 64 | 137.6 | `275.03 / 2,132.52 ms` | **280.3** | **`184.62 / 1,146.06 ms`** |

*(In embedded mode, `64` async load-driver workers share the server's Python GIL; separating client and server processes raised `c=8..64` throughput to **`734–857 RPS`**.)*

> **Where the `~44 ms` pre-Tier-1 floor came from (re-measured 2026-12-08).** It was the Linux `40 ms` delayed-ACK stall, and it came from the benchmark harness, not the deployed server. asyncio turns on `TCP_NODELAY` only for sockets whose `proto` is `IPPROTO_TCP`. The pre-Tier-1 embedded server listened on a bare `socket.socket(AF_INET, SOCK_STREAM)` (`proto=0`), so its connections kept Nagle on, and the `httpx` driver did not set `TCP_NODELAY` either; each side alone costs about `45 ms` per request. The deployed server (uvicorn binding `--host/--port`, and `python -m mellyn.api` today) never had the server-side stall. Measured by running the embedded harness (`c=1`, the section 4 request mix, `python:3.12-slim`, loopback) with each socket option toggled:
>
> | Server listener | Client `TCP_NODELAY` | p50 (ms) |
> | --- | --- | ---: |
> | `getaddrinfo` bind (`proto=6`), `TCP_NODELAY` never set: deployed server, before and after | on | **2.60** |
> | `getaddrinfo` bind (`proto=6`), `TCP_NODELAY` never set | **off** | 47.60 |
> | bare socket (`proto=0`) without `TCP_NODELAY`: pre-Tier-1 harness | on | 47.24 |
> | bare socket (`proto=0`) without `TCP_NODELAY`: pre-Tier-1 harness | off | 90.12 |
> | bare socket (`proto=0`) with `TCP_NODELAY`: post-Tier-1 harness | on | 2.81 |
>
> So most of the c=1 gain in the table above (`43.98 -> 1.87 ms`) is the harness no longer stalling itself; the rest of Tier-1 (single-pass parsing and canonicalization, the serialized worker queue) accounts for the remainder, which this note does not separate out. **Clients matter:** an agent or approver client that writes the request headers and body separately without `TCP_NODELAY` (as `httpx` does by default) pays about `45 ms` per request against any Linux server; set `socket_options=[(IPPROTO_TCP, TCP_NODELAY, 1)]` on its transport. Windows loopback showed no stall in any configuration (`p50 ≈ 4 ms` in all six cells).

---

## 5. Airlock Stdio Fleet & Concurrent AAD Isolation (Linux `enterprise` Preset)

`20` concurrent agent sessions × `50` `tools/call` frames (`1,000` calls mixing `ping_work`, `read_note`, and `1 KiB`/`16 KiB` `echo_blob`, `0.0 ms` mock tool delay) plus `2` simultaneous AAD canary-exfiltration sessions:

| Mode | Sessions | Total Calls | Fleet Calls/s | Handshake p50 (ms) | Call p50 (ms) | Call p95 (ms) | Call p99 (ms) | Errors | Ledgers Valid | Verify (entries/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `direct` | 20 | 1,000 | 8,680.5 | 55.529 | 0.652 | 0.970 | 1.414 | 0 | — | — |
| `airlock` | 20 | 1,000 | **934.3** | 419.849 | **7.032** | **18.150** | **21.358** | **0** | **22 / 22** | **20,360.2** |

- **Added per-call overhead:** **`+6.380 ms`** at p50, **`+17.180 ms`** at p95, **`+19.944 ms`** at p99.
- **One-time session handshake overhead (AgBOM pin verification):** `+364.320 ms` at p50.
- **Concurrent AAD isolation:** **`2 / 2`** compromised sessions severed (`-32099` / exit `78`), **`0`** errors on the `20` benign sibling sessions, and **`0`** raw canary leaks on disk.

---

## 6. Single-Node Operating Envelope & Scaling Guidance

### Hard Operational Rules (Current Release)
1. **One writer per ledger file (fail-closed enforced in `mellyn.api`):** `mellyn.api:create_app_from_env()` opens `MELLYN_AUDIT_LOG_PATH` with `exclusive_writer=True` (`<ledger>.writer.lock`), failing closed if a second `uvicorn` worker or gateway process tries to share the same `audit.jsonl`. Give each worker or replica its own ledger file.
2. **Chained segment rotation (`MELLYN_AUDIT_MAX_BYTES` / `MELLYN_AUDIT_MAX_ENTRIES`):** `CoreAuditLedger`, `AuditLogger.open_chained`, `AuditLedger`, and `mellyn.api` support automatic rotation from `audit.jsonl` into cryptographically chained segments (`audit.jsonl.seg-000001`, `audit.jsonl.seg-000002`, ...), where each new segment pins the prior segment's `last_seq`, `last_hash`, and `prev_segment_sha256` and `mellyn verify` / `mellyn-ir` verify the full multi-segment chain end-to-end. A rotation in progress is marked by `audit.jsonl.rotating`; if the process crashes mid-rotation, the next writer start completes it from that marker, and refuses (as truncation) an active file that is missing or empty without one. Files such as `audit.jsonl.seg-000001.gz` or `.bak` are ignored, so archived segments can be compressed or backed up alongside, but the uncompressed segment must stay in place for verification.
3. **Bound canary count and payload caps:** Keep active canary tokens to **`1–5`** per session/tenant and retain the default **`64 KiB` argument cap** (`MAX_ARGUMENTS_BYTES`) and **`128 KiB` HTTP body cap** (`MAX_REQUEST_BODY_BYTES`).
4. **Built-in fail-closed saturation limits:**
   - `DEFAULT_MAX_SESSIONS = 10_000` active sessions ([`src/mellyn/authorizer.py`](../src/mellyn/authorizer.py)) — returns HTTP `429` rather than silently evicting tainted sessions.
   - `DEFAULT_MAX_AGENT_IN_FLIGHT = 64` and `DEFAULT_MAX_APPROVER_IN_FLIGHT = 16` ([`src/mellyn/api.py`](../src/mellyn/api.py)) — prevents agent bursts from starving human approvals (`RSK-07`).
   - `MAX_PENDING = 100` pending approvals and `MAX_CONCURRENT_APPROVAL_CONNECTIONS = 32` ([`src/mellyn/approvals.py`](../src/mellyn/approvals.py)).

### Multi-Replica Extension Seams (Future Horizontal Scaling)
- **External state store:** `Authorizer` persists sessions, taint, and single-use grants behind the `AuthorizerStateStore` protocol ([`src/mellyn/state_store.py`](../src/mellyn/state_store.py)), allowing a future Postgres/Redis backend without changing policy or HTTP routes.
- **Sharded audit logs:** Per-replica `audit-<replica>.jsonl` ledgers with `MELLYN_AUDIT_MAX_BYTES` / `MELLYN_AUDIT_MAX_ENTRIES` segment rotation keep each shard on the `9,195 entries/s` single-writer fast path.

### Operational Telemetry & Alerting (`GET /v1/metrics`)
- **Authentication & Format:** `GET /v1/metrics` requires **`Role.APPROVER`** (`X-Mellyn-API-Key`), bypasses the serialized worker queue and SQLite completely so scrapes stay non-blocking under saturation, and supports both structured JSON (default) and Prometheus `0.0.4` text exposition (`?format=prometheus` or `Accept: text/plain`).
- **Privacy & Cardinality Safety:** Implemented in 100% pure stdlib ([`src/mellyn/telemetry.py`](../src/mellyn/telemetry.py)) using strictly closed-enum labels only (`decision`, `risk_tier`, `role`, `reason`). Session IDs, tool names, arguments, origins, and canary tokens never enter metric keys or labels.
- **Recommended Production Alerts:**
  - `mellyn_active_sessions / mellyn_max_sessions > 0.80` (sustained) — approaching fail-closed session exhaustion (`session_limit` HTTP `429`).
  - `increase(mellyn_rejections_total{reason=~"agent_queue_full|approver_queue_full|queue_timeout|state_store_unavailable"}[5m]) > 0` — saturation or store degradation.
  - `histogram_quantile(0.99, rate(mellyn_ledger_append_ms_bucket[5m]))` or `mellyn_queue_wait_ms_bucket` — monitor disk `fsync` stalls on cloud block volumes.
  - Sudden spikes in `mellyn_authorize_decisions_total{decision="deny"}` or `rate(mellyn_ledger_rotations_total[5m])` — possible probing or log-volume abuse.
  - `increase(mellyn_ledger_rotation_deferrals_total[15m]) > 0` (sustained) — another process holds the active `audit.jsonl` open (Windows refuses the segment move), so the active segment keeps growing past `MELLYN_AUDIT_MAX_BYTES` / `MELLYN_AUDIT_MAX_ENTRIES` until it is released.

---

## 7. Reproducing on Target Hardware

```bash
# Install Mellyn + gateway HTTP dependencies
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[gateway]"

# Full 3-suite enterprise benchmark (component breakdown + embedded HTTP + Airlock fleet)
python -m evals.loadtest.run_loadtest --preset enterprise --output-dir outputs/loadtest_enterprise

# Separate-process HTTP benchmark against a running `python -m mellyn.api` instance
export MELLYN_LOADTEST_AGENT_KEY="<ephemeral-agent-key>"
export MELLYN_LOADTEST_APPROVER_KEY="<ephemeral-approver-key>"
python -m evals.loadtest.run_loadtest \
  --preset enterprise \
  --suites http \
  --base-url http://127.0.0.1:8000 \
  --output-dir outputs/loadtest_sep_proc
```
