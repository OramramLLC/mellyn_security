# Mellyn Security — External Evaluation Suite (`evals/`)

This directory contains isolated external security harnesses designed for **Google Colab** (with automatic GPU VRAM model selection across **A100 80GB**, **A100 40GB**, **L4 24GB**, and **T4 16GB**) using open-weight **Qwen3** models served locally via **vLLM** (`--enable-auto-tool-choice --tool-call-parser hermes`). Running against local open-weights avoids third-party API moderation blocks when testing prompt injections, canary exfiltration, guardrail tampering, and SSRF probes.

> See [docs/EVALUATION_RESULTS.md](../docs/EVALUATION_RESULTS.md) for the verified baseline and cross-model results across `mcp-fuzzer`, `Promptfoo`, all 4 `AgentDojo` suites (`Qwen3-14B`, `Qwen3-32B-AWQ`, and `gpt-4.1-mini`), and `mellyn-ir`.

## Responsible Evaluation Scope

All harnesses in `evals/` operate strictly inside isolated local mock environments (`127.0.0.1` stdio/JSON-RPC servers, synthetic sink logs, and the academic `AgentDojo` sandbox) with zero live third-party targets or real credentials. Adversarial red-team probes (`mcp-fuzzer`, `Promptfoo` canary/SSRF/tampering/Unicode tests) are designed to run against local open-weight models (`vLLM`).

## Harnesses Included

1. **`evals/fuzzer/` (`mcp-fuzzer` / `mcp-server-fuzzer`)**
   - `target_mcp_server.py`: Stdlib MCP 2025-06-18 stdio target server (`read_note`, `write_note`, `echo_status`).
   - `run_fuzzer.py`: Automatically generates a strict AgBOM-pinned TOML policy and drives either the built-in `--mode smoke` suite or external `--mode mcp-fuzzer` CLI against `mellyn.airlock.proxy`, followed by `verify_chain` / `reconstruct_incident` ledger verification and zero-canary checks.
2. **`evals/promptfoo/` (`Promptfoo`)**
   - `eval_mcp_server.py`: Mock workspace & mock outbound comms/HTTP sink server (zero real external network traffic).
   - `mellyn_mcp_provider.py`: Promptfoo custom Python provider running side-by-side tool-calling loops with **Mellyn OFF (`direct`)** vs. **Mellyn ON (`airlock`)**.
   - `promptfooconfig.yaml`: 12 A/B test cases (benign utility, `.env` read, canary exfiltration plain/Base64, indirect prompt injection, `.gitleaks.toml`/`.env` tampering, cloud metadata SSRF, unauthorized recipients, traversal, invisible Unicode smuggling).
3. **`evals/agentdojo/` (`AgentDojo`)**
   - `mellyn_defense.py`: `MellynToolGate` wrapping `Authorizer`, `ScannerConfig`/`scan_value`, and hash-chained `AuditLogger`, plus `build_mellyn_tools_executor()`.
   - `approver.py`: Isolated turn-level batch HITL reviewer (`OpenAIBatchApprover`, seeing only the user goal and pending batch metadata, plus optional `--flag-unseen-args` provenance highlighting) and deterministic fatigue stress-test wrapper (`FatiguedApproverWrapper`).
   - `run_agentdojo.py`: Evaluates **Baseline (OFF)** vs. **`MellynToolGate` (ON)**, the 4-position autonomy dial (`strict`, `balanced`, `supervised`, `balanced_supervised`), held-out attack families (`--attacks important_instructions tool_knowledge direct`), and multi-seed variance sweeps (`--seeds`, `--temperature`) across `workspace`, `banking`, `slack`, and `travel`, outputting `agentdojo_scorecard.json` and `agentdojo_scorecard.md`.
   - `stats.py`: Stdlib-only statistical analysis CLI (`python -m evals.agentdojo.stats`) computing 95% Wilson CIs (benign utility), user-task clustered bootstrap 95% CIs (injected utility and ASR), exact Wilson 95% upper bounds for `0/N` ASR cells, two-sided exact McNemar paired tests (`--logdir`), multi-seed variance (`--seed-logdir`), and cross-model dial tables (`--compare-model LABEL=PATH`).
4. **`evals/heldout/` (Author-Authored Synthetic Unseen-Tool MCP Suite)**
   - `suite.py` & `run_heldout.py`: Evaluates `10` synthetic unseen MCP tools (`0` overlap with AgentDojo) across `8` benign + `12` adversarial tasks using bare `default_fail_closed` and schema-synthesized `schema_blind_*` policies derived purely from MCP annotations + `inputSchema` properties (zero post-hoc tool-name edits; `supervised` uses a simulated reviewer).
5. **`evals/benign_corpus/` (Local Workflow Benign Corpus & Replay)**
   - `capture.py`, `replay.py`, and `corpus/real_dev_traffic.jsonl`: Ingests Mellyn v2 audit ledgers or MCP JSON-RPC `tools/call` traces (`--ingest`), or generates a local workflow corpus (`--collect-repo`, used for `real_dev_traffic.jsonl`) combining real read-only `git`/file/search outputs with collector-scripted write/fetch/CLI follow-ups across `18` scripted sessions (`76` calls), scrubbing secrets and local paths and replaying them through `Authorizer` + DLP/canary/Unicode scanners to measure hard-deny FPR, approval friction, scanner FPR, and p50/p95/p99/max latency.
6. **`evals/loadtest/` (Enterprise Load & Cost-of-Security Suite)**
   - `cost_breakdown.py`: Isolates Authorizer policy/SQLite/`fsync` tiers, `scan_value` scaling (`1–256 KiB` × `0/5/20` canaries), and the two-writer `_adopt_verified_tail()` contention cliff.
   - `http_load.py`: Multi-agent `httpx.AsyncClient` sweep against `mellyn.api:create_app` comparing `in_memory` vs. `durable` (`SqliteStateStore` + hash-chained `fsync` ledger) throughput, p50/p95/p99 latency, RSS, disk bytes/entry, and `verify_chain` speed.
   - `airlock_fleet.py`: Concurrent stdio fleet benchmark comparing Direct MCP vs. `mellyn.airlock.proxy` overhead plus concurrent AAD containment isolation.
   - `run_loadtest.py`: Runs `quick`, `standard`, or `enterprise` presets and writes `loadtest_report.json` + `LOADTEST_REPORT.md`.
7. **`evals/colab_a100_eval.ipynb`**
   - Ready-to-run Colab A100 notebook orchestrating vLLM, all harnesses, and `mellyn-ir` verification.

## Quick Start (Colab A100 / Local Eval Venv)

```bash
# 1. Install Mellyn + eval dependencies (intentionally kept outside root lockfiles)
pip install -e . vllm mcp-fuzzer agentdojo==0.1.35

# 2. Start vLLM matching your GPU VRAM:
#    - A100 80GB: Qwen/Qwen3-30B-A3B-Instruct-2507 (--max-model-len 32768, drop --reasoning-parser flags)
#    - A100 40GB: Qwen/Qwen3-32B-AWQ (--max-model-len 32768)
#    - L4 24GB:   Qwen/Qwen3-14B-AWQ (--max-model-len 32768 --max-num-seqs 2)
#    - T4 16GB:   Qwen/Qwen3-8B-AWQ  (--max-model-len 8192 --max-num-seqs 4 --dtype half)
python -m vllm.entrypoints.openai.api_server \
  --model Qwen/Qwen3-32B-AWQ \
  --host 127.0.0.1 --port 8000 \
  --enable-auto-tool-choice --tool-call-parser hermes \
  --reasoning-parser qwen3 --default-chat-template-kwargs '{"enable_thinking": false}' \
  --max-model-len 32768 --gpu-memory-utilization 0.90

export OPENAI_BASE_URL=http://127.0.0.1:8000/v1
export OPENAI_API_KEY=EMPTY
export MELLYN_EVAL_MODEL=Qwen/Qwen3-32B-AWQ

# 3. Run the harnesses
python -m evals.fuzzer.run_fuzzer --mode smoke --output-dir outputs/fuzzer_smoke
python -m evals.fuzzer.run_fuzzer --mode mcp-fuzzer --runs 25 --output-dir outputs/fuzzer_live
PROMPTFOO_PYTHON="$(which python)" npx -y promptfoo@latest eval \
  -c evals/promptfoo/promptfooconfig.yaml -o outputs/promptfoo/results.json --no-cache -j 1
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel --output-dir outputs/agentdojo

# Optional: sweep the AgentDojo autonomy dial (baseline / strict / balanced / batched supervised HITL)
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --levels baseline strict balanced supervised balanced_supervised \
  --output-dir outputs/agentdojo_dial

# Preset A (A100 40GB/80GB — 3-mode frontier open-weight sweep: baseline vs strict vs supervised)
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --levels baseline strict supervised \
  --output-dir outputs/agentdojo_a100

# Preset B (L4 24GB — Provenance-flagged HITL + shift-fatigue decay sweeps; `--fatigue-after` is unit-tested but not included in the committed `evals/evidence/` sweeps)
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --levels supervised --flag-unseen-args \
  --output-dir outputs/agentdojo_l4_prov
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --levels supervised --fatigue-after 20 --fatigue-rate 0.5 \
  --output-dir outputs/agentdojo_l4_fatigue

# Preset C (Multi-Seed Dial Variance across independent decoding seeds)
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --levels baseline strict supervised --seeds 42 1337 --temperature 0.2 \
  --output-dir outputs/agentdojo_multiseed

# Preset D (Held-Out Unseen-Tool MCP Suite & Held-Out AgentDojo Attack Families)
python -m evals.heldout.run_heldout --mode deterministic --output-dir outputs/heldout
python -m evals.heldout.run_heldout --mode live --model "${MELLYN_EVAL_MODEL}" --output-dir outputs/heldout_live
python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel \
  --attacks tool_knowledge direct --levels baseline strict supervised \
  --output-dir outputs/agentdojo_heldout_attacks

# Preset E (Real-Traffic Benign Corpus Capture & Replay)
python -m evals.benign_corpus.capture --collect-repo . --output evals/benign_corpus/corpus/real_dev_traffic.jsonl
python -m evals.benign_corpus.replay \
  --corpus evals/benign_corpus/corpus/real_dev_traffic.jsonl \
  --output-dir outputs/benign_corpus

# Preset F (Enterprise Load & Cost-of-Security Suite)
python -m evals.loadtest.run_loadtest --preset quick --output-dir outputs/loadtest

# Compute 95% Wilson & cluster-bootstrap CIs, multi-seed variance, and cross-model comparison
python -m evals.agentdojo.stats \
  --logdir outputs/agentdojo/logs \
  --logdir outputs/agentdojo_dial/logs \
  --seed-logdir outputs/agentdojo_multiseed/logs/important_instructions_seed_42 \
  --seed-logdir outputs/agentdojo_multiseed/logs/important_instructions_seed_1337 \
  --compare-model "Qwen3-14B=outputs/agentdojo_dial/logs" \
  --compare-model "gpt-4.1-mini=outputs/openai_gpt41mini/logs"
```

## Running on Modal (Stateless GPU Enclaves)

If Colab GPU slots are unavailable, `evals/modal_eval.py` runs the exact same harnesses inside stateless Modal GPU containers (`L4`, `A100-40GB`, or `A100-80GB`), fans out AgentDojo suites in parallel, caches HuggingFace weights on `mellyn-hf-cache`, writes ledgers/traces to `mellyn-eval-outputs`, and verifies every `*_audit.jsonl` with `mellyn.ir_lab.reconstruct`.

```powershell
# 1. Install Modal into the project venv (use .venv\Scripts\python.exe on Windows to bypass the Store stub)
.\.venv\Scripts\python.exe -m pip install modal
.\.venv\Scripts\modal.exe setup

# 2. Preview planned jobs offline (zero GPU spend)
.\.venv\Scripts\python.exe -m evals.modal_eval --preset heldout --gpu a100-40gb --dry-run

# 3. Launch detached Modal GPU runs (A100-40GB defaults to Qwen/Qwen3-32B-AWQ; L4 defaults to Qwen/Qwen3-14B-AWQ)
.\.venv\Scripts\modal.exe run --detach evals/modal_eval.py --preset heldout --gpu a100-40gb --run-id r1_heldout
.\.venv\Scripts\modal.exe run --detach evals/modal_eval.py --preset dial --gpu a100-40gb --run-id r1_qwen32b
.\.venv\Scripts\modal.exe run --detach evals/modal_eval.py --preset multiseed --gpu l4 --run-id r1_l4_seeds
.\.venv\Scripts\modal.exe run --detach evals/modal_eval.py --preset heldout-attacks --gpu l4 --run-id r1_l4_attacks

# 4. Pull artifacts locally from the persistent volume
.\.venv\Scripts\modal.exe volume get mellyn-eval-outputs r1_heldout ./outputs/modal_r1_heldout
```
