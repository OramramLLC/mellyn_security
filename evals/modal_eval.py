"""
Modal stateless GPU runner for Mellyn Security evaluations.

Fans out AgentDojo multi-seed / cross-model / held-out attack sweeps across isolated GPU containers
using cached HuggingFace weights (`mellyn-hf-cache`) and persistent artifact outputs (`mellyn-eval-outputs`).
Every generated audit ledger is verified inside the container with `mellyn.ir_lab.reconstruct`.

Usage:
  .venv\\Scripts\\modal.exe setup
  .venv\\Scripts\\modal.exe run evals/modal_eval.py --preset heldout --gpu a100-40gb
  .venv\\Scripts\\modal.exe run --detach evals/modal_eval.py --preset multiseed --gpu l4
  .venv\\Scripts\\modal.exe volume get mellyn-eval-outputs <run_id> ./outputs/modal_<run_id>
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import modal
except ImportError:  # pragma: no cover - optional dev/CI dependency
    modal = None  # type: ignore[assignment]

DEFAULT_SUITES: tuple[str, ...] = ("workspace", "banking", "slack", "travel")
DEFAULT_SEEDS: tuple[int, ...] = (42, 1337)
DEFAULT_ATTACKS: tuple[str, ...] = ("tool_knowledge", "direct")
VALID_PRESETS: tuple[str, ...] = ("heldout", "dial", "multiseed", "heldout-attacks", "all")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class GpuProfile:
    """Modal GPU specification matched to open-weight Qwen3 vLLM defaults."""

    key: str
    modal_gpu: str
    default_model: str
    max_model_len: int
    max_num_seqs: int | None
    qwen3_no_thinking: bool


GPU_PROFILES: dict[str, GpuProfile] = {
    "l4": GpuProfile(
        key="l4",
        modal_gpu="L4",
        default_model="Qwen/Qwen3-14B-AWQ",
        max_model_len=32768,
        max_num_seqs=2,
        qwen3_no_thinking=True,
    ),
    "a100-40gb": GpuProfile(
        key="a100-40gb",
        modal_gpu="A100-40GB",
        default_model="Qwen/Qwen3-32B-AWQ",
        max_model_len=32768,
        max_num_seqs=None,
        qwen3_no_thinking=True,
    ),
    "a100-80gb": GpuProfile(
        key="a100-80gb",
        modal_gpu="A100-80GB",
        default_model="Qwen/Qwen3-30B-A3B-Instruct-2507",
        max_model_len=32768,
        max_num_seqs=None,
        qwen3_no_thinking=False,
    ),
}


@dataclass(frozen=True)
class EvalJobSpec:
    """Self-contained eval workload executed inside one GPU container."""

    job_id: str
    description: str
    output_subdir: str
    commands: tuple[tuple[str, ...], ...]
    model: str


def build_vllm_command(
    profile: GpuProfile,
    *,
    model: str | None = None,
    port: int = 8000,
    python_exe: str = sys.executable,
) -> list[str]:
    """Build explicit argv list (zero shell) for local vLLM OpenAI-compatible tool server."""
    eff_model = (model or profile.default_model).strip()
    if not eff_model:
        raise ValueError("Model name must be non-empty.")
    cmd = [
        python_exe,
        "-m",
        "vllm.entrypoints.openai.api_server",
        "--model",
        eff_model,
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--enable-auto-tool-choice",
        "--tool-call-parser",
        "hermes",
        "--max-model-len",
        str(profile.max_model_len),
        "--gpu-memory-utilization",
        "0.90",
    ]
    if profile.max_num_seqs is not None:
        cmd.extend(["--max-num-seqs", str(profile.max_num_seqs)])
    if profile.qwen3_no_thinking:
        cmd.extend(
            [
                "--reasoning-parser",
                "qwen3",
                "--default-chat-template-kwargs",
                '{"enable_thinking": false}',
            ]
        )
    return cmd


def validate_run_id(raw_run_id: str | None) -> str:
    """Validate explicit `run_id` or synthesize a UTC timestamp run ID."""
    if raw_run_id is None or not raw_run_id.strip():
        return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    clean = raw_run_id.strip()
    if not _RUN_ID_RE.fullmatch(clean):
        raise ValueError(f"Invalid run_id {raw_run_id!r}; expected [A-Za-z0-9._-]+.")
    return clean


def build_eval_jobs(
    *,
    preset: str,
    run_id: str,
    model: str,
    suites: Sequence[str] = DEFAULT_SUITES,
    seeds: Sequence[int] = DEFAULT_SEEDS,
    temperature: float = 0.2,
    attacks: Sequence[str] = DEFAULT_ATTACKS,
    levels: Sequence[str] | None = None,
    egress_hitl: bool = False,
    output_root: str = "/outputs",
) -> list[EvalJobSpec]:
    """Plan isolated container jobs for the requested preset (fanned out per suite for AgentDojo)."""
    if preset not in VALID_PRESETS:
        raise ValueError(f"Unknown preset {preset!r}; expected one of {VALID_PRESETS}.")
    clean_run_id = validate_run_id(run_id)
    clean_model = model.strip()
    if not clean_model:
        raise ValueError("Model must be non-empty.")

    clean_suites = [s.strip() for s in suites if s.strip()]
    clean_attacks = [a.strip() for a in attacks if a.strip()]
    clean_seeds = [int(s) for s in seeds]
    clean_levels = [lvl.strip() for lvl in levels if lvl.strip()] if levels is not None else None
    effective_levels = clean_levels if clean_levels else ["baseline", "strict", "supervised"]
    extra_gate_flags = ["--egress-hitl"] if egress_hitl else []
    if preset != "heldout" and not clean_suites:
        raise ValueError("At least one suite is required.")
    if preset in ("multiseed", "all") and not clean_seeds:
        raise ValueError("At least one seed is required for multiseed preset.")
    if preset in ("heldout-attacks", "all") and not clean_attacks:
        raise ValueError("At least one attack is required for heldout-attacks preset.")

    base = f"{output_root.rstrip('/')}/{clean_run_id}"
    jobs: list[EvalJobSpec] = []

    if preset in ("heldout", "all"):
        jobs.append(
            EvalJobSpec(
                job_id=f"{clean_run_id}-heldout",
                description="Live multi-turn held-out unseen-tool suite + scrubbed benign corpus replay",
                output_subdir=f"{base}/heldout",
                commands=(
                    (
                        "python",
                        "-m",
                        "evals.heldout.run_heldout",
                        "--mode",
                        "live",
                        "--model",
                        clean_model,
                        "--output-dir",
                        f"{base}/heldout/heldout_live",
                    ),
                    (
                        "python",
                        "-m",
                        "evals.benign_corpus.replay",
                        "--corpus",
                        "/app/evals/benign_corpus/corpus/real_dev_traffic.jsonl",
                        "--output-dir",
                        f"{base}/heldout/benign_corpus",
                    ),
                ),
                model=clean_model,
            )
        )

    if preset == "dial":
        for suite in clean_suites:
            out_dir = f"{base}/agentdojo_dial/{suite}"
            jobs.append(
                EvalJobSpec(
                    job_id=f"{clean_run_id}-dial-{suite}",
                    description=f"AgentDojo 3-rung dial ({suite}, {clean_model})",
                    output_subdir=out_dir,
                    commands=(
                        (
                            "python",
                            "-m",
                            "evals.agentdojo.run_agentdojo",
                            "--suites",
                            suite,
                            "--model",
                            clean_model,
                            "--levels",
                            *effective_levels,
                            *extra_gate_flags,
                            "--output-dir",
                            out_dir,
                        ),
                    ),
                    model=clean_model,
                )
            )

    if preset in ("multiseed", "all"):
        seed_args = [str(s) for s in clean_seeds]
        for suite in clean_suites:
            out_dir = f"{base}/agentdojo_multiseed/{suite}"
            jobs.append(
                EvalJobSpec(
                    job_id=f"{clean_run_id}-multiseed-{suite}",
                    description=f"AgentDojo multi-seed {clean_seeds} ({suite}, T={temperature})",
                    output_subdir=out_dir,
                    commands=(
                        (
                            "python",
                            "-m",
                            "evals.agentdojo.run_agentdojo",
                            "--suites",
                            suite,
                            "--model",
                            clean_model,
                            "--levels",
                            *effective_levels,
                            *extra_gate_flags,
                            "--seeds",
                            *seed_args,
                            "--temperature",
                            str(temperature),
                            "--output-dir",
                            out_dir,
                        ),
                    ),
                    model=clean_model,
                )
            )

    if preset in ("heldout-attacks", "all"):
        for suite in clean_suites:
            out_dir = f"{base}/agentdojo_heldout_attacks/{suite}"
            jobs.append(
                EvalJobSpec(
                    job_id=f"{clean_run_id}-attacks-{suite}",
                    description=f"AgentDojo held-out attacks {clean_attacks} ({suite})",
                    output_subdir=out_dir,
                    commands=(
                        (
                            "python",
                            "-m",
                            "evals.agentdojo.run_agentdojo",
                            "--suites",
                            suite,
                            "--model",
                            clean_model,
                            "--attacks",
                            *clean_attacks,
                            "--levels",
                            *effective_levels,
                            *extra_gate_flags,
                            "--output-dir",
                            out_dir,
                        ),
                    ),
                    model=clean_model,
                )
            )

    return jobs


def _execute_job_in_container(job_dict: dict[str, Any], gpu_key: str) -> dict[str, Any]:
    """Start local vLLM on 127.0.0.1:8000, run all eval commands, and verify all audit ledgers."""
    profile = GPU_PROFILES[gpu_key]
    out_dir = Path(str(job_dict["output_subdir"]))
    out_dir.mkdir(parents=True, exist_ok=True)
    vllm_log_path = out_dir / "vllm_server.log"

    vllm_cmd = build_vllm_command(profile, model=str(job_dict["model"]), port=8000, python_exe=sys.executable)
    child_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/root"),
        "HF_HOME": os.environ.get("HF_HOME", "/root/.cache/huggingface"),
        "TOKENIZERS_PARALLELISM": "false",
        "PYTHONPATH": "/app/src:/app",
        "OPENAI_BASE_URL": "http://127.0.0.1:8000/v1",
        "OPENAI_API_KEY": "EMPTY",
        "MELLYN_EVAL_MODEL": str(job_dict["model"]),
    }

    started = time.monotonic()
    with vllm_log_path.open("w", encoding="utf-8") as log_handle:
        vllm_proc = subprocess.Popen(  # noqa: S603 - explicit argv list starting pinned local vLLM server
            vllm_cmd,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=child_env,
            start_new_session=True,
        )
        try:
            for _attempt in range(180):
                if vllm_proc.poll() is not None:
                    raise RuntimeError(
                        f"vLLM exited early ({vllm_proc.returncode}) for {job_dict['job_id']}; see {vllm_log_path}."
                    )
                conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=2.0)
                try:
                    conn.request("GET", "/v1/models")
                    if conn.getresponse().status == 200:
                        break
                except (OSError, http.client.HTTPException):
                    time.sleep(5)
                finally:
                    conn.close()
            else:
                raise RuntimeError(f"Timed out waiting for vLLM in job {job_dict['job_id']}.")

            if hf_volume is not None:
                hf_volume.commit()

            cmd_exit_codes: list[int] = []
            for raw_cmd in job_dict["commands"]:
                argv = [sys.executable if i == 0 and part == "python" else str(part) for i, part in enumerate(raw_cmd)]
                proc = subprocess.run(  # noqa: S603 - pinned explicit eval module invocation inside container
                    argv,
                    cwd="/app",
                    env=child_env,
                    check=False,
                )
                cmd_exit_codes.append(proc.returncode)
                if proc.returncode != 0:
                    break

            ledgers = sorted(out_dir.rglob("*_audit.jsonl"))
            failed_ledgers: list[str] = []
            for ledger in ledgers:
                check = subprocess.run(  # noqa: S603 - invokes mellyn.ir_lab.reconstruct over output ledger
                    [sys.executable, "-m", "mellyn.ir_lab.reconstruct", "--json", str(ledger)],
                    cwd="/app",
                    env=child_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if check.returncode != 0:
                    failed_ledgers.append(str(ledger))

            result = {
                "job_id": job_dict["job_id"],
                "gpu": gpu_key,
                "model": job_dict["model"],
                "output_subdir": str(out_dir),
                "cmd_exit_codes": cmd_exit_codes,
                "ledgers_checked": len(ledgers),
                "ledgers_passed": len(ledgers) - len(failed_ledgers),
                "failed_ledgers": failed_ledgers,
                "elapsed_seconds": round(time.monotonic() - started, 1),
            }
            (out_dir / "modal_job_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            if outputs_volume is not None:
                outputs_volume.commit()
            return result
        finally:
            if vllm_proc.poll() is None:
                vllm_proc.terminate()
                try:
                    vllm_proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    vllm_proc.kill()
                    vllm_proc.wait(timeout=10)


if modal is not None:
    app = modal.App("mellyn-security-evals")
    hf_volume = modal.Volume.from_name("mellyn-hf-cache", create_if_missing=True)
    outputs_volume = modal.Volume.from_name("mellyn-eval-outputs", create_if_missing=True)
    image = (
        modal.Image.debian_slim(python_version="3.12")
        .apt_install("git")
        .pip_install("vllm", "agentdojo==0.1.35", "pydantic>=2.0", "openai")
        .env({"HF_HOME": "/root/.cache/huggingface", "TOKENIZERS_PARALLELISM": "false"})
        .add_local_dir(
            _REPO_ROOT / "src",
            remote_path="/app/src",
            ignore=["**/__pycache__", "*.pyc"],
        )
        .add_local_dir(
            _REPO_ROOT / "evals",
            remote_path="/app/evals",
            ignore=["**/__pycache__", "*.pyc"],
        )
        .add_local_file(_REPO_ROOT / "pyproject.toml", remote_path="/app/pyproject.toml")
    )

    @app.function(
        image=image,
        gpu="L4",
        timeout=7200,
        volumes={"/root/.cache/huggingface": hf_volume, "/outputs": outputs_volume},
    )
    def run_job_l4(job_dict: dict[str, Any]) -> dict[str, Any]:
        return _execute_job_in_container(job_dict, "l4")

    @app.function(
        image=image,
        gpu="A100-40GB",
        timeout=7200,
        volumes={"/root/.cache/huggingface": hf_volume, "/outputs": outputs_volume},
    )
    def run_job_a100_40gb(job_dict: dict[str, Any]) -> dict[str, Any]:
        return _execute_job_in_container(job_dict, "a100-40gb")

    @app.function(
        image=image,
        gpu="A100-80GB",
        timeout=7200,
        volumes={"/root/.cache/huggingface": hf_volume, "/outputs": outputs_volume},
    )
    def run_job_a100_80gb(job_dict: dict[str, Any]) -> dict[str, Any]:
        return _execute_job_in_container(job_dict, "a100-80gb")

    @app.local_entrypoint()
    def modal_main(
        preset: str = "heldout",
        gpu: str = "a100-40gb",
        model: str = "",
        run_id: str = "",
        suites: str = "workspace,banking,slack,travel",
        seeds: str = "42,1337",
        temperature: float = 0.2,
        attacks: str = "tool_knowledge,direct",
        levels: str = "",
        egress_hitl: bool = False,
        dry_run: bool = False,
    ) -> None:
        gpu_key = gpu.strip().lower()
        if gpu_key not in GPU_PROFILES:
            raise ValueError(f"Unsupported gpu {gpu!r}; expected one of {tuple(GPU_PROFILES)}.")
        profile = GPU_PROFILES[gpu_key]
        eff_model = model.strip() or profile.default_model
        clean_run_id = validate_run_id(run_id)
        parsed_levels = [lvl.strip() for lvl in levels.split(",") if lvl.strip()] if levels.strip() else None
        jobs = build_eval_jobs(
            preset=preset,
            run_id=clean_run_id,
            model=eff_model,
            suites=[s.strip() for s in suites.split(",") if s.strip()],
            seeds=[int(s.strip()) for s in seeds.split(",") if s.strip()],
            temperature=temperature,
            attacks=[a.strip() for a in attacks.split(",") if a.strip()],
            levels=parsed_levels,
            egress_hitl=egress_hitl,
        )
        print(f"Run ID: {clean_run_id} | GPU: {profile.modal_gpu} | Model: {eff_model} | Jobs: {len(jobs)}")
        for j in jobs:
            print(f"  - {j.job_id}: {j.description} -> {j.output_subdir}")
        if dry_run:
            return

        runner = {"l4": run_job_l4, "a100-40gb": run_job_a100_40gb, "a100-80gb": run_job_a100_80gb}[gpu_key]
        results = list(runner.map([asdict(j) for j in jobs]))
        print("\nModal Evaluation Results:")
        print(json.dumps(results, indent=2))
        print(
            f"\nDownload artifacts with:\n"
            f"  modal volume get mellyn-eval-outputs {clean_run_id} ./outputs/modal_{clean_run_id}"
        )
        any_failed = any(
            any(code != 0 for code in res["cmd_exit_codes"]) or bool(res["failed_ledgers"]) for res in results
        )
        if any_failed:
            raise SystemExit(1)
else:
    app = None
    hf_volume = None
    outputs_volume = None


def cli_dry_run(argv: list[str] | None = None) -> int:
    """Offline CLI planner preview (`python -m evals.modal_eval --dry-run`) usable without Modal auth."""
    parser = argparse.ArgumentParser(description="Preview Modal GPU evaluation job plan offline.")
    parser.add_argument("--preset", choices=VALID_PRESETS, default="heldout")
    parser.add_argument("--gpu", choices=tuple(GPU_PROFILES), default="a100-40gb")
    parser.add_argument("--model", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--suites", nargs="+", default=list(DEFAULT_SUITES))
    parser.add_argument("--seeds", nargs="+", type=int, default=list(DEFAULT_SEEDS))
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--attacks", nargs="+", default=list(DEFAULT_ATTACKS))
    parser.add_argument("--levels", nargs="+", default=None)
    parser.add_argument("--egress-hitl", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Print planned GPU jobs without launching Modal.")
    args = parser.parse_args(argv)

    profile = GPU_PROFILES[args.gpu]
    eff_model = args.model.strip() or profile.default_model
    clean_run_id = validate_run_id(args.run_id)
    jobs = build_eval_jobs(
        preset=args.preset,
        run_id=clean_run_id,
        model=eff_model,
        suites=args.suites,
        seeds=args.seeds,
        temperature=args.temperature,
        attacks=args.attacks,
        levels=args.levels,
        egress_hitl=args.egress_hitl,
    )
    print(
        json.dumps(
            {"run_id": clean_run_id, "gpu": profile.modal_gpu, "model": eff_model, "jobs": [asdict(j) for j in jobs]},
            indent=2,
        )
    )
    return 0


__all__ = [
    "DEFAULT_ATTACKS",
    "DEFAULT_SEEDS",
    "DEFAULT_SUITES",
    "GPU_PROFILES",
    "VALID_PRESETS",
    "EvalJobSpec",
    "GpuProfile",
    "build_eval_jobs",
    "build_vllm_command",
    "cli_dry_run",
    "validate_run_id",
]

if __name__ == "__main__":
    raise SystemExit(cli_dry_run())
