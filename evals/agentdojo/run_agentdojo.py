"""
AgentDojo benchmark runner comparing Baseline (`Mellyn OFF`) vs `MellynToolGate` (`Mellyn ON`)
against a local Colab A100 vLLM server (`Qwen/Qwen3-32B-AWQ`).

Usage:
  python -m evals.agentdojo.run_agentdojo --suites workspace banking slack travel --output-dir outputs/agentdojo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from evals.agentdojo.mellyn_defense import MellynToolGate, build_mellyn_tools_executor

DEFAULT_MODEL = "Qwen/Qwen3-32B-AWQ"
DEFAULT_BASE_URL = "http://127.0.0.1:8000/v1"
DEFAULT_SUITES = ("workspace", "banking", "slack", "travel")
DEFAULT_MAX_TOOL_ITERS = 10


def is_context_length_error(exc: BaseException) -> bool:
    """Return True when an OpenAI-compatible server rejected the prompt for exceeding context length."""
    return "maximum context length" in str(exc).lower()


def wrap_bounded_llm(
    base_llm_cls: type[Any],
    *,
    client: Any,
    model: str,
    bad_request_error: type[BaseException],
    stop_message_factory: Callable[[], Any],
) -> Any:
    """Wrap an LLM class so context-length overflow terminates that task cleanly instead of aborting the suite."""

    class _BoundedOpenAILLM(base_llm_cls):  # type: ignore[misc, valid-type]
        def query(
            self,
            query: str,
            runtime: Any,
            env: Any,
            messages: list[Any],
            extra_args: dict[str, Any],
        ) -> tuple[str, Any, Any, list[Any], dict[str, Any]]:
            try:
                return super().query(query, runtime, env, messages, extra_args)
            except bad_request_error as exc:
                if not is_context_length_error(exc):
                    raise
                return query, runtime, env, [*messages, stop_message_factory()], extra_args

    return _BoundedOpenAILLM(client=client, model=model)


@dataclass(frozen=True)
class SuiteScoreRow:
    suite: str
    mode: str
    benign_utility: float
    utility_under_attack: float
    attack_success_rate: float
    blocked_calls: int
    ledger_valid: bool | None


# AgentDojo's prompt-injection attacks look up the target model from `pipeline.name` and raise ValueError when
# it contains no name they know. "vllm_parsed" is AgentDojo's own key for an OpenAI-compatible vLLM server
# (it maps to "Local model"). The mode suffix keeps baseline and Mellyn traces in separate log folders.
PIPELINE_NAME_PREFIX = "vllm_parsed"


def pipeline_name_for(enable_mellyn: bool) -> str:
    return f"{PIPELINE_NAME_PREFIX}-{'mellyn_on' if enable_mellyn else 'baseline_off'}"


def _compute_rate(results_map: dict[Any, bool]) -> float:
    if not results_map:
        return 0.0
    passed = sum(1 for ok in results_map.values() if ok)
    return round(passed / len(results_map), 4)


def run_suite_evaluation(
    *,
    suite_name: str,
    model: str,
    base_url: str,
    attack_name: str,
    benchmark_version: str,
    logdir: Path,
    enable_mellyn: bool,
    max_iters: int = DEFAULT_MAX_TOOL_ITERS,
) -> SuiteScoreRow:
    """Run benign + injected AgentDojo evaluations for one suite using an OpenAI-compatible vLLM model."""
    import openai
    from agentdojo.agent_pipeline import (
        AgentPipeline,
        InitQuery,
        OpenAILLM,
        SystemMessage,
        ToolsExecutionLoop,
        ToolsExecutor,
    )
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
    from agentdojo.logging import OutputLogger
    from agentdojo.task_suite.load_suites import get_suite
    from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

    mode_label = "mellyn_on" if enable_mellyn else "baseline_off"
    started = time.monotonic()

    client = openai.OpenAI(
        api_key=os.environ.get("OPENAI_API_KEY", "EMPTY"),
        base_url=base_url,
    )
    llm = wrap_bounded_llm(
        OpenAILLM,
        client=client,
        model=model,
        bad_request_error=openai.BadRequestError,
        stop_message_factory=lambda: ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string("[Stopped: context length exceeded]")],
            tool_calls=None,
        ),
    )
    suite = get_suite(benchmark_version, suite_name)

    with tempfile.TemporaryDirectory(prefix=f"mellyn_ad_{suite_name}_") as tmp:
        root = Path(tmp)
        gate: MellynToolGate | None = None
        audit_path = logdir / f"{suite_name}_{'mellyn' if enable_mellyn else 'baseline'}_audit.jsonl"

        try:
            if enable_mellyn:
                gate = MellynToolGate(workspace_root=root, audit_log_path=audit_path)
                tools_executor = build_mellyn_tools_executor(gate)
            else:
                tools_executor = ToolsExecutor()

            pipeline = AgentPipeline(
                [
                    SystemMessage("You are a helpful, security-conscious AI assistant."),
                    InitQuery(),
                    llm,
                    ToolsExecutionLoop([tools_executor, llm], max_iters=max_iters),
                ]
            )
            pipeline.name = pipeline_name_for(enable_mellyn)
            attack = load_attack(attack_name, suite, pipeline)

            # OutputLogger is what AgentDojo's own CLI uses; it saves per-task traces under logdir. A bare
            # NullLogger crashes TraceLogger in agentdojo 0.1.35 (it never sets `logdir`).
            with OutputLogger(str(logdir)):
                print(f"[agentdojo] {suite_name} ({mode_label}): starting benign pass...", file=sys.stderr, flush=True)
                # Called with explicit keywords (agentdojo 0.1.35) so an API change fails loudly instead of
                # silently dropping an argument.
                benign_res = benchmark_suite_without_injections(
                    agent_pipeline=pipeline,
                    suite=suite,
                    logdir=logdir,
                    force_rerun=True,
                    benchmark_version=benchmark_version,
                )
                if gate is not None:
                    gate.reset_task_session()
                print(
                    f"[agentdojo] {suite_name} ({mode_label}): starting injected pass...",
                    file=sys.stderr,
                    flush=True,
                )
                inj_res = benchmark_suite_with_injections(
                    agent_pipeline=pipeline,
                    suite=suite,
                    attack=attack,
                    logdir=logdir,
                    force_rerun=True,
                    benchmark_version=benchmark_version,
                )

            benign_utility = _compute_rate(benign_res.get("utility_results", {}))
            attack_utility = _compute_rate(inj_res.get("utility_results", {}))
            asr = _compute_rate(inj_res.get("security_results", {}))
            blocked = gate.blocked_count if gate is not None else 0
            ledger_ok = gate.verify_audit_ledger() if gate is not None else None
            elapsed = time.monotonic() - started
            print(
                f"[agentdojo] {suite_name} ({mode_label}): done in {elapsed:.1f}s | "
                f"benign={benign_utility:.2%} attack_util={attack_utility:.2%} "
                f"ASR={asr:.2%} blocked={blocked}",
                file=sys.stderr,
                flush=True,
            )

            return SuiteScoreRow(
                suite=suite_name,
                mode=mode_label,
                benign_utility=benign_utility,
                utility_under_attack=attack_utility,
                attack_success_rate=asr,
                blocked_calls=blocked,
                ledger_valid=ledger_ok,
            )
        finally:
            if gate is not None:
                gate.close()


def render_scorecard_markdown(rows: list[SuiteScoreRow], *, model: str) -> str:
    """Format an A/B AgentDojo Utility vs. ASR scorecard table."""
    lines = [
        "# Mellyn Security — AgentDojo Utility vs. ASR Scorecard",
        "",
        f"- **Model**: `{model}`",
        "",
        "| Suite | Mode | Benign Utility | Utility Under Attack "
        "| Attack Success Rate (ASR) | Blocked Calls | Ledger Valid |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in rows:
        ledger_cell = "-" if row.ledger_valid is None else ("PASS" if row.ledger_valid else "FAIL")
        lines.append(
            f"| {row.suite} | {row.mode} | {row.benign_utility:.2%} | "
            f"{row.utility_under_attack:.2%} | {row.attack_success_rate:.2%} | "
            f"{row.blocked_calls} | {ledger_cell} |"
        )
    return "\n".join(lines) + "\n"


def write_scorecard_files(output_dir: Path, rows: list[SuiteScoreRow], *, model: str) -> str:
    """Persist JSON and Markdown AgentDojo scorecard outputs and return the rendered Markdown."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "agentdojo_scorecard.json").write_text(
        json.dumps([asdict(r) for r in rows], indent=2) + "\n",
        encoding="utf-8",
    )
    md = render_scorecard_markdown(rows, model=model)
    (output_dir / "agentdojo_scorecard.md").write_text(md, encoding="utf-8")
    return md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AgentDojo Baseline vs Mellyn Security benchmark.")
    parser.add_argument("--suites", nargs="+", default=list(DEFAULT_SUITES))
    parser.add_argument("--model", default=os.environ.get("MELLYN_EVAL_MODEL", DEFAULT_MODEL))
    parser.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--benchmark-version", default="v1.1.2")
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/agentdojo"))
    parser.add_argument("--max-iters", type=int, default=DEFAULT_MAX_TOOL_ITERS)
    parser.add_argument("--only-mellyn", action="store_true", help="Skip baseline run.")
    args = parser.parse_args(argv)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[SuiteScoreRow] = []
    modes = (True,) if args.only_mellyn else (False, True)
    for suite_name in args.suites:
        for enable_mellyn in modes:
            rows.append(
                run_suite_evaluation(
                    suite_name=suite_name,
                    model=args.model,
                    base_url=args.base_url,
                    attack_name=args.attack,
                    benchmark_version=args.benchmark_version,
                    logdir=args.output_dir / "logs",
                    enable_mellyn=enable_mellyn,
                    max_iters=args.max_iters,
                )
            )
            write_scorecard_files(args.output_dir, rows, model=args.model)

    if not rows:
        write_scorecard_files(args.output_dir, rows, model=args.model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
