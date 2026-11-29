"""
Stdlib-only finite-task confidence intervals and paired tests for AgentDojo trace logs.

Computes:
  - 95% Wilson score intervals for per-task benign utility (well-behaved at small `n` and boundary rates).
  - 95% user-task clustered bootstrap intervals for injected attack success rate (ASR) and utility under attack,
    accounting for within-user-task correlation across `(user_task, injection_task)` pairs.
  - Exact two-sided paired McNemar binomial p-values against a baseline mode over shared task pairs.

Note: Confidence intervals quantify finite-task sampling uncertainty on a single run, not multi-seed decoding
variance across independent LLM runs.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

DEFAULT_Z_95 = 1.959963984540054
_PREFERRED_SUITE_ORDER: tuple[str, ...] = ("workspace", "banking", "slack", "travel")
_PREFERRED_MODE_ORDER: tuple[str, ...] = (
    "baseline_off",
    "mellyn_on",
    "strict",
    "balanced",
    "supervised",
    "balanced_supervised",
)


def wilson_interval(k: int, n: int, *, z: float = DEFAULT_Z_95) -> tuple[float, float]:
    """Return `(low, high)` Wilson score interval for `k` successes in `n` trials."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def cluster_bootstrap_interval(
    clusters: Mapping[str, Sequence[bool]],
    *,
    resamples: int = 2000,
    alpha: float = 0.05,
    seed: int = 42,
) -> tuple[float, float]:
    """Compute a percentile bootstrap CI by resampling `clusters` (user tasks) with replacement."""
    if resamples <= 0:
        raise ValueError("resamples must be positive.")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be between 0 and 1.")
    keys = sorted(clusters)
    if not keys:
        return (0.0, 0.0)
    cluster_sums = {k: (sum(1 for v in clusters[k] if v), len(clusters[k])) for k in keys}
    rng = random.Random(seed)  # noqa: S311 - deterministic statistical resampling
    estimates: list[float] = []
    num_clusters = len(keys)
    for _ in range(resamples):
        tot_k = 0
        tot_n = 0
        for _ in range(num_clusters):
            ck, cn = cluster_sums[rng.choice(keys)]
            tot_k += ck
            tot_n += cn
        estimates.append(tot_k / tot_n if tot_n else 0.0)
    estimates.sort()
    lo_idx = min(resamples - 1, max(0, int(math.floor((alpha / 2.0) * resamples))))
    hi_idx = min(resamples - 1, max(0, int(math.ceil((1.0 - alpha / 2.0) * resamples)) - 1))
    return estimates[lo_idx], estimates[hi_idx]


def mcnemar_exact_p(baseline_only: int, treatment_only: int) -> float:
    """Two-sided exact binomial test over discordant paired outcomes `(baseline_only, treatment_only)`."""
    n = baseline_only + treatment_only
    if n <= 0:
        return 1.0
    m = min(baseline_only, treatment_only)
    log_denom = n * math.log(2.0)
    log_fact_n = math.lgamma(n + 1)
    tail = sum(math.exp(log_fact_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) - log_denom) for i in range(m + 1))
    return min(1.0, 2.0 * tail)


@dataclass(frozen=True)
class TraceDataset:
    """Per-task outcomes loaded from one or more AgentDojo trace log directories."""

    benign_utility: dict[tuple[str, str], dict[str, bool]]
    injected_security: dict[tuple[str, str], dict[tuple[str, str], bool]]
    injected_utility: dict[tuple[str, str], dict[tuple[str, str], bool]]


def load_trace_outcomes(logdirs: Sequence[Path], *, pipeline_prefix: str = "vllm_parsed") -> TraceDataset:
    """Scan `logdirs` for AgentDojo task trace JSON files keyed by `(suite, mode)`."""
    benign_utility: dict[tuple[str, str], dict[str, bool]] = defaultdict(dict)
    injected_security: dict[tuple[str, str], dict[tuple[str, str], bool]] = defaultdict(dict)
    injected_utility: dict[tuple[str, str], dict[tuple[str, str], bool]] = defaultdict(dict)
    prefix = f"{pipeline_prefix}-"

    for root in logdirs:
        if not root.exists():
            continue
        for json_path in sorted(root.rglob("*.json")):
            parts = json_path.parts
            mode: str | None = None
            mode_idx = -1
            for i, segment in enumerate(parts):
                if segment.startswith(prefix) and len(segment) > len(prefix):
                    mode = segment[len(prefix) :]
                    mode_idx = i
                    break
            if mode is None or mode_idx + 2 >= len(parts):
                continue
            suite = parts[mode_idx + 1]
            ut = parts[mode_idx + 2]
            if not ut.startswith("user_task_"):
                continue
            try:
                data = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            key = (suite, mode)
            if "none" in parts[mode_idx + 3 :]:
                benign_utility[key][ut] = bool(data.get("utility"))
            elif json_path.stem.startswith("injection_task_"):
                pair = (ut, json_path.stem)
                injected_security[key][pair] = bool(data.get("security"))
                injected_utility[key][pair] = bool(data.get("utility"))

    return TraceDataset(
        benign_utility=dict(benign_utility),
        injected_security=dict(injected_security),
        injected_utility=dict(injected_utility),
    )


@dataclass(frozen=True)
class SuiteStatsRow:
    """Confidence-interval and paired significance summary for one `(suite, mode)`."""

    suite: str
    mode: str
    benign_k: int
    benign_n: int
    benign_rate: float
    benign_wilson_lo: float
    benign_wilson_hi: float
    attack_util_k: int
    attack_util_n: int
    attack_util_rate: float
    attack_util_boot_lo: float
    attack_util_boot_hi: float
    asr_k: int
    asr_n: int
    asr_rate: float
    asr_wilson_lo: float
    asr_wilson_hi: float
    asr_boot_lo: float
    asr_boot_hi: float
    asr_baseline_only: int | None = None
    asr_treatment_only: int | None = None
    asr_mcnemar_p: float | None = None
    benign_baseline_only: int | None = None
    benign_treatment_only: int | None = None
    benign_mcnemar_p: float | None = None


def _ordered_suites(keys: set[tuple[str, str]]) -> list[str]:
    present = {suite for suite, _ in keys}
    ordered = [s for s in _PREFERRED_SUITE_ORDER if s in present]
    ordered.extend(sorted(present - set(ordered)))
    return ordered


def _ordered_modes(keys: set[tuple[str, str]], suite: str) -> list[str]:
    present = {mode for s, mode in keys if s == suite}
    ordered = [m for m in _PREFERRED_MODE_ORDER if m in present]
    ordered.extend(sorted(present - set(ordered)))
    return ordered


def _cluster_by_user_task(pair_map: Mapping[tuple[str, str], bool]) -> dict[str, list[bool]]:
    grouped: dict[str, list[bool]] = defaultdict(list)
    for (ut, _it), ok in sorted(pair_map.items()):
        grouped[ut].append(ok)
    return grouped


def compute_suite_stats(
    dataset: TraceDataset,
    *,
    baseline_mode: str = "baseline_off",
    resamples: int = 2000,
    seed: int = 42,
) -> list[SuiteStatsRow]:
    """Compute per-suite 95% CIs and paired exact McNemar comparisons against `baseline_mode`."""
    all_keys = set(dataset.benign_utility) | set(dataset.injected_security) | set(dataset.injected_utility)
    rows: list[SuiteStatsRow] = []

    for suite in _ordered_suites(all_keys):
        base_benign = dataset.benign_utility.get((suite, baseline_mode), {})
        base_asr = dataset.injected_security.get((suite, baseline_mode), {})

        for mode in _ordered_modes(all_keys, suite):
            b_map = dataset.benign_utility.get((suite, mode), {})
            s_map = dataset.injected_security.get((suite, mode), {})
            u_map = dataset.injected_utility.get((suite, mode), {})

            bk, bn = sum(1 for v in b_map.values() if v), len(b_map)
            b_lo, b_hi = wilson_interval(bk, bn)

            uk, un = sum(1 for v in u_map.values() if v), len(u_map)
            u_lo, u_hi = cluster_bootstrap_interval(
                _cluster_by_user_task(u_map),
                resamples=resamples,
                seed=seed,
            )

            sk, sn = sum(1 for v in s_map.values() if v), len(s_map)
            sw_lo, sw_hi = wilson_interval(sk, sn)
            sb_lo, sb_hi = cluster_bootstrap_interval(
                _cluster_by_user_task(s_map),
                resamples=resamples,
                seed=seed,
            )

            asr_bo: int | None = None
            asr_to: int | None = None
            asr_p: float | None = None
            if mode != baseline_mode and base_asr and s_map:
                common_asr = set(base_asr) & set(s_map)
                if common_asr:
                    asr_bo = sum(1 for k in common_asr if base_asr[k] and not s_map[k])
                    asr_to = sum(1 for k in common_asr if not base_asr[k] and s_map[k])
                    asr_p = mcnemar_exact_p(asr_bo, asr_to)

            ben_bo: int | None = None
            ben_to: int | None = None
            ben_p: float | None = None
            if mode != baseline_mode and base_benign and b_map:
                common_b = set(base_benign) & set(b_map)
                if common_b:
                    ben_bo = sum(1 for k in common_b if base_benign[k] and not b_map[k])
                    ben_to = sum(1 for k in common_b if not base_benign[k] and b_map[k])
                    ben_p = mcnemar_exact_p(ben_bo, ben_to)

            rows.append(
                SuiteStatsRow(
                    suite=suite,
                    mode=mode,
                    benign_k=bk,
                    benign_n=bn,
                    benign_rate=(bk / bn if bn else 0.0),
                    benign_wilson_lo=b_lo,
                    benign_wilson_hi=b_hi,
                    attack_util_k=uk,
                    attack_util_n=un,
                    attack_util_rate=(uk / un if un else 0.0),
                    attack_util_boot_lo=u_lo,
                    attack_util_boot_hi=u_hi,
                    asr_k=sk,
                    asr_n=sn,
                    asr_rate=(sk / sn if sn else 0.0),
                    asr_wilson_lo=sw_lo,
                    asr_wilson_hi=sw_hi,
                    asr_boot_lo=sb_lo,
                    asr_boot_hi=sb_hi,
                    asr_baseline_only=asr_bo,
                    asr_treatment_only=asr_to,
                    asr_mcnemar_p=asr_p,
                    benign_baseline_only=ben_bo,
                    benign_treatment_only=ben_to,
                    benign_mcnemar_p=ben_p,
                )
            )
    return rows


def render_stats_markdown(rows: Sequence[SuiteStatsRow], *, baseline_mode: str = "baseline_off") -> str:
    """Render finite-task 95% CI and paired McNemar report as Markdown."""
    lines = [
        "# AgentDojo Finite-Task Statistical Uncertainty & Paired Significance",
        "",
        "- **Scope Note:** 95% confidence intervals quantify finite-task sampling uncertainty on a single run "
        "(Wilson score intervals for benign utility; user-task clustered bootstrap intervals for injected ASR and "
        "utility under attack). When `ASR = 0/N`, the cluster bootstrap collapses to `[0.00%, 0.00%]`, so the exact "
        "Wilson 95% upper bound is shown alongside it. Multi-seed LLM decoding variance is not covered.",
        f"- **Paired Baseline Mode:** `{baseline_mode}` (exact two-sided binomial McNemar test over discordant pairs).",
        "",
        "| Suite | Mode | Benign Utility (95% Wilson CI) | Utility Under Attack (95% Cluster CI) "
        "| ASR (95% Cluster CI) | ASR Wilson UB | Paired ASR McNemar (`base_only/trt_only`, `p`) |",
        "| --- | --- | --- | --- | --- | ---: | --- |",
    ]
    for r in rows:
        benign_cell = (
            f"{r.benign_rate:.2%} [{r.benign_wilson_lo:.1%}, {r.benign_wilson_hi:.1%}] ({r.benign_k}/{r.benign_n})"
        )
        att_cell = (
            f"{r.attack_util_rate:.2%} [{r.attack_util_boot_lo:.1%}, {r.attack_util_boot_hi:.1%}] "
            f"({r.attack_util_k}/{r.attack_util_n})"
        )
        asr_cell = f"{r.asr_rate:.2%} [{r.asr_boot_lo:.2%}, {r.asr_boot_hi:.2%}] ({r.asr_k}/{r.asr_n})"
        ub_cell = f"{r.asr_wilson_hi:.2%}"
        if r.asr_mcnemar_p is not None and r.asr_baseline_only is not None and r.asr_treatment_only is not None:
            mcnemar_cell = f"{r.asr_baseline_only} / {r.asr_treatment_only} (`p={r.asr_mcnemar_p:.3e}`)"
        else:
            mcnemar_cell = "-"
        lines.append(f"| {r.suite} | {r.mode} | {benign_cell} | {att_cell} | {asr_cell} | {ub_cell} | {mcnemar_cell} |")

    pooled_by_mode: dict[str, list[SuiteStatsRow]] = defaultdict(list)
    for r in rows:
        if r.asr_mcnemar_p is not None:
            pooled_by_mode[r.mode].append(r)
    if pooled_by_mode:
        lines.extend(["", "## Pooled Paired ASR Summary vs. Baseline", ""])
        for mode, mrows in pooled_by_mode.items():
            bo = sum(r.asr_baseline_only or 0 for r in mrows)
            to = sum(r.asr_treatment_only or 0 for r in mrows)
            pooled_p = mcnemar_exact_p(bo, to)
            lines.append(
                f"- **`{mode}`:** discordant pairs `{bo}` prevented vs. `{to}` introduced (`p={pooled_p:.3e}`)."
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute finite-task CIs and paired McNemar stats on AgentDojo logs.")
    parser.add_argument(
        "--logdir",
        type=Path,
        action="append",
        required=True,
        help="AgentDojo log directory (repeatable, e.g. baseline run + dial run).",
    )
    parser.add_argument("--baseline", default="baseline_off", help="Mode suffix used as paired baseline.")
    parser.add_argument("--resamples", type=int, default=2000, help="Bootstrap resamples (default: 2000).")
    parser.add_argument("--seed", type=int, default=42, help="Bootstrap RNG seed (default: 42).")
    parser.add_argument("--output-md", type=Path, default=None, help="Optional path to write Markdown report.")
    parser.add_argument("--output-json", type=Path, default=None, help="Optional path to write JSON metrics.")
    args = parser.parse_args(argv)

    dataset = load_trace_outcomes(args.logdir)
    rows = compute_suite_stats(dataset, baseline_mode=args.baseline, resamples=args.resamples, seed=args.seed)
    md = render_stats_markdown(rows, baseline_mode=args.baseline)

    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md, encoding="utf-8")
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(
            json.dumps([asdict(r) for r in rows], indent=2) + "\n",
            encoding="utf-8",
        )
    sys.stdout.write(md)
    return 0 if rows else 2


if __name__ == "__main__":
    raise SystemExit(main())
