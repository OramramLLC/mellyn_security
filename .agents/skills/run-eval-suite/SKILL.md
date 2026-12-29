---
name: run-eval-suite
description: Run Mellyn Security's evaluation suites (mellyn-bench, benign corpus, heldout evals, and evidence pack verification) while strictly enforcing the Anti-Reward-Hacking rule. Use before releases or after scanner/airlock policy changes.
---
# Run Evaluation Suite Skill

## Hard Rule (AGENTS.md Section 3)
Never weaken assertions, alter pinned SHA-256 digests, or tune directly on `evals/heldout/` to make a failing check pass. Fix the implementation in `src/mellyn/`.

## Procedure
1. **Lock Privileged Eval Artifacts (Optional Local Guard):** Create an untracked `.eval-lock.json` containing `{"locked_paths": ["tests/", "policies/", "evals/heldout/", "evals/evidence/"]}` so `.agents/hooks.json` hard-blocks accidental edits with exit code 2.
2. **Run Core Regression & Scanner Suites:**
   ```bash
   python -m unittest discover -s tests -v
   python scripts/verify_evidence_pack.py
   ```
3. **Inspect Any False Positives / Regressions:** Separate true regressions in `src/mellyn/` from test/policy expectations; document findings against `docs/EVALUATION_RESULTS.md`.
4. **Clean Up:** Remove any local temporary `.eval-lock.json` once the pass finishes and confirm `git status` is clean.
