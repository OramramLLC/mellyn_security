---
name: bump-guardrails-pin
description: Safely update the pinned OramramLLC/mellyn-guardrails commit SHA across CI workflows, pre-commit config, and canonical agent rules without triggering require-pack-rules drift. Use when adopting a new mellyn-guardrails release.
---
# Bump Mellyn Guardrails Pin Skill

## Objective
Update the 40-character `OramramLLC/mellyn-guardrails` commit SHA atomically across CI, pre-commit, and canonical rule copies.

## Procedure
1. **Verify Target SHA:** Confirm the exact 40-char commit SHA on `OramramLLC/mellyn-guardrails` `main`.
2. **Update Both Pins Together:**
   - `.github/workflows/ai-security-gate.yml` (`uses: OramramLLC/mellyn-guardrails/.github/workflows/mellyn-reusable-ai-security-gate.yml@<SHA>`)
   - `.pre-commit-config.yaml` (`rev: <SHA>`)
3. **Sync Canonical Rules (Only If Changed in Pack):** Copy `.agent/rules/owasp-secure-ai-coding.md`, `.cursorrules`, and `.github/copilot-instructions.md` verbatim from that exact `mellyn-guardrails` SHA—never hand-edit local copies (`require-pack-rules: true` enforces byte-exact parity).
4. **Verify All Gates Locally:**
   ```bash
   pre-commit run --all-files
   ruff check . && ruff format --check .
   python -m unittest discover -s tests -v
   ```
