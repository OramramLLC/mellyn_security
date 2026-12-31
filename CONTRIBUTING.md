# Contributing

Thanks for taking a look. Questions, confusing docs and bug reports are as useful as code.

- **Found a vulnerability?** Please don't open an issue. Report it privately, as [SECURITY.md](SECURITY.md) explains.
- **Reviewing the project?** Start with the [Reviewer Guide](docs/REVIEWER_GUIDE.md).
- **Planning a larger change?** Open an issue first, so we can agree on the approach.

## Making a Change

```bash
pip install -e ".[dev]"
python -m unittest discover -s tests
python -m mypy --strict src/mellyn
ruff check .
ruff format --check .
```

`pre-commit run --all-files` runs the same secret, dependency and security scans as CI. It needs `pre-commit`, Gitleaks and
Semgrep installed. If you can't run it, say so in the pull request and let CI do it.

A few rules matter more than usual in a security tool:

- Checks fail closed: on an error, the call is denied. [AGENTS.md](AGENTS.md) lists the rules that the tests enforce.
- A security fix comes with a test that fails without it.
- Don't weaken a test, scanner or CI check to make a change pass.
- New dependencies need agreement first. Say who maintains the package and why it is needed.
- Say in the pull request if you changed authorization, approvals, cryptography or how tools are run.

If you used an AI assistant, that's fine. You are responsible for understanding and testing what you submit.

## Tracked Agent Guardrail Files

The agent configuration files at the repo root and in dotfiles—[`AGENTS.md`](AGENTS.md), [`CLAUDE.md`](CLAUDE.md),
[`.cursorrules`](.cursorrules), [`.github/copilot-instructions.md`](.github/copilot-instructions.md),
[`.agent/rules/owasp-secure-ai-coding.md`](.agent/rules/owasp-secure-ai-coding.md),
[`.agents/hooks.json`](.agents/hooks.json), [`.agents/skills/`](.agents/skills/), and
[`.claude/settings.json`](.claude/settings.json)—are intentionally tracked in this public repository, not accidental
workspace clutter. Mellyn dogfoods its own AI-coding security guardrails:

- **CI rule-sync enforcement:** [`.github/workflows/ai-security-gate.yml`](.github/workflows/ai-security-gate.yml) pins
  [`OramramLLC/mellyn-guardrails`](https://github.com/OramramLLC/mellyn-guardrails) with `require-pack-rules: true`,
  verifying that `.agent/rules/owasp-secure-ai-coding.md`, `.cursorrules`, and `.github/copilot-instructions.md` match
  the pinned pack without drift or hidden Unicode.
- **Tested hook & skill guards:** `.agents/hooks.json` and `.agents/skills/` wire deterministic pre-tool command/edit
  blocks and workflow skills verified by [`tests/test_antigravity_hooks_guard.py`](tests/test_antigravity_hooks_guard.py)
  (backed by [`scripts/antigravity_hooks_guard.py`](scripts/antigravity_hooks_guard.py)).
- **Hardened Claude Code policy:** `.claude/settings.json` denies secret-file reads and git hook bypasses (`--force`,
  `--no-verify`) and requires explicit confirmation before package installs, pushes, or edits to guardrail and CI files.

Do not remove or weaken these files in pull requests; when updating the pinned guardrails commit, keep the synced files
aligned with the pinned pack.
