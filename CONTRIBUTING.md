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
