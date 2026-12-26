"""Tests for Mellyn Security's Antigravity hooks.json, skills, and eval-lock guardrail."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
GUARD_SCRIPT = REPO_ROOT / "scripts" / "antigravity_hooks_guard.py"


def _load_guard_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mellyn_antigravity_hooks_guard", GUARD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = _load_guard_module()


class TestMellynAntigravityHooksAndSkills(unittest.TestCase):
    def test_hooks_json_and_skills_are_present(self) -> None:
        hooks = json.loads((REPO_ROOT / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(hooks["version"], 1)
        self.assertIn("PreToolUse", hooks["hooks"])
        self.assertIn("Stop", hooks["hooks"])
        for skill in ("run-eval-suite", "bump-guardrails-pin", "verify-architecture-dag"):
            skill_md = REPO_ROOT / ".agents" / "skills" / skill / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing skill: {skill_md}")

    def test_blocks_forbidden_commands_and_allows_normal_commands(self) -> None:
        for cmd in (
            "git push --force origin main",
            "git commit --no-verify -m 'bypass'",
            "cat .env",
            "head ~/.ssh/id_ed25519",
        ):
            with self.subTest(cmd=cmd):
                allowed, reason = guard.check_command(cmd)
                self.assertFalse(allowed)
                self.assertIsNotNone(reason)

        for cmd in ("ruff check .", "python -m unittest discover -s tests -v"):
            with self.subTest(cmd=cmd):
                allowed, reason = guard.check_command(cmd)
                self.assertTrue(allowed, reason)

    def test_eval_lock_enforces_anti_reward_hacking_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".eval-lock.json").write_text(
                json.dumps({"locked_paths": ["tests/", "evals/heldout/"]}),
                encoding="utf-8",
            )
            blocked_test = json.dumps({"TargetFile": str(root / "tests" / "test_airlock.py")})
            allowed, reason = guard.check_edit(blocked_test, root)
            self.assertFalse(allowed)
            self.assertIn("eval_lock", reason or "")

            blocked_heldout = json.dumps({"TargetFile": "evals/heldout/case_01.json"})
            allowed_h, _ = guard.check_edit(blocked_heldout, root)
            self.assertFalse(allowed_h)

            allowed_src, reason_src = guard.check_edit(
                json.dumps({"TargetFile": "src/mellyn/airlock/engine.py"}),
                root,
            )
            self.assertTrue(allowed_src, reason_src)

    def test_corrupted_eval_lock_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".eval-lock.json").write_text("{corrupt", encoding="utf-8")
            allowed, _ = guard.check_edit(json.dumps({"TargetFile": "tests/test_airlock.py"}), root)
            self.assertFalse(allowed)

    def test_cli_exits_2_when_blocked(self) -> None:
        proc = subprocess.run(  # noqa: S603 - fixed local script invocation in test
            [
                sys.executable,
                str(GUARD_SCRIPT),
                "--mode",
                "command",
                "--input",
                "git push --force origin main",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("BLOCKED", proc.stderr)


if __name__ == "__main__":
    unittest.main()
