"""Boundary and fail-closed tests for `mellyn.egress.guards`, pinned by the Layer 2 mutation sweep.

Each test names the behavior it pins; together they kill the logic mutants (boolean flips, off-by-one caps, default
flips, loop `continue` -> `break`) that survived the existing suites.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest import mock

from mellyn.egress.guards import (
    LEDGER_FILE_SUFFIXES,
    EgressValidator,
    WorkspacePathGuard,
    owned_file_entries,
)


def _can_symlink(base: Path) -> bool:
    probe = base / "_symlink_probe"
    try:
        probe.symlink_to(base)
    except (OSError, NotImplementedError):
        return False
    probe.unlink()
    return True


class TestEgressValidatorBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = EgressValidator(frozenset({"example.com"}))

    def test_empty_blank_and_non_string_urls_are_denied(self) -> None:
        for raw in ("", "   ", cast(str, None), cast(str, 42)):
            with self.subTest(raw=raw):
                allowed, reason = self.validator.validate_url(raw)
                self.assertFalse(allowed)
                self.assertTrue(reason)

    def test_leading_dot_allowlist_entries_still_match(self) -> None:
        validator = EgressValidator(frozenset({" .Example.COM "}))
        self.assertEqual(validator.allowed_domains, frozenset({"example.com"}))
        self.assertTrue(validator.validate_url("https://api.example.com/v1")[0])

    def test_backslashes_after_the_authority_are_not_authority_backslashes(self) -> None:
        # Only the authority is checked for backslashes; the path, query and fragment may carry them.
        for url in (
            "https://api.example.com/a\\b/c",
            "https://api.example.com/redirect?to=https://x\\y",
            "https://api.example.com?a\\b?c",
            "https://api.example.com#a\\b#c",
        ):
            with self.subTest(url=url):
                self.assertTrue(self.validator.validate_url(url)[0])
        self.assertFalse(self.validator.validate_url("https://evil.test\\.example.com/")[0])

    def test_fqdn_trailing_dot_is_normalized_not_rejected(self) -> None:
        self.assertTrue(self.validator.validate_url("https://api.example.com./x")[0])
        self.assertTrue(self.validator.is_domain_allowlisted(" API.Example.COM. "))
        self.assertFalse(self.validator.is_domain_allowlisted("evilexample.com"))

    def test_local_names_are_denied_even_when_misconfigured_into_the_allowlist(self) -> None:
        validator = EgressValidator(frozenset({"localhost", "local"}))
        for url in ("https://localhost/", "https://app.localhost/", "https://printer.local/"):
            with self.subTest(url=url):
                allowed, reason = validator.validate_url(url)
                self.assertFalse(allowed)
                self.assertIn("local", reason.lower())

    def test_ip_literal_detection_stands_on_its_own(self) -> None:
        # oauth_client relies on this helper alone to refuse IP-literal remote hosts.
        for host in ("127.0.0.1", "10.0.0.1", "::1", "::ffff:127.0.0.1", "fe80::1"):
            with self.subTest(host=host):
                self.assertTrue(EgressValidator._is_ip_literal(host))
        for host in ("example.com", "127.0.0.1.example.com", ""):
            with self.subTest(host=host):
                self.assertFalse(EgressValidator._is_ip_literal(host))


class TestWorkspacePathGuardBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.guard = WorkspacePathGuard(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_path_defaults_to_a_read(self) -> None:
        self.assertTrue(self.guard.validate_path("CLAUDE.md")[0])
        self.assertFalse(self.guard.validate_path("CLAUDE.md", is_write=True)[0])

    def test_dot_segments_that_stay_inside_the_workspace_are_allowed(self) -> None:
        for raw in ("./README.md", "src/../README.md", "./src/./a.py"):
            with self.subTest(raw=raw):
                self.assertTrue(self.guard.validate_path(raw)[0])
        self.assertFalse(self.guard.validate_path("src/../../outside.txt")[0])

    def test_git_config_is_unreadable(self) -> None:
        self.assertFalse(self.guard.validate_path(".git/config")[0])
        self.assertFalse(self.guard.validate_path(".GIT/Config")[0])

    def test_workspace_root_is_protected_against_writes(self) -> None:
        self.assertTrue(self.guard.is_protected("."))
        self.assertTrue(self.guard.is_protected(""))
        self.assertFalse(self.guard.validate_path(".", is_write=True)[0])
        self.assertTrue(self.guard.validate_path(".")[0])

    def test_protected_directories_match_with_surrounding_slashes(self) -> None:
        self.assertTrue(self.guard.is_protected(".github/"))
        self.assertTrue(self.guard.is_protected("/.github/workflows/ci.yml"))

    def test_an_empty_protected_entry_does_not_end_the_scan(self) -> None:
        guard = WorkspacePathGuard(self.root, extra_protected_paths=("/", "policy.toml"))
        self.assertTrue(guard.is_protected("policy.toml"))
        self.assertFalse(guard.validate_path("policy.toml", is_write=True)[0])

    def test_sibling_wildcard_protects_exactly_name_dot_suffix(self) -> None:
        guard = WorkspacePathGuard(self.root, extra_protected_paths=("logs/audit.jsonl.*",))
        for rel in ("logs/audit.jsonl.lock", "logs/audit.jsonl.v1-20261129", "logs/audit.jsonl.x/inner"):
            with self.subTest(rel=rel):
                self.assertTrue(guard.is_protected(rel))
        for rel in ("logs/audit.jsonlx", "logs/audit.jsonl.", "logs/agent.py", "src/deep/nested/module_name.py"):
            with self.subTest(rel=rel):
                self.assertFalse(guard.is_protected(rel))

    def test_ancestors_of_a_protected_file_are_protected(self) -> None:
        guard = WorkspacePathGuard(self.root, extra_protected_paths=("config/policy.toml",))
        self.assertTrue(guard.is_protected("config"))
        self.assertFalse(guard.validate_path("config", is_write=True)[0])
        self.assertFalse(guard.is_protected("configs"))
        self.assertFalse(guard.is_protected("config/other.toml"))

    def test_resolution_errors_fail_closed(self) -> None:
        for exc in (OSError("io"), RuntimeError("loop"), ValueError("bad")):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(Path, "resolve", side_effect=exc):
                allowed, reason = self.guard.validate_path("src/a.py")
                self.assertFalse(allowed)
                self.assertIn(type(exc).__name__, reason)


class TestOwnedFileEntries(unittest.TestCase):
    def test_skipped_entries_do_not_drop_later_owned_files(self) -> None:
        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as elsewhere:
            root = Path(ws)
            inside = root / "audit.jsonl"
            outside = Path(elsewhere) / "audit.jsonl"
            self.assertEqual(
                owned_file_entries(root, [(outside, LEDGER_FILE_SUFFIXES), (inside, LEDGER_FILE_SUFFIXES)]),
                ("audit.jsonl", "audit.jsonl.*"),
            )
            self.assertEqual(owned_file_entries(root, [(root, ("",)), (inside, ("",))]), ("audit.jsonl",))


class TestSearchContentBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.guard = WorkspacePathGuard(self.root)
        files: dict[str, bytes] = {
            "a.txt": b"needle one\nhay\nneedle two\n",
            "sub/b.txt": b"needle in sub\n",
            ".git/HEAD": b"needle in git internals\n",
            ".github/workflows/ci.yml": b"needle in workflow\n",
            "CLAUDE.md": b"needle rules\n",
            ".env": b"needle=secret\n",
            ".ssh/known_hosts": b"needle host\n",
            "bin.dat": b"needle\x00binary\n",
            "bad.txt": b"needle \xff\xfe bytes\n",
        }
        for rel, data in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_search_reads_permitted_files_including_guardrails_but_never_secrets_git_or_binaries(self) -> None:
        found = {(m.path, m.line_number) for m in self.guard.search_content("needle")}
        self.assertEqual(
            found,
            {
                ("a.txt", 1),
                ("a.txt", 3),
                ("sub/b.txt", 1),
                (".github/workflows/ci.yml", 1),
                ("CLAUDE.md", 1),
                ("bad.txt", 1),
            },
        )

    def test_match_records_path_one_based_line_number_and_line(self) -> None:
        matches = self.guard.search_content("needle", "a.txt")
        self.assertEqual(
            [(m.path, m.line_number, m.line) for m in matches],
            [
                ("a.txt", 1, "needle one"),
                ("a.txt", 3, "needle two"),
            ],
        )
        [bad] = self.guard.search_content("needle", "bad.txt")
        self.assertEqual(bad.line_number, 1)
        self.assertIn("�", bad.line)

    def test_empty_query_and_blocked_start_paths_raise(self) -> None:
        with self.assertRaises(ValueError):
            self.guard.search_content("")
        for start in ("..", ".env", ".ssh"):
            with self.subTest(start=start), self.assertRaises(PermissionError):
                self.guard.search_content("needle", start)

    def test_max_matches_caps_exactly_within_one_file_and_across_files(self) -> None:
        (self.root / "many.txt").write_text("needle\n" * 5, encoding="utf-8")
        self.assertEqual(len(self.guard.search_content("needle", "many.txt", max_matches=3)), 3)
        caps = self.root / "caps"
        caps.mkdir()
        for i in range(5):
            (caps / f"f{i}.txt").write_text("needle\n", encoding="utf-8")
        self.assertEqual(len(self.guard.search_content("needle", "caps", max_matches=3)), 3)

    def test_default_cap_is_two_hundred(self) -> None:
        (self.root / "huge.txt").write_text("needle\n" * 205, encoding="utf-8")
        self.assertEqual(len(self.guard.search_content("needle", "huge.txt")), 200)

    def test_file_size_cap_is_inclusive(self) -> None:
        data = b"needle\n"
        (self.root / "sized.txt").write_bytes(data)
        self.assertEqual(len(self.guard.search_content("needle", "sized.txt", max_file_bytes=len(data))), 1)
        self.assertEqual(self.guard.search_content("needle", "sized.txt", max_file_bytes=len(data) - 1), [])

    def test_symlinked_files_and_directories_are_skipped_without_ending_the_walk(self) -> None:
        if not _can_symlink(self.root):
            self.skipTest("symlinks are not available")
        with tempfile.TemporaryDirectory() as elsewhere:
            target = Path(elsewhere) / "secret.txt"
            target.write_text("needle outside\n", encoding="utf-8")
            links = self.root / "links"
            links.mkdir()
            (links / "a_link").symlink_to(target)
            (links / "b.txt").write_text("needle after link\n", encoding="utf-8")
            (links / "c_dir").symlink_to(self.root / "sub", target_is_directory=True)
            found = {m.path for m in self.guard.search_content("needle", "links")}
        self.assertEqual(found, {"links/b.txt"})


if __name__ == "__main__":
    unittest.main()
