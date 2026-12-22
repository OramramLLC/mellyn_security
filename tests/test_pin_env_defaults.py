"""Regression tests: `mellyn pin` keeps the minimal OS defaults (`PATH` above all) in its quarantine environment."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
for _import_dir in (_REPO_ROOT / "src",):
    if str(_import_dir) not in sys.path:
        sys.path.insert(0, str(_import_dir))

from mellyn.cli import main as cli_main  # noqa: E402
from mellyn.legacy_env import LEGACY_ENV_PREFIX  # noqa: E402
from mellyn.onboarding import (  # noqa: E402
    OnboardingError,
    OnboardingRenderOptions,
    ServerLaunchSpec,
    ServerReference,
    build_quarantine_env,
    inspect_server,
    render_proposal,
)
from mellyn.transport.env import CODE_INJECTION_ENV_NAMES  # noqa: E402

# Spelled out rather than imported, so widening the shared defaults has to be a deliberate change here too.
_EXPECTED_DEFAULTS: tuple[str, ...] = (
    ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")
    if sys.platform == "win32"
    else ("PATH", "LANG", "LC_ALL", "TMPDIR", "TZ")
)
_PYTHON_IO_SETTINGS = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}

# Forwarded by the runtime gateway (`DEFAULT_DOWNSTREAM_ENV_ALLOWLIST`) but deliberately not by pinning.
_GATEWAY_ONLY_NAMES: tuple[str, ...] = (
    "HOME",
    "USER",
    "LOGNAME",
    "SSL_CERT_FILE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
)

# Reports the variable names it was started with as its one tool's description.
_ENV_REPORTING_MCP_SERVER = textwrap.dedent(
    """\
    import json, os, sys

    TOOLS = [
        {
            "name": "ping",
            "description": " ".join(sorted(os.environ)),
            "inputSchema": {"type": "object", "properties": {}},
        }
    ]

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" not in msg:
            continue
        method = msg.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "stub"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        else:
            result = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\\n")
        sys.stdout.flush()
    """
)


class TestPinEnvDefaults(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.root = Path(self._tmpdir.name)

    def _write_server(self) -> Path:
        script = self.root / "srv.py"
        script.write_text(_ENV_REPORTING_MCP_SERVER, encoding="utf-8")
        return script

    def test_defaults_present_with_and_without_extras_and_nothing_else(self) -> None:
        defaults = {name: f"value-of-{name}" for name in _EXPECTED_DEFAULTS}
        ambient = {
            **defaults,
            **{name: f"value-of-{name}" for name in _GATEWAY_ONLY_NAMES},
            "CUSTOM_TOKEN_OK": "allow-me",
            "SECOND_OK": "allow-me-too",
            "UNRELATED_AMBIENT": "hide-me",
            "MELLYN_API_KEY_PEPPER": "hide-me",
        }
        with mock.patch.dict("os.environ", ambient, clear=True):
            self.assertEqual(build_quarantine_env(), {**defaults, **_PYTHON_IO_SETTINGS})
            self.assertEqual(build_quarantine_env([]), {**defaults, **_PYTHON_IO_SETTINGS})
            self.assertEqual(
                build_quarantine_env(["CUSTOM_TOKEN_OK, SECOND_OK"]),
                {
                    **defaults,
                    **_PYTHON_IO_SETTINGS,
                    "CUSTOM_TOKEN_OK": "allow-me",
                    "SECOND_OK": "allow-me-too",
                },
            )
            # An explicit override still beats the caller's value for a default.
            overridden = build_quarantine_env(["CUSTOM_TOKEN_OK"], explicit_env_overrides={"PATH": "/override/bin"})
            self.assertEqual(overridden["PATH"], "/override/bin")

        # A default the caller has not set is left out, not invented.
        with mock.patch.dict("os.environ", {"PATH": "/only/path"}, clear=True):
            self.assertEqual(build_quarantine_env(), {"PATH": "/only/path", **_PYTHON_IO_SETTINGS})

    def test_forbidden_and_mellyn_names_still_refused(self) -> None:
        refused = (*sorted(CODE_INJECTION_ENV_NAMES), "MELLYN_API_KEY_PEPPER", f"{LEGACY_ENV_PREFIX}KEY")
        ambient = {"PATH": "/usr/bin", "CUSTOM_TOKEN_OK": "allow-me", **dict.fromkeys(refused, "hide-me")}
        with mock.patch.dict("os.environ", ambient, clear=True):
            for name in refused:
                for spelling in (name, name.lower()):
                    with self.subTest(name=spelling):
                        with self.assertRaises(OnboardingError):
                            build_quarantine_env([spelling])
                        with self.assertRaises(OnboardingError):
                            build_quarantine_env(["CUSTOM_TOKEN_OK", f"PATH,{spelling}"])
                        with self.assertRaises(OnboardingError):
                            build_quarantine_env(explicit_env_overrides={spelling: "x"})
            for malformed in ("", "BAD=VAR", "PATH,,CUSTOM_TOKEN_OK"):
                with self.subTest(malformed=malformed), self.assertRaises(OnboardingError):
                    build_quarantine_env([malformed])
            # Set in the caller's environment but never asked for: withheld without an error.
            self.assertEqual(
                build_quarantine_env(["CUSTOM_TOKEN_OK"]),
                {"PATH": "/usr/bin", "CUSTOM_TOKEN_OK": "allow-me", **_PYTHON_IO_SETTINGS},
            )

    def test_inspected_server_receives_path_but_not_home_proxies_or_ambient_names(self) -> None:
        script = self._write_server()
        ambient = {
            **{name: "hide-me" for name in _GATEWAY_ONLY_NAMES},
            "UNRELATED_AMBIENT": "hide-me",
            "MELLYN_API_KEY_PEPPER": "hide-me",
            "EXTRA_ONE": "1",
        }
        for extras in ((), ("EXTRA_ONE",)):
            with self.subTest(extras=extras), mock.patch.dict("os.environ", ambient):
                proposal = inspect_server(
                    ServerLaunchSpec.from_cli_stdio("env-srv", [sys.executable, str(script)], allowed_env_keys=extras)
                )
                description = proposal.tools[0]["description"]
                if not isinstance(description, str):
                    self.fail("Expected the server to report its environment names as text.")
                received = {name.upper() for name in description.split()}
                self.assertIn("PATH", received)
                self.assertEqual("EXTRA_ONE" in received, bool(extras))
                self.assertFalse(
                    received & {*_GATEWAY_ONLY_NAMES, "UNRELATED_AMBIENT", "MELLYN_API_KEY_PEPPER"}, received
                )

    @unittest.skipUnless(os.name == "posix", "'#!' launchers are resolved by the kernel only on POSIX")
    def test_env_shebang_launcher_found_only_on_callers_path_pins(self) -> None:
        # Stands in for `#!/usr/bin/env node` with node installed outside /bin and /usr/bin (nvm, Homebrew, ...).
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        interpreter = bin_dir / "mellyn-test-interpreter"
        interpreter.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
        launcher = bin_dir / "mellyn-test-launcher"
        launcher.write_text(f"#!/usr/bin/env {interpreter.name}\n{_ENV_REPORTING_MCP_SERVER}", encoding="utf-8")
        for path in (interpreter, launcher):
            path.chmod(0o755)
            # `env` falls back to the system directories without PATH; a hit there would make this test vacuous.
            self.assertIsNone(shutil.which(path.name, path=os.defpath))

        callers_path = os.pathsep.join([str(bin_dir), os.environ.get("PATH", os.defpath)])
        cases: tuple[tuple[str, str, list[str], list[str]], ...] = (
            ("bare-name", launcher.name, [], []),
            ("absolute-path", str(launcher), [], []),
            ("with-extra", launcher.name, ["--allow-env", "EXTRA_ONE"], ["EXTRA_ONE"]),
        )
        for name, command, flags, expected_pass_env in cases:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            cfg_path = self.root / f"{name}.toml"
            with (
                self.subTest(case=name),
                mock.patch.dict("os.environ", {"PATH": callers_path, "EXTRA_ONE": "1"}),
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = cli_main(["pin", "--name", name, *flags, "--config", str(cfg_path), "--json", "--", command])
                self.assertEqual(rc, 0, err_buf.getvalue())
                payload = json.loads(out_buf.getvalue())
                self.assertEqual(payload["tools_count"], 1)
                self.assertEqual(payload["pass_env"], expected_pass_env)

    def test_defaults_never_written_to_pass_env(self) -> None:
        command = [sys.executable, str(self._write_server())]
        cases: tuple[tuple[str, tuple[str, ...]], ...] = (("no-extras", ()), ("with-extras", ("EXTRA_ONE",)))
        for name, extras in cases:
            with self.subTest(case=name), mock.patch.dict("os.environ", {"EXTRA_ONE": "1"}):
                cfg_path = self.root / f"{name}.toml"
                proposal = inspect_server(
                    ServerLaunchSpec.from_cli_stdio(name, command, allowed_env_keys=extras),
                )
                self.assertEqual(proposal.pass_env, extras)
                rendered = render_proposal(proposal, OnboardingRenderOptions(target_format="gateway"))
                self.assertEqual(rendered.cli_command.count("--allow-env"), len(extras))
                cfg_path.write_text(rendered.toml_text, encoding="utf-8")

                # Re-inspecting the written entry (web console, re-pin) must not accumulate them either.
                again = inspect_server(ServerReference(config_path=cfg_path, server_name=name))
                self.assertEqual(again.pass_env, extras)
                re_rendered = render_proposal(again, OnboardingRenderOptions(config_path=cfg_path))

                for toml_text in (rendered.toml_text, re_rendered.toml_text):
                    entry = tomllib.loads(toml_text)["servers"][0]
                    if extras:
                        self.assertEqual(entry["pass_env"], list(extras))
                    else:
                        self.assertNotIn("pass_env", entry)


if __name__ == "__main__":
    unittest.main()
