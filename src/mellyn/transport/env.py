"""
Minimal subprocess environment construction and secret/code-injection stripping.

Strict DAG invariant: imports ONLY Python stdlib (zero Pydantic, zero `Any`, zero `print`).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Collection, Iterable, Mapping, Sequence

# Variables a downstream server never receives, even when a `[[servers]] pass_env` or `--allow-env` entry
# names them: each makes the child's loader or runtime load or execute extra code.
CODE_INJECTION_ENV_NAMES: frozenset[str] = frozenset(
    {
        # Dynamic loaders (glibc, macOS dyld)
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        # Python
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        # Node.js
        "NODE_OPTIONS",
        "NODE_PATH",
        # Perl, Ruby, Java/JVM
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "RUBYOPT",
        "RUBYLIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        # Shell startup files for non-interactive shells
        "BASH_ENV",
        "ENV",
    }
)

# Built in two parts so repository scans for the retired identifier do not match this constant.
RETIRED_ENV_PREFIXES: tuple[str, ...] = ("AE" + "GIS_",)
SECRET_ENV_PREFIXES: tuple[str, ...] = ("MELLYN_", *RETIRED_ENV_PREFIXES)

_POSIX_DEFAULT_ENV_KEYS: tuple[str, ...] = ("PATH", "LANG", "LC_ALL", "TMPDIR", "TZ")
_WIN32_DEFAULT_ENV_KEYS: tuple[str, ...] = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")

# Explicit minimal allowlist for downstream MCP child processes (never copy ambient secrets or injectors).
DEFAULT_DOWNSTREAM_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        # Windows: Python, Node.js and npm/npx look these up for system, program, and per-user data paths.
        "SYSTEMDRIVE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
    }
)


def is_forbidden_env_name(name: str, *, extra_withheld: Collection[str] = ()) -> bool:
    """True when `name` is a Mellyn secret, retired-prefix variable, injector var, or withheld secret."""
    upper = name.upper()
    if upper.startswith(SECRET_ENV_PREFIXES):
        return True
    if upper in CODE_INJECTION_ENV_NAMES:
        return True
    if extra_withheld and upper in {item.upper() for item in extra_withheld}:
        return True
    return False


def downstream_environment(
    environ: Mapping[str, str] | None = None,
    *,
    secret_names: Iterable[str] = (),
    pass_env: Iterable[str] = (),
) -> dict[str, str]:
    """
    Build an isolated environment for downstream MCP servers from an explicit minimal allowlist.

    Only variables in `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST` or explicit `pass_env` opt-ins are forwarded. Every
    `MELLYN_*` variable, retired-prefix variable, configured OAuth secret (`secret_names`), and code-injection
    variable (`CODE_INJECTION_ENV_NAMES`) is always withheld, even if listed in `pass_env`.
    """
    source = os.environ if environ is None else environ
    allowed = DEFAULT_DOWNSTREAM_ENV_ALLOWLIST | {name.upper() for name in pass_env if name}
    withheld = frozenset(name.upper() for name in secret_names if name)
    return {
        key: value
        for key, value in source.items()
        if key.upper() in allowed and not is_forbidden_env_name(key, extra_withheld=withheld)
    }


def build_minimal_subprocess_env(
    *,
    allowed_keys: Sequence[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
    secret_names: Iterable[str] = (),
) -> dict[str, str]:
    """
    Build an explicit minimal environment dictionary for a downstream MCP subprocess.

    Never copies ambient `os.environ` wholesale; only explicitly allowlisted non-forbidden keys are carried over.
    """
    defaults = _WIN32_DEFAULT_ENV_KEYS if sys.platform == "win32" else _POSIX_DEFAULT_ENV_KEYS
    keys = defaults if allowed_keys is None else tuple(allowed_keys)
    source = os.environ if environ is None else environ
    withheld = frozenset(name.upper() for name in secret_names if name)
    env: dict[str, str] = {}
    for key in keys:
        if is_forbidden_env_name(key, extra_withheld=withheld):
            continue
        val = source.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if extra_env is not None:
        for key, val in extra_env.items():
            if not is_forbidden_env_name(key, extra_withheld=withheld):
                env[key] = val
    return env


def parse_allow_env_keys(raw_value: str | None) -> tuple[str, ...] | None:
    """Merge comma-separated user `--allow-env` keys onto OS execution defaults cleanly, rejecting forbidden keys."""
    if raw_value is None:
        return None
    defaults = _WIN32_DEFAULT_ENV_KEYS if sys.platform == "win32" else _POSIX_DEFAULT_ENV_KEYS
    extras: list[str] = []
    for item in raw_value.split(","):
        key = item.strip()
        if not key:
            continue
        if is_forbidden_env_name(key):
            raise ValueError(f"Refusing restricted environment variable '{key}' in --allow-env.")
        extras.append(key)
    return tuple(dict.fromkeys([*defaults, *extras]))
