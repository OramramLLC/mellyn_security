"""Static architecture invariants for `src/mellyn` (stdlib `ast` only, no optional dependencies, sub-second).

Every failure names `rel_path:lineno - violation`. Allowlists are exact and checked for stale entries, so an
exception cannot outlive the code it excused and nothing new is admitted silently.
"""

from __future__ import annotations

import ast
import unittest
from collections.abc import Iterator
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
PACKAGE = SRC / "mellyn"

# Internal imports each layer may make (module itself or any submodule). Top-level `mellyn.<module>` is the gateway
# product layer and may import any of these; the subpackages must never reach back into it or into each other.
LAYER_IMPORTS: dict[str, tuple[str, ...]] = {
    "core": ("mellyn.core",),
    "egress": ("mellyn.egress", "mellyn.core"),
    "airlock": ("mellyn.airlock", "mellyn.egress", "mellyn.core"),
    "ir_lab": ("mellyn.ir_lab", "mellyn.core"),
}

STRICT_MODEL_PACKAGES = ("mellyn/core/", "mellyn/airlock/")
REQUIRED_MODEL_CONFIG = {"extra": "forbid", "strict": True, "frozen": True}
# (rel_path, ClassName, field_name) allowed to carry `Any`. Wire payloads use the recursive `JsonValue` instead.
ANY_FIELD_ALLOWLIST: frozenset[tuple[str, str, str]] = frozenset()

# Airlock CLI that talks to a terminal, not to an MCP client over stdio.
AIRLOCK_CLI_MODULES = frozenset({"mellyn/airlock/pin_cli.py"})
# The one sanctioned stdout reference: the proxy's JSON-RPC transport writer.
STDOUT_TRANSPORT = ("mellyn/airlock/proxy.py", "_run_cli_async", "_BinaryStdoutWriter")

SPAWN_CALLS = frozenset(
    {
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "asyncio.create_subprocess_exec",
        "asyncio.subprocess.create_subprocess_exec",
    }
)
FORBIDDEN_SPAWN_CALLS = frozenset(
    {
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "os.system",
        "os.popen",
        "os.posix_spawn",
        "os.posix_spawnp",
        *(f"os.exec{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
        *(f"os.spawn{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
    }
)
# (rel_path, function) whose child env is deliberately built from os.environ.
INHERITED_ENV_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        # `mellyn init --up` runs the operator's own `docker compose`, which must see DOCKER_HOST, PATH and the
        # shell variables compose interpolates. It is a trusted local tool, never an untrusted MCP server.
        ("mellyn/init_cmd.py", "run_up"),
    }
)

STRICT_JSON_MODULE = "mellyn/core/strict_input.py"
JSON_PARSE_CALLS = frozenset({"json.loads", "json.load", "json.JSONDecoder", "json.decoder.JSONDecoder"})
# Modules that read MCP/HTTP wire bytes: never a plain json parser, allowlisted or not.
JSON_WIRE_MODULES = frozenset(
    {
        "mellyn/airlock/proxy.py",
        "mellyn/airlock/engine.py",
        "mellyn/api.py",
        "mellyn/approvals.py",
        "mellyn/approval_relay.py",
        "mellyn/approve.py",
        "mellyn/http_downstream.py",
        "mellyn/mcp_gateway.py",
        "mellyn/oauth_client.py",
    }
)
# (rel_path, function) that parse bytes Mellyn wrote or the operator owns, never a peer's wire bytes.
JSON_PARSE_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        # Sniffs whether a local ledger file is v2 gateway format; a parse error only returns False.
        ("mellyn/cli.py", "_looks_like_gateway_ledger"),
        # Round-trips Mellyn's own canonical_json_bytes() output to a plain JSON object before hashing.
        ("mellyn/core/audit.py", "CoreAuditLedger._append_locked"),
        ("mellyn/core/audit.py", "AuditLedger.record"),
        # Parses ledger lines only after their hash chain verified.
        ("mellyn/ir_lab/reconstruct.py", "_parse_verified_records"),
        # Operator-owned policy file on disk, size-capped before parsing.
        ("mellyn/policy_loader.py", "load_policy_file"),
    }
)
STRICT_JSON_HOOKS = ("object_pairs_hook", "parse_constant")


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


class _Module:
    def __init__(self, rel: str, tree: ast.Module) -> None:
        self.rel = rel
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {}
        self.aliases: dict[str, str] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
            if isinstance(parent, ast.Import):
                for alias in parent.names:
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
            elif isinstance(parent, ast.ImportFrom) and parent.module and not parent.level:
                for alias in parent.names:
                    self.aliases[alias.asname or alias.name] = f"{parent.module}.{alias.name}"

    def qualify(self, node: ast.expr) -> str | None:
        """Resolve a referenced name through this module's import aliases (`sp.run` -> `subprocess.run`)."""
        dotted = _dotted(node)
        if dotted is None:
            return None
        head, _, rest = dotted.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head

    def scope(self, node: ast.AST) -> str:
        names: list[str] = []
        current: ast.AST | None = self.parents.get(node)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(current.name)
            current = self.parents.get(current)
        return ".".join(reversed(names)) or "<module>"

    def function(self, node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        current = self.parents.get(node)
        while current is not None and not isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            current = self.parents.get(current)
        return current

    def calls(self) -> Iterator[tuple[ast.Call, str]]:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                name = self.qualify(node.func)
                if name is not None:
                    yield node, name

    def at(self, node: ast.AST, detail: str) -> str:
        return f"{self.rel}:{getattr(node, 'lineno', 0)} - {detail}"


class TestArchitectureInvariants(unittest.TestCase):
    modules: dict[str, _Module]

    @classmethod
    def setUpClass(cls) -> None:
        cls.modules = {}
        for path in sorted(PACKAGE.rglob("*.py")):
            rel = path.relative_to(SRC).as_posix()
            cls.modules[rel] = _Module(rel, ast.parse(path.read_text(encoding="utf-8"), filename=rel))

    def assertNoViolations(self, violations: list[str], rule: str) -> None:  # noqa: N802 - unittest style
        if violations:
            self.fail(f"{rule}:\n  " + "\n  ".join(sorted(violations)))

    def assertNoStaleEntries(self, allowlist: frozenset[tuple[str, ...]], used: set[tuple[str, ...]]) -> None:  # noqa: N802
        self.assertFalse(sorted(allowlist - used), "Allowlist entries no longer match any code; remove them.")

    def test_scan_covers_the_package(self) -> None:
        for rel in ("mellyn/airlock/proxy.py", "mellyn/core/strict_input.py", "mellyn/egress/guards.py"):
            self.assertIn(rel, self.modules)
        self.assertGreater(len(self.modules), 30)

    # 1. Dependency DAG and absolute imports.
    def test_subpackage_import_dag_and_absolute_imports_only(self) -> None:
        violations = []
        for rel, module in self.modules.items():
            layer = rel.split("/")[1] if rel.count("/") >= 2 else None
            allowed = LAYER_IMPORTS.get(layer or "")
            for node in ast.walk(module.tree):
                targets: list[str] = []
                if isinstance(node, ast.ImportFrom):
                    if node.level:
                        violations.append(
                            module.at(node, f"relative import 'from {'.' * node.level}{node.module or ''}'")
                        )
                        continue
                    if node.module == "mellyn":
                        targets = [f"mellyn.{alias.name}" for alias in node.names]
                    elif node.module:
                        targets = [node.module]
                elif isinstance(node, ast.Import):
                    targets = [alias.name for alias in node.names]
                elif isinstance(node, ast.Call) and module.qualify(node.func) in (
                    "importlib.import_module",
                    "__import__",
                ):
                    arg = node.args[0] if node.args else None
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        targets = [arg.value]
                    elif allowed is not None:
                        violations.append(module.at(node, "dynamic import with a non-literal module name"))
                for target in targets:
                    if allowed is None or not (target == "mellyn" or target.startswith("mellyn.")):
                        continue
                    if not any(target == prefix or target.startswith(prefix + ".") for prefix in allowed):
                        violations.append(module.at(node, f"mellyn/{layer} may not import {target}"))
        self.assertNoViolations(violations, "Subpackage import DAG")

    # 2. Strict Pydantic wire models.
    def _model_classes(self) -> dict[str, tuple[_Module, ast.ClassDef]]:
        classes: dict[str, tuple[_Module, ast.ClassDef]] = {}
        for rel, module in self.modules.items():
            if rel.startswith(STRICT_MODEL_PACKAGES):
                for node in ast.walk(module.tree):
                    if isinstance(node, ast.ClassDef):
                        classes.setdefault(node.name, (module, node))
        models: dict[str, tuple[_Module, ast.ClassDef]] = {}

        def is_model(name: str, seen: frozenset[str]) -> bool:
            if name in models:
                return True
            if name not in classes or name in seen:
                return False
            module, node = classes[name]
            for base in node.bases:
                qualified = module.qualify(base) or ""
                if qualified in ("pydantic.BaseModel", "BaseModel") or is_model(
                    qualified.rsplit(".", 1)[-1], seen | {name}
                ):
                    models[name] = classes[name]
                    return True
            return False

        for name in classes:
            is_model(name, frozenset())
        return models

    @staticmethod
    def _declared_config(module: _Module, node: ast.ClassDef) -> tuple[dict[str, object], list[str]]:
        config: dict[str, object] = {}
        problems: list[str] = []
        for statement in node.body:
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
                if isinstance(statement, ast.AnnAssign)
                else []
            )
            if not any(isinstance(t, ast.Name) and t.id == "model_config" for t in targets):
                continue
            value = statement.value
            if not (
                isinstance(value, ast.Call) and module.qualify(value.func) in ("ConfigDict", "pydantic.ConfigDict")
            ):
                problems.append(module.at(statement, f"{node.name}.model_config must be a ConfigDict(...) call"))
                continue
            for keyword in value.keywords:
                if keyword.arg is None or not isinstance(keyword.value, ast.Constant):
                    problems.append(module.at(statement, f"{node.name}.model_config must use literal keywords"))
                else:
                    config[keyword.arg] = keyword.value.value
        for keyword in node.keywords:  # class Model(BaseModel, extra="allow") also configures pydantic
            if keyword.arg is not None and isinstance(keyword.value, ast.Constant):
                config[keyword.arg] = keyword.value.value
            else:
                problems.append(module.at(node, f"{node.name} uses a non-literal class keyword"))
        return config, problems

    def test_pydantic_models_are_strict_frozen_and_forbid_extra(self) -> None:
        models = self._model_classes()
        self.assertIn("ZoneEvent", models)
        self.assertIn("JsonRpcRequest", models)
        violations: list[str] = []

        def effective(name: str) -> dict[str, object]:
            module, node = models[name]
            merged: dict[str, object] = {}
            for base in node.bases:
                base_name = (module.qualify(base) or "").rsplit(".", 1)[-1]
                if base_name in models:
                    merged.update(effective(base_name))
            own, problems = self._declared_config(module, node)
            violations.extend(problems)
            merged.update(own)
            return merged

        for name, (module, node) in models.items():
            config = effective(name)
            missing = {k: v for k, v in REQUIRED_MODEL_CONFIG.items() if config.get(k) != v}
            if missing:
                violations.append(module.at(node, f"{name} effective model_config lacks {missing}"))
        self.assertNoViolations(sorted(set(violations)), "Strict Pydantic model config")

    def test_pydantic_model_fields_never_use_any(self) -> None:
        violations, used = [], set()
        for name, (module, node) in self._model_classes().items():
            for statement in node.body:
                if not isinstance(statement, ast.AnnAssign) or not isinstance(statement.target, ast.Name):
                    continue
                annotation = statement.annotation
                if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
                    annotation = ast.parse(annotation.value, mode="eval").body
                names = {module.qualify(n) for n in ast.walk(annotation) if isinstance(n, (ast.Name, ast.Attribute))}
                if names & {"typing.Any", "Any", "typing_extensions.Any"}:
                    key = (module.rel, name, statement.target.id)
                    if key in ANY_FIELD_ALLOWLIST:
                        used.add(key)
                    else:
                        violations.append(module.at(statement, f"{name}.{statement.target.id} is typed with Any"))
        self.assertNoViolations(violations, "Any on Pydantic model fields (use JsonValue / JsonObject)")
        self.assertNoStaleEntries(ANY_FIELD_ALLOWLIST, used)

    def test_recursive_json_value_alias_has_no_any(self) -> None:
        module = self.modules["mellyn/core/normalize.py"]
        aliases = [n for n in module.tree.body if isinstance(n, ast.TypeAlias) and n.name.id == "JsonValue"]
        self.assertEqual(len(aliases), 1, "mellyn/core/normalize.py must define `type JsonValue = ...`")
        referenced = {_dotted(n) for n in ast.walk(aliases[0].value) if isinstance(n, (ast.Name, ast.Attribute))}
        self.assertIn("JsonValue", referenced, "JsonValue must stay recursive")
        self.assertFalse(referenced & {"Any", "typing.Any", "object"}, module.at(aliases[0], "JsonValue admits Any"))

    # 3. Stdio wire purity: the proxy's stdout is the MCP JSON-RPC transport.
    def test_airlock_never_writes_to_stdout_outside_the_transport(self) -> None:
        violations, transport_refs = [], []
        for rel, module in self.modules.items():
            if not rel.startswith("mellyn/airlock/") or rel in AIRLOCK_CLI_MODULES:
                continue
            for call, name in module.calls():
                if name in ("print", "builtins.print"):
                    file_kw = next((k.value for k in call.keywords if k.arg == "file"), None)
                    if rel == "mellyn/airlock/proxy.py":
                        violations.append(module.at(call, "print() in the stdio proxy"))
                    elif file_kw is None or module.qualify(file_kw) != "sys.stderr":
                        violations.append(module.at(call, "print() without file=sys.stderr"))
                elif name in ("logging.StreamHandler", "StreamHandler"):
                    stream = (
                        call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "stream"), None)
                    )
                    if stream is None or module.qualify(stream) != "sys.stderr":
                        violations.append(module.at(call, "logging.StreamHandler() without sys.stderr (defaults vary)"))
                elif (
                    name == "os.write"
                    and call.args
                    and isinstance(call.args[0], ast.Constant)
                    and call.args[0].value == 1
                ):
                    violations.append(module.at(call, "os.write() to file descriptor 1"))
            for node in ast.walk(module.tree):
                if not isinstance(node, (ast.Name, ast.Attribute)) or isinstance(
                    module.parents.get(node), ast.Attribute
                ):
                    continue
                name = module.qualify(node) or ""
                if not (name.startswith("sys.stdout") or name.startswith("sys.__stdout__")):
                    continue
                parent = module.parents.get(node)
                expected_rel, expected_scope, writer = STDOUT_TRANSPORT
                if (
                    name == "sys.stdout.buffer"
                    and rel == expected_rel
                    and module.scope(node) == expected_scope
                    and isinstance(parent, ast.Call)
                    and module.qualify(parent.func) == writer
                ):
                    transport_refs.append(module.at(node, name))
                else:
                    violations.append(module.at(node, f"reference to {name} outside the JSON-RPC transport writer"))
        self.assertNoViolations(violations, "Airlock stdout purity")
        self.assertEqual(len(transport_refs), 1, transport_refs)

    # 4. Subprocess environment isolation.
    @staticmethod
    def _mentions_os_environ(module: _Module, node: ast.AST) -> bool:
        return any(
            isinstance(n, (ast.Name, ast.Attribute)) and (module.qualify(n) or "").startswith("os.environ")
            for n in ast.walk(node)
        )

    def test_subprocesses_never_use_a_shell_or_inherit_the_environment(self) -> None:
        violations, used = [], set()
        spawns = 0
        for module in self.modules.values():
            for call, name in module.calls():
                if name in FORBIDDEN_SPAWN_CALLS:
                    violations.append(module.at(call, f"{name}() is forbidden; use an argv list with explicit env="))
                    continue
                if name not in SPAWN_CALLS:
                    continue
                spawns += 1
                keywords = {k.arg: k.value for k in call.keywords}
                if None in keywords:
                    violations.append(module.at(call, f"{name}(**kwargs) hides shell=/env= from review"))
                shell = keywords.get("shell")
                if shell is not None and not (isinstance(shell, ast.Constant) and shell.value is False):
                    violations.append(module.at(call, f"{name}(shell=...) is forbidden"))
                env = keywords.get("env")
                if env is None:
                    violations.append(module.at(call, f"{name}() without env= inherits the full environment"))
                    continue
                if isinstance(env, ast.Constant) and env.value is None:
                    violations.append(module.at(call, f"{name}(env=None) inherits the full environment"))
                    continue
                sources: list[ast.AST] = [env]
                function = module.function(call)
                if isinstance(env, ast.Name) and function is not None:
                    for node in ast.walk(function):
                        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                            if any(isinstance(t, ast.Name) and t.id == env.id for t in targets):
                                sources.append(node.value)
                if any(self._mentions_os_environ(module, source) for source in sources):
                    key = (module.rel, module.scope(call))
                    if key in INHERITED_ENV_ALLOWLIST:
                        used.add(key)
                    else:
                        violations.append(module.at(call, f"{name}() env is derived from os.environ"))
        self.assertGreaterEqual(spawns, 3, "expected the airlock, gateway, and init spawn sites")
        self.assertNoViolations(violations, "Subprocess shell/environment isolation")
        self.assertNoStaleEntries(INHERITED_ENV_ALLOWLIST, used)

    # 5. Untrusted JSON deserialization gate.
    def test_plain_json_parsing_is_confined_to_the_strict_parser_and_audited_readers(self) -> None:
        self.assertFalse(JSON_WIRE_MODULES & {rel for rel, _ in JSON_PARSE_ALLOWLIST})
        violations, used = [], set()
        for rel, module in self.modules.items():
            if rel == STRICT_JSON_MODULE:
                continue
            for call, name in module.calls():
                if name not in JSON_PARSE_CALLS:
                    continue
                key = (rel, module.scope(call))
                wire = rel in JSON_WIRE_MODULES or rel.startswith("mellyn/egress/")
                if not wire and key in JSON_PARSE_ALLOWLIST:
                    used.add(key)
                else:
                    where = "wire module" if wire else "unreviewed caller"
                    violations.append(module.at(call, f"{name}() in {where} {key[1]}; use strict_json_loads"))
        self.assertNoViolations(violations, "Plain JSON parsing")
        self.assertNoStaleEntries(JSON_PARSE_ALLOWLIST, used)

    # 6. strict_input.py stays the single strict parser (complements test_strict_input_is_stdlib_only, which pins
    #    its imports, and test_only_one_strict_json_copy_in_the_reviewed_modules, which covers three modules).
    def test_strict_json_hooks_live_only_in_strict_input(self) -> None:
        violations = []
        strict_parses = 0
        for rel, module in self.modules.items():
            for call, name in module.calls():
                hooks = {k.arg for k in call.keywords} & set(STRICT_JSON_HOOKS)
                if rel != STRICT_JSON_MODULE and hooks:
                    violations.append(
                        module.at(call, f"{name}({', '.join(sorted(hooks))}=...) duplicates strict_input")
                    )
                elif rel == STRICT_JSON_MODULE and name in JSON_PARSE_CALLS:
                    strict_parses += 1
                    if hooks != set(STRICT_JSON_HOOKS):
                        violations.append(module.at(call, f"{name}() must pass {', '.join(STRICT_JSON_HOOKS)}"))
        self.assertNoViolations(violations, "Strict JSON parser")
        self.assertGreaterEqual(strict_parses, 1)


if __name__ == "__main__":
    unittest.main()
