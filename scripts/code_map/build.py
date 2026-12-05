"""Build an interactive map of `src/mellyn` for human review: one self-contained HTML file, standard library only.

Facts come from parsing the source with `ast`; nothing is imported or executed:
  - every internal import, with its line, resolved through package re-exports to the module that defines the name
  - classes, functions, and calls that start processes, use the network, change files, read the environment, use
    SQLite, use cryptography or parse JSON
  - which test functions use which modules, following the helpers they call inside `tests/`
  - the threat tables in `docs/THREAT_MODEL.md`, linked to the modules they name and the tests they cite

Judgement comes from `annotations.toml` (groups and security routes). The build fails if an entry there no longer
matches the code.

Usage:
  python scripts/code_map/build.py [--out outputs/code_map.html]
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SRC = ROOT / "src"
TESTS = ROOT / "tests"
THREAT_MODEL = ROOT / "docs" / "THREAT_MODEL.md"
ARCHITECTURE = ROOT / "docs" / "ARCHITECTURE.md"
DATA_MARKER = "__CODE_MAP_DATA__"

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
Definition = FunctionNode | ast.ClassDef

# Calls (and base classes) that show what a module can reach. Matched against names resolved through the file's own
# imports, so a local variable called `socket` does not count. Calls through objects (`conn.execute`) are not seen.
TOUCHES: dict[str, re.Pattern[str]] = {
    "process": re.compile(
        r"subprocess\.(Popen|run|call|check_call|check_output)|asyncio\.create_subprocess_(exec|shell)"
        r"|os\.(system|popen|kill|killpg|fork|spawn\w*|exec[lv]\w*)"
    ),
    "network": re.compile(
        r"socket\.(socket|create_connection|create_server|getaddrinfo)|ssl\.\w+|urllib\.request\.(?!url2pathname|pathname2url)\w+"
        r"|http\.(client|server)\.\w+|socketserver\.\w+|uvicorn\.\w+|httpx\.\w+"
    ),
    "files": re.compile(
        r"os\.(open|write|replace|rename|remove|unlink|mkdir|makedirs|chmod|fchmod|chown|fdopen|ftruncate|link|symlink)"
        r"|shutil\.(copy\w*|move|rmtree)|tempfile\.\w+"
    ),
    "environment": re.compile(r"os\.(environ|getenv|environb|putenv)(\.\w+)?"),
    "sqlite": re.compile(r"sqlite3\.connect"),
    "crypto": re.compile(r"(hmac|hashlib|secrets)\.\w+"),
    "json": re.compile(r"json\.(loads?|JSONDecoder)|mellyn\.core\.strict_input\.strict_json_loads"),
}
PATH_WRITE_METHODS = frozenset({"write_text", "write_bytes", "mkdir", "unlink", "chmod", "touch", "rmdir"})


class CodeMapError(Exception):
    """The annotations or docs no longer match the source."""


def dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join(reversed([*parts, node.id]))


def first_paragraph(node: ast.Module | Definition) -> str:
    doc = ast.get_docstring(node) or ""
    return " ".join(doc.split("\n\n")[0].split())


@dataclass
class SourceFile:
    """One parsed file: its definitions, imports and parent links."""

    name: str
    path: Path
    tree: ast.Module
    lines: int
    parents: dict[ast.AST, ast.AST] = field(default_factory=dict)
    definitions: dict[str, Definition] = field(default_factory=dict)  # "Class.method" -> node
    top_level: set[str] = field(default_factory=set)  # every name bound at module level here, imports excluded
    imported: dict[str, str] = field(default_factory=dict)  # local name -> dotted target

    @classmethod
    def load(cls, path: Path, name: str) -> SourceFile:
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(path))
        source = cls(name=name, path=path, tree=tree, lines=text.count("\n"))
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                source.parents[child] = parent
        for node in ast.walk(tree):
            if isinstance(node, FunctionNode | ast.ClassDef):
                source.definitions.setdefault(source.scope(node, include_self=True), node)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    source.imported[alias.asname or alias.name.split(".")[0]] = (
                        alias.name if alias.asname else alias.name.split(".")[0]
                    )
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    source.imported[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and source.function_of(node) is None:
                if not any(isinstance(p, ast.ClassDef) for p in source.ancestors(node)):
                    source.top_level.add(node.id)
        source.top_level |= {name for name in source.definitions if "." not in name}
        return source

    def ancestors(self, node: ast.AST) -> Iterator[ast.AST]:
        current = self.parents.get(node)
        while current is not None:
            yield current
            current = self.parents.get(current)

    def scope(self, node: ast.AST, *, include_self: bool = False) -> str:
        chain = ([node] if include_self else []) + list(self.ancestors(node))
        names = [n.name for n in chain if isinstance(n, FunctionNode | ast.ClassDef)]
        return ".".join(reversed(names))

    def function_of(self, node: ast.AST) -> FunctionNode | None:
        return next((n for n in self.ancestors(node) if isinstance(n, FunctionNode)), None)

    def qualify(self, node: ast.AST) -> str | None:
        """Full dotted name of a reference whose first part was imported by this file, else None."""
        name = dotted(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        if head not in self.imported:
            return None
        return f"{self.imported[head]}.{rest}" if rest else self.imported[head]


@dataclass(frozen=True)
class Import:
    target: str
    names: tuple[str, ...]
    line: int
    when: str  # "load", "call" (inside a function) or "types" (only for type checkers)
    via: str | None  # package whose re-export the import went through


class Package:
    """Every module under `src/mellyn`, with names resolved through re-exports."""

    def __init__(self, src: Path) -> None:
        self.modules: dict[str, SourceFile] = {}
        for path in sorted(src.rglob("*.py")):
            parts = list(path.relative_to(src).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            name = ".".join(parts)
            self.modules[name] = SourceFile.load(path, name)
        self.lazy = {name: self._lazy_exports(source) for name, source in self.modules.items()}

    def _lazy_exports(self, source: SourceFile) -> dict[str, str]:
        """Names served by a module-level `__getattr__` of the form `if name in _SET: import_module("target")`."""
        hook = source.definitions.get("__getattr__")
        if hook is None:
            return {}
        exports: dict[str, str] = {}
        for branch in (n for n in ast.walk(hook) if isinstance(n, ast.If)):
            targets = [t for n in ast.walk(branch) if (t := self._dynamic_target(source, n)) is not None]
            test = branch.test
            if len(targets) != 1 or not isinstance(test, ast.Compare) or not isinstance(test.comparators[0], ast.Name):
                raise CodeMapError(f"{source.name}.__getattr__ has a branch this script cannot read")
            set_name = test.comparators[0].id
            for statement in source.tree.body:
                if isinstance(statement, ast.Assign) and dotted(statement.targets[0]) == set_name:
                    for constant in ast.walk(statement.value):
                        if isinstance(constant, ast.Constant) and isinstance(constant.value, str):
                            exports[constant.value] = targets[0]
        return exports

    @staticmethod
    def _dynamic_target(source: SourceFile, node: ast.AST) -> str | None:
        if isinstance(node, ast.Call) and source.qualify(node.func) == "importlib.import_module" and node.args:
            argument = node.args[0]
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                return argument.value
        return None

    def resolve(self, target: str) -> tuple[str, str] | None:
        """`mellyn.pkg.Name` -> (defining module, "Name"); the name is "" when the target is itself a module."""
        for _ in range(12):
            if target in self.modules:
                return target, ""
            module, _, name = target.rpartition(".")
            if module not in self.modules:
                outer = self.resolve(module) if module.startswith("mellyn") else None
                if outer is None:
                    return None
                module, prefix = outer
                return module, f"{prefix}.{name}" if prefix else name
            source = self.modules[module]
            if name in source.top_level and source.imported.get(name, "").split(".")[0] != "mellyn":
                return module, name
            if name in source.imported:
                target = source.imported[name]
            elif name in self.lazy[module]:
                target = f"{self.lazy[module][name]}.{name}"
            else:
                return module, name
        raise CodeMapError(f"re-export chain for {target} does not end")

    def imports_of(self, source: SourceFile) -> list[Import]:
        found: list[Import] = []
        for node in ast.walk(source.tree):
            wanted: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "mellyn":
                wanted = [f"{node.module}.{alias.name}" for alias in node.names]
            elif isinstance(node, ast.Import):
                wanted = [alias.name for alias in node.names if alias.name.split(".")[0] == "mellyn"]
            elif (target := self._dynamic_target(source, node)) is not None:
                wanted = [target]
            grouped: dict[tuple[str, str | None], list[str]] = defaultdict(list)
            for item in wanted:
                resolved = self.resolve(item)
                if resolved is None:
                    raise CodeMapError(f"{source.name}:{getattr(node, 'lineno', 0)} imports unknown module {item}")
                module, name = resolved
                direct = node.module if isinstance(node, ast.ImportFrom) else module
                via = direct if direct not in (module, None) and item not in self.modules else None
                grouped[(module, via)].append(name)
            for (module, via), names in grouped.items():
                if module == source.name:
                    continue
                found.append(
                    Import(
                        target=module,
                        names=tuple(n for n in names if n),
                        line=getattr(node, "lineno", 0),
                        when=self._when(source, node),
                        via=via,
                    )
                )
        return sorted(found, key=lambda i: (i.target, i.line))

    @staticmethod
    def _when(source: SourceFile, node: ast.AST) -> str:
        for parent in source.ancestors(node):
            if isinstance(parent, ast.If) and (dotted(parent.test) or "").endswith("TYPE_CHECKING"):
                return "types"
            if isinstance(parent, FunctionNode):
                return "call"
        return "load"


def touches_of(source: SourceFile, package: Package) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, dict[tuple[int, str], str]] = defaultdict(dict)

    def note(node: ast.AST, name: str) -> None:
        for kind, pattern in TOUCHES.items():
            if pattern.fullmatch(name):
                found[kind][(getattr(node, "lineno", 0), name)] = source.scope(node)

    for node in ast.walk(source.tree):
        if isinstance(node, ast.Call):
            name = source.qualify(node.func)
            if name is not None:
                resolved = package.resolve(name) if name.startswith("mellyn.") else None
                note(node, ".".join(filter(None, resolved)) if resolved else name)
            if isinstance(node.func, ast.Attribute) and node.func.attr in PATH_WRITE_METHODS:
                found["files"][(node.lineno, f".{node.func.attr}()")] = source.scope(node)
            if isinstance(node.func, ast.Name) and node.func.id == "open" or dotted(node.func) == "Path.open":
                given = [*node.args, *(k.value for k in node.keywords)]
                modes = [a.value for a in given if isinstance(a, ast.Constant)]
                if any(isinstance(m, str) and re.fullmatch(r"[rwaxbt+]*[wax+][rwaxbt+]*", m) for m in modes):
                    found["files"][(node.lineno, "open(..., write)")] = source.scope(node)
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                name = source.qualify(base)
                if name is not None:
                    note(node, name)
        elif isinstance(node, ast.Attribute) and source.qualify(node) == "os.environ":
            note(node, "os.environ")
    return {
        kind: [{"line": line, "name": name, "in": scope} for (line, name), scope in sorted(hits.items())]
        for kind, hits in found.items()
    }


class TestSuite:
    """Which `mellyn` modules each test function uses, following helpers it names inside `tests/`."""

    def __init__(self, tests: Path, package: Package) -> None:
        self.package = package
        self.files = {
            path.relative_to(tests.parent).as_posix(): SourceFile.load(path, path.stem)
            for path in sorted(tests.rglob("*.py"))
        }
        self.by_module_name = {rel[:-3].replace("/", "."): rel for rel in self.files}
        self.values = {
            rel: {
                target.id: statement
                for statement in source.tree.body
                if isinstance(statement, ast.Assign | ast.AnnAssign)
                for target in (statement.targets if isinstance(statement, ast.Assign) else [statement.target])
                if isinstance(target, ast.Name)
            }
            for rel, source in self.files.items()
        }
        self._direct: dict[tuple[str, str], tuple[set[str], set[tuple[str, str]]]] = {}

    def _modules_named(self, source: SourceFile, node: ast.AST) -> set[str]:
        """Modules a single AST node refers to, by imported name or by an exact dotted string (`-m`, `patch`)."""
        target: str | None = None
        if isinstance(node, ast.Attribute | ast.Name) and not isinstance(source.parents.get(node), ast.Attribute):
            target = source.qualify(node)  # outermost reference only: `mellyn.a.b` is not also a use of `mellyn`
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            target = node.value if re.fullmatch(r"mellyn(\.\w+)+", node.value) else None
        if target is None or target.split(".")[0] != "mellyn":
            return set()
        resolved = self.package.resolve(target)
        return {resolved[0]} if resolved else set()

    def _method(self, rel: str, owner: str, name: str) -> list[tuple[str, str]]:
        """Where `owner.name` is defined: on the class itself or on a base class found inside `tests/`."""
        source = self.files[rel]
        if f"{owner}.{name}" in source.definitions:
            return [(rel, f"{owner}.{name}")]
        node = source.definitions.get(owner)
        bases = [b for b in node.bases if isinstance(b, ast.Name)] if isinstance(node, ast.ClassDef) else []
        return [hit for base in bases for r, s in self._follow(rel, base.id) for hit in self._method(r, s, name)]

    def _follow(self, rel: str, name: str) -> list[tuple[str, str]]:
        """Where a plain name used in a test file is defined, if that is inside `tests/`."""
        source = self.files[rel]
        if name in source.definitions or name in self.values[rel]:
            return [(rel, name)]
        module, _, imported = source.imported.get(name, "").rpartition(".")
        helper = self.by_module_name.get(module) or self.by_module_name.get(f"tests.{module}")
        return [(helper, imported)] if helper is not None else []

    def _step(self, rel: str, scope: str) -> tuple[set[str], set[tuple[str, str]]]:
        key = (rel, scope)
        if key not in self._direct:
            source = self.files[rel]
            used: set[str] = set()
            follow: set[tuple[str, str]] = set()
            node = source.definitions.get(scope) or self.values[rel].get(scope)
            owner = scope.rpartition(".")[0]
            if owner and scope.rpartition(".")[2].startswith("test"):
                for fixture in ("setUp", "setUpClass", "asyncSetUp"):
                    follow.update(self._method(rel, owner, fixture))
            for child in ast.walk(node) if node is not None else ():
                used |= self._modules_named(source, child)
                if isinstance(child, ast.Name):
                    follow.update(self._follow(rel, child.id))
                elif isinstance(child, ast.Attribute) and dotted(child.value) in ("self", "cls"):
                    follow.update(self._method(rel, owner, child.attr))
            self._direct[key] = (used, follow)
        return self._direct[key]

    def uses(self, rel: str, scope: str) -> set[str]:
        used: set[str] = set()
        seen = {(rel, scope)}
        pending = [(rel, scope)]
        while pending:
            modules, follow = self._step(*pending.pop())
            used |= modules
            pending.extend(follow - seen)
            seen |= follow
        return used

    def test_functions(self) -> Iterator[tuple[str, str, int]]:
        for rel, source in self.files.items():
            if not Path(rel).name.startswith("test_"):
                continue
            for scope, node in source.definitions.items():
                if isinstance(node, FunctionNode) and node.name.startswith("test") and source.function_of(node) is None:
                    yield rel, scope, node.lineno


class DocLinker:
    """Resolve backticked names in the docs to modules."""

    def __init__(self, package: Package) -> None:
        self.package = package
        self.symbols: dict[str, set[str]] = defaultdict(set)
        for name, source in package.modules.items():
            for symbol in source.top_level:
                if symbol in source.definitions or symbol.isupper():  # not loop variables and other lowercase names
                    self.symbols[symbol].add(name)
        self.paths = {s.path.relative_to(SRC / "mellyn").as_posix(): n for n, s in package.modules.items()}

    def module_for(self, token: str) -> str | None:
        token = token.strip().removesuffix("()").removeprefix("src/mellyn/").removeprefix("mellyn/")
        if token in self.paths:
            return self.paths[token]
        dotted_name = token if token.startswith("mellyn.") else f"mellyn.{token}"
        if "." in token and dotted_name in self.package.modules:
            return dotted_name
        head = token.split(".")[0]
        owners = self.symbols.get(head, set())
        if len(head) > 5 and re.fullmatch(r"\w+(\.\w+)?", token) and len(owners) == 1:
            return next(iter(owners))
        return None

    def modules_in(self, text: str) -> list[str]:
        found = {self.module_for(token) for token in re.findall(r"`([^`]+)`", text)}
        return sorted(m for m in found if m is not None)


def read_threats(linker: DocLinker, suite: TestSuite) -> list[dict[str, Any]]:
    threats: list[dict[str, Any]] = []
    for number, line in enumerate(THREAT_MODEL.read_text(encoding="utf-8").splitlines(), start=1):
        match = re.match(r"\| \*\*((?:TM|AL)-\d+)\*\* \|", line)
        if match is None:
            continue
        cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        is_tm = match[1].startswith("TM")
        if len(cells) != (5 if is_tm else 3):
            raise CodeMapError(f"docs/THREAT_MODEL.md:{number} has {len(cells)} cells, which this script cannot read")
        tests = []
        exercised: set[str] = set()
        for citation in re.findall(r"`(tests/[^`]+)`", cells[4]) if is_tm else []:
            rel, _, scope = citation.partition("::")
            source = suite.files.get(rel)
            if source is None or (scope and scope not in source.definitions):
                raise CodeMapError(f"docs/THREAT_MODEL.md:{number} cites a test that does not exist: {citation}")
            scopes = [scope] if scope else [s for r, s, _ in suite.test_functions() if r == rel]
            for item in scopes:
                exercised |= suite.uses(rel, item)
            tests.append({"path": rel, "scope": scope, "line": source.definitions[scope].lineno if scope else 1})
        threats.append(
            {
                "id": match[1],
                "title": re.sub(r"\s*\(`[^)]*`\)\s*$", "", cells[1]).replace("**", ""),
                "scenario": cells[2] if is_tm else "",
                "mitigation": cells[3] if is_tm else cells[2],
                "line": number,
                "named": linker.modules_in(cells[3] if is_tm else cells[2]),
                "tested": sorted(exercised),
                "tests": tests,
            }
        )
    if not threats:
        raise CodeMapError("no threat rows found in docs/THREAT_MODEL.md")
    return threats


def find_doc_drift(package: Package) -> list[dict[str, Any]]:
    """Python files named in the docs that do not exist, and modules missing from the ARCHITECTURE.md tree."""
    drift: list[dict[str, Any]] = []
    known = {p.name for base in ("src", "tests", "scripts", "examples", "evals") for p in (ROOT / base).rglob("*.py")}
    for doc in (ARCHITECTURE, THREAT_MODEL):
        rel = doc.relative_to(ROOT).as_posix()
        for number, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), start=1):
            if line.startswith("## ") and "Parked Scope" in line:
                break
            for token in re.findall(r"`((?:[\w.-]+/)*\w+\.py)`", line):
                if token.rpartition("/")[2] not in known:
                    drift.append({"doc": rel, "line": number, "text": f"names {token}, which does not exist"})
    text = ARCHITECTURE.read_text(encoding="utf-8")
    tree_start = text.index("## 4. Repository Directory Structure")
    tree = text[tree_start : text.index("\n## ", tree_start + 4)]
    tree_line = text[:tree_start].count("\n") + 1
    listed = set(re.findall(r"── (\w+\.py)", tree))
    for source in package.modules.values():
        if source.path.name not in listed:
            rel_path = source.path.relative_to(ROOT).as_posix()
            drift.append({"doc": "docs/ARCHITECTURE.md", "line": tree_line, "text": f"directory tree omits {rel_path}"})
    return drift


def find_cycles(edges: dict[str, list[Import]]) -> list[list[str]]:
    """Groups of modules that import each other while loading (strongly connected, more than one member)."""
    graph = {name: {i.target for i in found if i.when == "load"} for name, found in edges.items()}

    def reachable(start: str) -> set[str]:
        seen: set[str] = set()
        stack = [start]
        while stack:
            for target in graph[stack.pop()] - seen:
                seen.add(target)
                stack.append(target)
        return seen

    reach = {name: reachable(name) for name in graph}
    groups = {frozenset(b for b in reach[a] if a in reach[b]) for a in graph if a in reach[a]}
    return sorted(sorted(group) for group in groups)


def read_routes(package: Package, raw_routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    routes = []
    for route in raw_routes:
        steps = []
        for step in route["step"]:
            module, _, scope = step["at"].partition(":")
            source = package.modules.get(module)
            node = source.definitions.get(scope) if source else None
            if source is None or not isinstance(node, FunctionNode):
                raise CodeMapError(f"route '{route['id']}': {step['at']} is not a function in the source")
            calls = [
                n.lineno for n in ast.walk(node) if isinstance(n, ast.Call) and ast.unparse(n.func) == step["call"]
            ]
            if not calls:
                raise CodeMapError(f"route '{route['id']}': {step['at']} no longer calls {step['call']}")
            target = None
            if "to" in step:
                to_module, _, to_scope = step["to"].partition(":")
                reached = package.modules[to_module].definitions.get(to_scope) if to_module in package.modules else None
                if not isinstance(reached, FunctionNode) or reached.name != step["call"].rpartition(".")[2]:
                    raise CodeMapError(f"route '{route['id']}': {step['call']} cannot reach {step['to']}")
                target = {"module": to_module, "scope": to_scope, "line": reached.lineno}
            steps.append(
                {
                    "to": target,
                    "module": module,
                    "scope": scope,
                    "call": step["call"],
                    "line": max(calls) if step.get("which") == "last" else min(calls),
                    "text": step["text"],
                }
            )
        routes.append({"id": route["id"], "title": route["title"], "summary": route["summary"], "steps": steps})
    return routes


def check_groups(package: Package, groups: list[dict[str, Any]]) -> None:
    placed = [module for group in groups for module in group["modules"]]
    problems = [f"{m} is in no group" for m in package.modules if m not in placed]
    problems += [f"{m} does not exist" for m in placed if m not in package.modules]
    problems += [f"{m} is in two groups" for m in sorted({m for m in placed if placed.count(m) > 1})]
    if problems:
        raise CodeMapError("annotations.toml groups: " + "; ".join(problems))


def git(*args: str) -> str:
    executable = shutil.which("git")
    if executable is None:
        raise CodeMapError("git is needed to pin source links to a commit")
    done = subprocess.run([executable, *args], cwd=ROOT, capture_output=True, text=True, check=True)  # noqa: S603 - fixed git arguments
    return done.stdout.strip()


def build_data() -> dict[str, Any]:
    notes = tomllib.loads((HERE / "annotations.toml").read_text(encoding="utf-8"))
    package = Package(SRC)
    check_groups(package, notes["group"])
    suite = TestSuite(TESTS, package)
    linker = DocLinker(package)
    edges = {name: package.imports_of(source) for name, source in package.modules.items()}

    tests_by_module: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    total_tests = 0
    for rel, scope, _ in suite.test_functions():
        total_tests += 1
        for module in suite.uses(rel, scope):
            tests_by_module[module][rel] += 1

    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    commands: dict[str, list[str]] = defaultdict(list)
    for command, target in scripts.items():
        commands[target.partition(":")[0]].append(command)

    modules = []
    for name, source in package.modules.items():
        symbols = [
            {
                "name": scope,
                "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                "line": node.lineno,
                "doc": first_paragraph(node),
                "methods": [
                    {"name": m.name, "line": m.lineno} for m in getattr(node, "body", []) if isinstance(m, FunctionNode)
                ]
                if isinstance(node, ast.ClassDef)
                else [],
            }
            for scope, node in source.definitions.items()
            if "." not in scope
        ]
        modules.append(
            {
                "id": name,
                "path": source.path.relative_to(ROOT).as_posix(),
                "lines": source.lines,
                "doc": first_paragraph(source.tree),
                "symbols": sorted(symbols, key=lambda s: s["line"]),
                "imports": [vars(i) for i in edges[name]],
                "touches": touches_of(source, package),
                "tests": dict(sorted(tests_by_module[name].items(), key=lambda kv: (-kv[1], kv[0]))),
                "commands": commands.get(name, []),
                "runnable": any(
                    isinstance(n, ast.If) and ast.unparse(n.test) == "__name__ == '__main__'" for n in source.tree.body
                ),
            }
        )

    return {
        "repo": notes["repo_url"],
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--", "src", "tests", "docs")),
        "built": date.today().isoformat(),
        "totalTests": total_tests,
        "testFiles": sum(Path(rel).name.startswith("test_") for rel in suite.files),
        "groups": notes["group"],
        "routes": read_routes(package, notes["route"]),
        "modules": modules,
        "threats": read_threats(linker, suite),
        "drift": find_doc_drift(package),
        "cycles": find_cycles(edges),
    }


def render(data: dict[str, Any]) -> str:
    # `<` is escaped so no string from the repository can close the script element.
    payload = json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True).replace("<", "\\u003c")
    template = (HERE / "page.html").read_text(encoding="utf-8")
    if template.count(DATA_MARKER) != 1:
        raise CodeMapError(f"page.html must contain {DATA_MARKER} exactly once")
    return template.replace(DATA_MARKER, payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the interactive code map.")
    parser.add_argument("--out", type=Path, default=ROOT / "outputs" / "code_map.html")
    args = parser.parse_args(argv)
    try:
        data = build_data()
        page = render(data)
    except CodeMapError as exc:
        print(f"Code map not built: {exc}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(page, encoding="utf-8", newline="\n")
    links = sum(len({i["target"] for i in m["imports"]}) for m in data["modules"])
    print(f"{args.out}: {len(data['modules'])} modules, {links} links, {len(data['threats'])} threats")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
