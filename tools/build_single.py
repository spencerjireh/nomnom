#!/usr/bin/env python3
"""Build the single-file nomnom.py from the nomnom/ package.

    python tools/build_single.py           write nomnom.py
    python tools/build_single.py --check   exit 1 if nomnom.py is out of date

The package is the source; nomnom.py at the repo root is generated so it can
still be installed with one `curl`. Every module's body is pasted into one
namespace, dependencies first, with the imports between modules removed. That
works because the package follows two rules, which this script enforces:

- modules import each other only as `from .module import name, ...` at the top
  of the file (never `from . import module`, never inside a function);
- a top-level name is defined in exactly one module.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "nomnom"
OUTPUT = ROOT / "nomnom.py"
SKIP = {"__init__", "__main__"}

HEADER = '''#!/usr/bin/env python3
"""nomnom.py - a private feed for your devices, and a repo bundler for LLMs.

Run: python3 nomnom.py --help
Stdlib only. macOS/Linux. Python 3.9+.

GENERATED FILE. The source is the nomnom/ package in the same repository;
edit that and run `python tools/build_single.py`. The one exception is the
`nomnom:extensions` block below, which `nomnom register` edits in place.
"""

from __future__ import annotations

'''

FOOTER = """

if __name__ == "__main__":
    run()
"""


class BuildError(Exception):
    pass


def module_name(path: Path) -> str:
    return ".".join(path.relative_to(PACKAGE).with_suffix("").parts)


def resolve(importer: str, node: ast.ImportFrom) -> str:
    """Dotted name (inside the package) of the module a relative import names."""
    base = importer.split(".")[: -node.level]
    if node.module:
        base += node.module.split(".")
    return ".".join(base)


class Module:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.name = module_name(path)
        self.source = path.read_text(encoding="utf-8")
        self.lines = self.source.splitlines(keepends=True)
        self.tree = ast.parse(self.source, filename=str(path))
        self.deps: set[str] = set()
        self.stdlib: list[str] = []
        self.doc = ast.get_docstring(self.tree) or ""
        self.drop: set[int] = set()  # 1-based line numbers left out of the body
        self.defined: set[str] = set()
        self._scan()

    def _where(self, node: ast.AST) -> str:
        return f"{self.path.relative_to(ROOT)}:{node.lineno}"

    def _scan(self) -> None:
        top = set(map(id, self.tree.body))
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.level and id(node) not in top:
                raise BuildError(f"{self._where(node)}: relative import inside a function")
        for i, node in enumerate(self.tree.body):
            if (
                i == 0
                and isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                self._drop(node)
            elif isinstance(node, ast.ImportFrom) and node.level:
                if node.module is None:
                    raise BuildError(
                        f"{self._where(node)}: use `from .module import name`, "
                        "not `from . import module`"
                    )
                self.deps.add(resolve(self.name, node))
                self._drop(node)
            elif isinstance(node, ast.ImportFrom) and node.module == "__future__":
                self._drop(node)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                self.stdlib.append(ast.unparse(node))
                self._drop(node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.defined.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for sub in ast.walk(target):
                        if isinstance(sub, ast.Name):
                            self.defined.add(sub.id)

    def _drop(self, node: ast.stmt) -> None:
        self.drop.update(range(node.lineno, node.end_lineno + 1))

    def body(self) -> str:
        kept = [line for n, line in enumerate(self.lines, 1) if n not in self.drop]
        return "".join(kept).strip("\n") + "\n"


def load() -> dict[str, Module]:
    modules = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        if path.stem in SKIP:
            continue
        mod = Module(path)
        modules[mod.name] = mod
    return modules


def ordered(modules: dict[str, Module]) -> list[Module]:
    """Dependencies first; alphabetical among modules that are ready together."""
    done: list[Module] = []
    placed: set[str] = set()
    pending = dict(modules)
    while pending:
        ready = sorted(n for n, m in pending.items() if m.deps <= placed)
        if not ready:
            raise BuildError(f"import cycle among: {', '.join(sorted(pending))}")
        for name in ready:
            unknown = pending[name].deps - set(modules)
            if unknown:
                raise BuildError(f"{name} imports unknown module(s): {sorted(unknown)}")
            done.append(pending.pop(name))
            placed.add(name)
    return done


def check_unique(modules: dict[str, Module]) -> None:
    seen: dict[str, str] = {}
    for mod in modules.values():
        for name in mod.defined:
            if name in seen:
                raise BuildError(f"`{name}` is defined in both {seen[name]} and {mod.name}")
            seen[name] = mod.name


def build() -> str:
    modules = load()
    check_unique(modules)
    order = ordered(modules)
    plain = sorted({s for m in order for s in m.stdlib if s.startswith("import ")})
    froms = sorted({s for m in order for s in m.stdlib if s.startswith("from ")})
    parts = [HEADER, "\n".join(plain + froms), "\n"]
    for mod in order:
        title = f"nomnom/{mod.name.replace('.', '/')}.py"
        summary = mod.doc.splitlines()[0] if mod.doc else ""
        parts.append(f"\n\n# ========== {title} ==========\n")
        if summary:
            parts.append(f"# {summary}\n")
        parts.append("\n")
        parts.append(mod.body())
    parts.append(FOOTER)
    return "".join(parts)


def main() -> int:
    try:
        text = build()
    except BuildError as e:
        print(f"build_single: {e}", file=sys.stderr)
        return 2
    if "--check" in sys.argv[1:]:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            print(
                "nomnom.py is out of date; run `python tools/build_single.py`.",
                file=sys.stderr,
            )
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
