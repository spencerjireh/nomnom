"""`nomnom register` / `unregister`: edit the extension tables in place."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from ..extensions import SELF_PATH, _extension_table

# ---------- prompts ----------

# ---------- self-editing register / unregister ----------


class _KindSpec(NamedTuple):
    target_name: str
    is_list: bool


KINDS: dict[str, _KindSpec] = {
    "text": _KindSpec("TEXT_EXTENSIONS", False),
    "binary": _KindSpec("BINARY_EXTENSIONS", False),
    "name": _KindSpec("KNOWN_TEXT_NAMES", False),
    "secret": _KindSpec("SECRET_PATTERNS", True),
}
MARKER_START = "# --- nomnom:extensions"
MARKER_END = "# --- end nomnom:extensions"


def _read_block(path: Path) -> tuple[list[str], int, int]:
    src_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    start = end = -1
    for i, line in enumerate(src_lines):
        if start == -1 and line.startswith(MARKER_START):
            start = i
        elif start != -1 and line.startswith(MARKER_END):
            end = i
            break
    if start == -1 or end == -1:
        raise RuntimeError(f"marker block not found in {path}")
    return src_lines, start, end


def _parse_block(src_lines: list[str], start: int, end: int) -> dict[str, Any]:
    block = "".join(src_lines[start + 1 : end])
    tree = ast.parse(block)
    out: dict[str, Any] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        out[target.id] = ast.literal_eval(node.value)
    return out


def _emit_block(values: dict[str, Any]) -> str:
    parts: list[str] = []
    first = True
    for spec in KINDS.values():
        name = spec.target_name
        v = values.get(name)
        if v is None:
            continue
        if not first:
            parts.append("\n")
        first = False
        if spec.is_list:
            items = list(v)
            opener, closer = "[", "]"
        else:
            items = sorted(v)
            opener, closer = "{", "}"
        parts.append(f"{name} = {opener}\n")
        for item in items:
            parts.append(f"    {item!r},\n")
        parts.append(f"{closer}\n")
    return "".join(parts)


def _write_block(path: Path, src_lines: list[str], start: int, end: int, new_block: str) -> None:
    new_lines = src_lines[: start + 1] + [new_block] + src_lines[end:]
    path.write_text("".join(new_lines), encoding="utf-8")


@dataclass
class RegisterResult:
    """Structured outcome of `register_values`.

    Order within each list matches the input order. `wrote` is True iff the
    marker block was rewritten (i.e. at least one add or remove applied)."""

    target_name: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    no_ops: list[str] = field(default_factory=list)
    conflicts: list[tuple[str, str]] = field(default_factory=list)  # (value, other_kind)
    wrote: bool = False


def register_values(
    kind: str,
    values: list[str],
    *,
    remove: bool = False,
    path: Path | None = None,
) -> RegisterResult:
    """Apply add/remove operations to the marker block, returning a structured
    outcome (no printing). Conflicts are detected up front and cause an
    early return with `wrote=False` and the file untouched."""
    p = path if path is not None else SELF_PATH
    src_lines, start, end = _read_block(p)
    parsed = _parse_block(src_lines, start, end)

    spec = KINDS[kind]
    target_name = spec.target_name
    target = parsed[target_name]
    is_list = spec.is_list
    result = RegisterResult(target_name=target_name)

    if not remove:
        for value in values:
            for other_kind, other_spec in KINDS.items():
                if other_kind == kind:
                    continue
                if value in parsed.get(other_spec.target_name, ()):
                    result.conflicts.append((value, other_kind))
        if result.conflicts:
            return result

    for value in values:
        if remove:
            if value not in target:
                result.no_ops.append(value)
                continue
            if is_list:
                target.remove(value)
            else:
                target.discard(value)
            result.removed.append(value)
        else:
            if value in target:
                result.no_ops.append(value)
                continue
            if is_list:
                target.append(value)
            else:
                target.add(value)
            result.added.append(value)

    if not (result.added or result.removed):
        return result

    parsed[target_name] = target
    _write_block(p, src_lines, start, end, _emit_block(parsed))
    # Rewriting the running file doesn't reload the module, so sync the live
    # global too — otherwise the in-session scan/display keeps the old
    # patterns (e.g. a just-added secret pattern wouldn't take effect until
    # restart). Only when we wrote our own source, never a test/other path.
    if p == SELF_PATH:
        live = _extension_table(target_name)
        live.clear()
        if is_list:
            live.extend(target)
        else:
            live.update(target)
    result.wrote = True
    return result


def cmd_register(
    kind: str,
    values: list[str],
    remove: bool = False,
    path: Path | None = None,
) -> int:
    """Thin CLI wrapper around `register_values`: prints diagnostics, returns rc."""
    p = path if path is not None else SELF_PATH
    result = register_values(kind, values, remove=remove, path=p)
    if result.conflicts:
        for value, other_kind in result.conflicts:
            other_name = KINDS[other_kind].target_name
            print(
                f"error: {value!r} is already in {other_name}. "
                f"run `nomnom unregister {other_kind} {value}` first.",
                file=sys.stderr,
            )
        return 1
    for value in result.no_ops:
        if remove:
            print(f"! {value!r} not in {result.target_name} (no change)")
        else:
            print(f"! {value!r} already in {result.target_name} (no change)")
    if not result.wrote:
        return 0
    for value in result.added:
        print(f"+ registered {value!r} in {result.target_name}")
    for value in result.removed:
        print(f"- unregistered {value!r} in {result.target_name}")
    print(f"\ndone. review with: git diff {p.name}")
    return 0
