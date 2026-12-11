"""Render a bundle, pick its output path, and parse one back."""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime
from pathlib import Path

from ..extensions import (
    EMBEDDABLE_EXTENSIONS,
)

# ---------- output ----------


def render_ascii_tree(paths: list[str], repo_name: str) -> str:
    tree: dict = {}
    for p in paths:
        cur = tree
        for part in p.split("/"):
            cur = cur.setdefault(part, {})
    lines = [f"{repo_name}/"]

    def walk(d: dict, prefix: str) -> None:
        entries = sorted(d.items(), key=lambda kv: (not bool(kv[1]), kv[0]))
        for i, (name, sub) in enumerate(entries):
            last = i == len(entries) - 1
            connector = "└── " if last else "├── "
            suffix = "/" if sub else ""
            lines.append(f"{prefix}{connector}{name}{suffix}")
            if sub:
                walk(sub, prefix + ("    " if last else "│   "))

    walk(tree, "")
    return "\n".join(lines)


def render_output(
    repo_name: str,
    repo_root: Path,
    files: list[str],
    tree: str | None,
) -> str:
    ts = datetime.now().isoformat(timespec="seconds")
    parts = [
        f"This is a packed representation of selected files from {repo_name}, "
        f'bundled on {ts}. Each file is wrapped in <file path="..."> tags.',
        "",
    ]
    if tree:
        parts.append("<file_tree>")
        parts.append(tree)
        parts.append("</file_tree>")
        parts.append("")
    for rel in files:
        abs_p = repo_root / rel
        if abs_p.suffix.lower() in EMBEDDABLE_EXTENSIONS:
            try:
                raw = abs_p.read_bytes()
            except OSError as e:
                parts.append(f'<file path="{rel}">')
                parts.append(f"<<read error: {e}>>")
                parts.append("</file>")
                parts.append("")
                continue
            b64 = base64.b64encode(raw).decode("ascii")
            parts.append(f'<file path="{rel}" encoding="base64">')
            for i in range(0, len(b64), 76):
                parts.append(b64[i : i + 76])
            parts.append("</file>")
            parts.append("")
            continue
        try:
            content = abs_p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            content = f"<<read error: {e}>>"
        parts.append(f'<file path="{rel}">')
        parts.append(content)
        if not content.endswith("\n"):
            parts.append("")
        parts.append("</file>")
        parts.append("")
    return "\n".join(parts)


def _unique_path(base: Path, *, start: int = 1) -> Path:
    """Return `base` if free, else `base` with `-{n}` inserted before the suffix.

    `start` is the first index tried on collision. The four pick-* helpers use
    different starts (file outputs begin at 2 — `foo-2.txt`; rebuild target
    dirs begin at 1 — `foo-1`)."""
    if not base.exists():
        return base
    stem, suffix = base.stem, base.suffix
    n = start
    while True:
        candidate = base.with_name(f"{stem}-{n}{suffix}")
        if not candidate.exists():
            return candidate
        n += 1


def pick_output_path(repo_name: str) -> Path:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    return _unique_path(Path.cwd() / f"{repo_name}-{ts}.txt", start=2)


def _slug(s: str) -> str:
    """Make a branch name safe for use in a filename. `/` becomes `__` so
    `feat/foo` stays distinguishable from a literal `feat-foo` branch."""
    s = s.replace("/", "__")
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-") or "branch"


def pick_git_output_path(repo_name: str, branch_label: str, kind: str) -> Path:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"{_slug(repo_name)}-{_slug(branch_label)}-{kind}-{ts}"
    return _unique_path(Path.cwd() / f"{stem}.txt", start=2)


def pick_item_output_path(repo_name: str, kind: str, ident: str) -> Path:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"{_slug(repo_name)}-{kind}-{_slug(ident)}-{ts}"
    return _unique_path(Path.cwd() / f"{stem}.txt", start=2)


_REBUILD_FILE_HEADER_RE = re.compile(
    r"^This is a packed representation of selected files from (.+?), bundled on "
)
_REBUILD_GIT_HEADER_RE = re.compile(r"^This is a packed representation of git context for ")
_REBUILD_FILE_OPEN_RE = re.compile(r'^<file path="(.+?)"(?: encoding="([^"]+)")?>$')


def parse_bundle(text: str) -> tuple[str, list[tuple[str, str | bytes]]]:
    """Parse a nomnom file bundle into (repo_name, [(rel_path, content), ...]).

    Entries without an encoding attribute parse as text; entries marked
    encoding="base64" decode to bytes (written binary-exact on rebuild).
    Raises ValueError on a malformed bundle, a git-context bundle, an unknown
    encoding, undecodable base64, or any path that would escape the target
    folder (absolute, leading slash, `..` segment).
    Known limitation: file contents containing a literal `</file>` line on its
    own line will end the block early — the bundle format itself has no escape.
    """
    if not text.strip():
        raise ValueError("input is empty")
    first_line = text.splitlines()[0] if text else ""
    if _REBUILD_GIT_HEADER_RE.match(first_line):
        raise ValueError("git-context bundles are not file bundles; nothing to rebuild")
    m = _REBUILD_FILE_HEADER_RE.match(first_line)
    if not m:
        raise ValueError("input does not look like a nomnom bundle")
    repo_name = m.group(1).strip()
    if not repo_name:
        raise ValueError("bundle header has an empty repo name")

    files: list[tuple[str, str | bytes]] = []
    lines = text.splitlines()
    i = 0
    n = len(lines)
    in_tree = False
    while i < n:
        line = lines[i]
        if line == "<file_tree>":
            in_tree = True
            i += 1
            continue
        if line == "</file_tree>":
            in_tree = False
            i += 1
            continue
        if in_tree:
            i += 1
            continue
        om = _REBUILD_FILE_OPEN_RE.match(line)
        if not om:
            i += 1
            continue
        rel = om.group(1)
        encoding = om.group(2)
        _validate_rebuild_path(rel)
        i += 1
        body: list[str] = []
        closed = False
        while i < n:
            if lines[i] == "</file>":
                closed = True
                i += 1
                break
            body.append(lines[i])
            i += 1
        if not closed:
            raise ValueError(f"unterminated <file> block for {rel!r}")
        # render_output always emits exactly one blank line before </file>,
        # whether or not the source content ended with a newline — the format
        # is lossy at that boundary. We default to a trailing newline (the
        # common source-file convention); files that originally lacked one
        # will gain one on rebuild.
        content = "\n".join(body)
        if encoding == "base64":
            compact = "".join(content.split())
            try:
                decoded = base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError) as e:
                raise ValueError(f"invalid base64 in bundle for {rel!r}: {e}") from e
            files.append((rel, decoded))
        elif encoding is None:
            files.append((rel, content))
        else:
            raise ValueError(f"unknown encoding {encoding!r} in bundle for {rel!r}")

    if not files:
        raise ValueError("bundle contains no <file> blocks")
    return repo_name, files


def _validate_rebuild_path(rel: str) -> None:
    if not rel:
        raise ValueError("empty file path in bundle")
    if rel.startswith("/") or (len(rel) >= 2 and rel[1] == ":"):
        raise ValueError(f"refusing absolute path in bundle: {rel!r}")
    parts = rel.replace("\\", "/").split("/")
    if any(p in ("", "..") for p in parts):
        raise ValueError(f"refusing unsafe path in bundle: {rel!r}")


def pick_target_dir(cwd: Path, name: str) -> Path:
    return _unique_path(cwd / name, start=1)


def _write_bundle_files(
    target: Path,
    files: list[tuple[str, str | bytes]],
) -> tuple[int, str | None]:
    """Create `target` and write the parsed bundle files into it.

    Bytes entries (base64-embedded binaries) are written byte-exact; text
    entries as UTF-8. Returns (files_written, error). On error, writing stops;
    partial output may remain. Shared by cmd_rebuild and the TUI RebuildScreen
    so OSError handling and the path-escape re-check stay in lock-step.
    """
    target_resolved = target.resolve()
    try:
        target.mkdir(parents=True)
    except OSError as e:
        return 0, f"cannot create {target}: {e}"
    written = 0
    for rel, content in files:
        dest = (target / rel).resolve()
        # Belt-and-braces: even after _validate_rebuild_path, confirm the
        # resolved write target is inside the freshly created folder.
        try:
            dest.relative_to(target_resolved)
        except ValueError:
            return written, f"refusing to write outside target: {rel!r}"
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                dest.write_bytes(content)
            else:
                dest.write_text(content, encoding="utf-8")
        except OSError as e:
            return written, f"cannot write {dest}: {e}"
        written += 1
    return written, None
