"""Walk a repo and decide which files are text, binary, secret or junk."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path

from ..extensions import (
    APPROX_BYTES_PER_TOKEN,
    BINARY_EXTENSIONS,
    BINARY_SNIFF_BYTES,
    EMBEDDABLE_EXTENSIONS,
    JUNK_DIRS,
    KNOWN_TEXT_NAMES,
    SECRET_PATTERNS,
    TEXT_EXTENSIONS,
)
from .gitignore import (
    GitignoreMatcher,
    _build_pattern_matcher,
)

# ---------- scan ----------


@dataclass
class ScanItem:
    rel: str
    is_dir: bool


def _fmt_count(n: int) -> str:
    """999 / 1.0K / 12K / 1.2M / 12M (decimal, one decimal under 10)."""
    if n < 1000:
        return str(n)
    value = float(n)
    for unit in ("K", "M", "G", "T"):
        value /= 1000
        if value < 1000 or unit == "T":
            return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"
    raise AssertionError("unreachable")  # the "T" iteration always returns


def _fmt_size(n: int) -> str:
    return _fmt_count(n) + "B"


def _fmt_loc(n: int) -> str:
    return _fmt_count(n) + "L"


def _fmt_tokens(n: int) -> str:
    return "~" + _fmt_count(n) + "T"


def is_binary(path: Path) -> bool:
    name = path.name
    if name in KNOWN_TEXT_NAMES:
        return False
    ext = path.suffix.lower()
    if ext in BINARY_EXTENSIONS:
        return True
    if ext in TEXT_EXTENSIONS:
        return False
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(BINARY_SNIFF_BYTES)
    except OSError:
        return True


def is_secret_file(name: str) -> bool:
    if name.endswith(".pub"):
        return False
    return any(fnmatch.fnmatchcase(name, pat) for pat in SECRET_PATTERNS)


def scan_repo(
    root: Path,
    gi: GitignoreMatcher,
    skip_secrets: bool = True,
) -> list[ScanItem]:
    items: list[ScanItem] = []

    def walk(dir_abs: Path, rel_dir: str) -> None:
        try:
            entries = list(os.scandir(dir_abs))
        except OSError:
            return
        dirs: list[tuple[str, str, Path]] = []
        files: list[tuple[str, str, Path]] = []
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
                if e.is_dir(follow_symlinks=False):
                    if e.name in JUNK_DIRS:
                        continue
                    if gi.is_ignored(rel, is_dir=True):
                        continue
                    dirs.append((e.name, rel, Path(e.path)))
                elif e.is_file(follow_symlinks=False):
                    if gi.is_ignored(rel, is_dir=False):
                        continue
                    if skip_secrets and is_secret_file(e.name):
                        continue
                    files.append((e.name, rel, Path(e.path)))
            except OSError:
                continue
        dirs.sort()
        files.sort()
        for _name, rel, abs_path in dirs:
            items.append(ScanItem(rel=rel, is_dir=True))
            walk(abs_path, rel)
        for _name, rel, abs_path in files:
            if is_binary(abs_path) and abs_path.suffix.lower() not in EMBEDDABLE_EXTENSIONS:
                continue
            items.append(ScanItem(rel=rel, is_dir=False))

    walk(root, "")
    return items


def apply_include_exclude(
    items: list[ScanItem],
    includes: list[str],
    excludes: list[str],
) -> list[ScanItem]:
    """Filter scan items by gitignore-style --include / --exclude patterns.

    A file passes if it matches some include pattern (or includes is
    empty) and matches no exclude pattern. Directories are then re-derived
    from the surviving files' parents, so the tree builder still sees a
    valid parent chain."""
    if not includes and not excludes:
        return items
    inc = _build_pattern_matcher(includes) if includes else None
    exc = _build_pattern_matcher(excludes) if excludes else None

    keep_files: set[str] = set()
    for it in items:
        if it.is_dir:
            continue
        if inc is not None and not inc.is_ignored(it.rel, False):
            continue
        if exc is not None and exc.is_ignored(it.rel, False):
            continue
        keep_files.add(it.rel)

    needed_dirs: set[str] = set()
    for rel in keep_files:
        parts = rel.split("/")
        for i in range(1, len(parts)):
            needed_dirs.add("/".join(parts[:i]))

    out: list[ScanItem] = []
    for it in items:
        if it.is_dir:
            if it.rel in needed_dirs:
                out.append(it)
        elif it.rel in keep_files:
            out.append(it)
    return out


def collect_stats(root: Path, items: list[ScanItem]) -> dict[str, tuple[int, int, int] | None]:
    """One read pass per file. Returns rel -> (bytes, loc, tokens), or None on read error.

    Embeddable binaries (.zip & co) are never decoded as text — stats come
    from stat() alone, with tokens estimated on the base64 expansion."""
    out: dict[str, tuple[int, int, int] | None] = {}
    for it in items:
        if it.is_dir:
            continue
        p = root / it.rel
        if p.suffix.lower() in EMBEDDABLE_EXTENSIONS:
            try:
                size = p.stat().st_size
            except OSError:
                out[it.rel] = None
                continue
            tokens = size * 4 // 3 // APPROX_BYTES_PER_TOKEN
            out[it.rel] = (size, 0, tokens)
            continue
        try:
            size = p.stat().st_size
            content = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            out[it.rel] = None
            continue
        loc = content.count("\n")
        if content and not content.endswith("\n"):
            loc += 1
        tokens = len(content) // APPROX_BYTES_PER_TOKEN
        out[it.rel] = (size, loc, tokens)
    return out
