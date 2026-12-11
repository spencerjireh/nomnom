""".gitignore parsing and matching."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..extensions import (
    JUNK_DIRS,
)

# ---------- gitignore ----------


@dataclass
class GitignoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    base: str
    regex: re.Pattern[str]


def _glob_to_regex(pattern: str, anchored: bool) -> re.Pattern[str]:
    out = ["^"]
    if not anchored:
        out.append("(?:.*/)?")
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                if i + 2 < len(pattern) and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
            continue
        if c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                inner = pattern[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                out.append("[" + inner + "]")
                i = j + 1
                continue
        elif c == "/":
            out.append("/")
        else:
            out.append(re.escape(c))
        i += 1
    out.append("(?:/.*)?$")
    return re.compile("".join(out))


class GitignoreMatcher:
    def __init__(self, rules: list[GitignoreRule]):
        self.rules = rules

    def is_ignored(self, rel_path: str, is_dir: bool) -> bool:
        ignored = False
        for r in self.rules:
            if r.base:
                if rel_path != r.base and not rel_path.startswith(r.base + "/"):
                    continue
                local = "" if rel_path == r.base else rel_path[len(r.base) + 1 :]
            else:
                local = rel_path
            if not local:
                continue
            if r.dir_only and not is_dir:
                continue
            if r.regex.match(local):
                ignored = not r.negated
        return ignored


def _parse_ignore_line(
    raw: str,
    base: str,
    *,
    dir_only_semantics: bool,
) -> GitignoreRule | None:
    """Parse one gitignore-style line into a GitignoreRule, or None to skip.

    Shared by `.gitignore` parsing and CLI --include/--exclude so the glob
    grammar stays in lock-step. `dir_only_semantics=False` (CLI filtering a
    flat list) strips a trailing slash but never marks the rule dir-only,
    since there's no walker to stop from descending."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    negated = line.startswith("!")
    if negated:
        line = line[1:]
    dir_only = line.endswith("/")
    if dir_only:
        line = line[:-1]
    anchored = "/" in line
    if line.startswith("/"):
        line = line[1:]
    if not line:
        return None
    try:
        regex = _glob_to_regex(line, anchored)
    except re.error:
        return None
    return GitignoreRule(line, negated, dir_only and dir_only_semantics, base, regex)


def _build_pattern_matcher(patterns: list[str]) -> GitignoreMatcher:
    """Build a GitignoreMatcher from CLI --include / --exclude patterns.

    Trailing slashes are stripped but the rule still applies to files
    under that directory (unlike .gitignore's dir-only semantics, since a
    walker would never descend; here we're filtering a flat list). A
    leading `!` negates."""
    rules = [
        rule
        for raw in patterns
        if (rule := _parse_ignore_line(raw, "", dir_only_semantics=False)) is not None
    ]
    return GitignoreMatcher(rules)


def load_gitignore(root: Path) -> GitignoreMatcher:
    rules: list[GitignoreRule] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d for d in dirnames if d not in JUNK_DIRS and not (Path(dirpath) / d).is_symlink()
        ]
        if ".gitignore" not in filenames:
            continue
        try:
            text = (Path(dirpath) / ".gitignore").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel_base = str(Path(dirpath).relative_to(root)).replace("\\", "/")
        if rel_base == ".":
            rel_base = ""
        for raw in text.splitlines():
            rule = _parse_ignore_line(raw, rel_base, dir_only_semantics=True)
            if rule is not None:
                rules.append(rule)
    return GitignoreMatcher(rules)
