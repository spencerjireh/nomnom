"""git and gh helpers."""

from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from ..clipboard import (
    copy_to_clipboard,
    detect_clipboard_cmd,
)
from ..errors import (
    NomnomError,
)
from ..posting import (
    _emit_to_feed,
)
from .output import (
    pick_git_output_path,
    pick_item_output_path,
)
from .types import (
    Destination,
)

# ---------- git/gh helpers ----------

GIT_BUNDLE_WARN_BYTES = 200_000


def _run(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)
    return proc.returncode, proc.stdout, proc.stderr


def _require_git_repo(root: Path) -> None:
    rc, _, _ = _run(["git", "rev-parse", "--show-toplevel"], root)
    if rc != 0:
        raise NomnomError(f"not a git repository: {root}")


def _resolve_git_repo(repo: str) -> tuple[Path, str]:
    """Resolve a user-supplied repo path to (absolute_path, repo_name).

    Raises `NomnomError` on bad input so both the CLI dispatcher and the TUI
    `_execute` modal surface the message uniformly."""
    root = Path(repo).expanduser().resolve()
    if not root.is_dir():
        raise NomnomError(f"not a directory: {root}")
    if not root.name:
        raise NomnomError(f"cannot derive a repo name from {root}")
    _require_git_repo(root)
    return root, root.name


def _current_branch(root: Path) -> str | None:
    rc, out, _ = _run(["git", "symbolic-ref", "--short", "HEAD"], root)
    if rc != 0:
        return None
    return out.strip() or None


def _short_sha(root: Path) -> str:
    rc, out, _ = _run(["git", "rev-parse", "--short", "HEAD"], root)
    if rc != 0:
        return "nohead"
    return out.strip() or "nohead"


def _changed_files(root: Path, base: str | None) -> list[str]:
    seen: set[str] = set()
    if base is None:
        for cmd in (
            ["git", "diff", "--name-only", "HEAD"],
            ["git", "diff", "--staged", "--name-only"],
            ["git", "ls-files", "--others", "--exclude-standard"],
        ):
            rc, out, _ = _run(cmd, root)
            if rc == 0:
                seen.update(line for line in out.splitlines() if line)
    else:
        rc, out, _ = _run(["git", "diff", "--name-only", f"{base}...HEAD"], root)
        if rc == 0:
            seen.update(line for line in out.splitlines() if line)
    return sorted(seen)


def _require_gh() -> None:
    if shutil.which("gh") is None:
        raise NomnomError("pr requires gh (https://cli.github.com). install it and retry.")


def _default_base_branch(root: Path) -> str:
    rc, out, _ = _run(
        ["gh", "repo", "view", "--json", "defaultBranchRef", "-q", ".defaultBranchRef.name"],
        root,
    )
    if rc == 0 and out.strip():
        return out.strip()
    return "main"


def render_git_bundle(
    repo_name: str,
    kind: str,
    branch_label: str,
    sections: list[tuple[str, str]],
    tree: str | None,
) -> str:
    ts = datetime.now().isoformat(timespec="seconds")
    parts = [
        f"This is a packed representation of git context for {repo_name} "
        f"({kind}) on {branch_label}, bundled on {ts}. "
        f'Each piece is wrapped in <section name="..."> tags.',
        "",
    ]
    if tree:
        parts.append("<file_tree>")
        parts.append(tree)
        parts.append("</file_tree>")
        parts.append("")
    for name, body in sections:
        parts.append(f'<section name="{name}">')
        parts.append(body)
        if not body.endswith("\n"):
            parts.append("")
        parts.append("</section>")
        parts.append("")
    return "\n".join(parts)


def _emit_git_bundle(
    repo_name: str,
    kind: str,
    branch_label: str,
    sections: list[tuple[str, str]],
    tree: str | None,
    destination: Destination,
    *,
    item_id: str | None = None,
) -> int:
    output = render_git_bundle(repo_name, kind, branch_label, sections, tree)
    size = len(output)

    def _out_path() -> Path:
        if item_id is not None:
            return pick_item_output_path(repo_name, kind, item_id)
        return pick_git_output_path(repo_name, branch_label, kind)

    if destination == Destination.STDOUT:
        sys.stdout.write(output)
        sys.stdout.flush()
        print(f"wrote {size:,} bytes to stdout.", file=sys.stderr)
        return 0

    if destination == Destination.SEND:
        rc, lines = _emit_to_feed(output.encode("utf-8"), _out_path().name)
        for ln in lines:
            print(ln, file=sys.stderr)
        return rc

    print(file=sys.stderr)
    print(f"  sections: {len(sections)}", file=sys.stderr)
    print(f"  size:     {size:,} bytes", file=sys.stderr)

    if destination == Destination.CLIPBOARD:
        clip = detect_clipboard_cmd()
        if clip:
            print(f"  output:   clipboard via {clip[0]}", file=sys.stderr)
        else:
            print("  output:   clipboard (no tool found; will fall back to file)", file=sys.stderr)
    else:
        out_path = _out_path()
        print(f"  output:   {out_path}", file=sys.stderr)
    if size > GIT_BUNDLE_WARN_BYTES:
        print(f"  warn:     bundle exceeds {GIT_BUNDLE_WARN_BYTES:,} bytes", file=sys.stderr)
    print(file=sys.stderr)

    if destination == Destination.CLIPBOARD:
        if copy_to_clipboard(output):
            print(f"copied {size:,} bytes to clipboard.", file=sys.stderr)
            return 0
        print(
            "no clipboard tool found (pbcopy/wl-copy/xclip/xsel); falling back to a file.",
            file=sys.stderr,
        )
        out_path = _out_path()

    try:
        out_path.write_text(output, encoding="utf-8")
    except OSError as e:
        print(f"error writing output: {e}", file=sys.stderr)
        return 1
    print(f"wrote {out_path}", file=sys.stderr)
    return 0


def _is_inside_git_repo(root: Path) -> bool:
    """True if `root` is inside a git worktree.

    Walk parents looking for `.git` (a directory in the worktree root, or a
    file for linked worktrees). Cheaper than shelling out and avoids
    blocking the curses event loop on a subprocess.
    """
    try:
        candidate = root.resolve()
    except OSError:
        return False
    for cur in (candidate, *candidate.parents):
        if (cur / ".git").exists():
            return True
    return False
