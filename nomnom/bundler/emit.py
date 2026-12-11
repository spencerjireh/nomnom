"""Send a finished bundle to a file, stdout, the clipboard or the channel."""

from __future__ import annotations

import sys
from pathlib import Path

from ..clipboard import (
    copy_to_clipboard,
)
from ..errors import (
    NomnomError,
)
from ..posting import (
    _emit_to_feed,
)
from .gitcmds import (
    cmd_commit,
    cmd_pr,
)
from .items import (
    cmd_item,
)
from .output import (
    pick_output_path,
    render_ascii_tree,
    render_output,
)
from .picker import (
    PickResult,
    Verb,
)
from .types import (
    Destination,
)


def _emit_bundle(
    repo_name: str,
    root: Path,
    selected: list[str],
    include_tree: bool,
    destination: Destination,
) -> tuple[int, list[str]]:
    """Render the bundle and dispatch to the chosen destination.

    Returns (rc, status lines). The CLI prints the lines to stderr; the
    TUI surfaces them via the picker banner/result modal. STDOUT and SEND may still
    write to their own streams as a side effect of dispatching."""
    tree_str = render_ascii_tree(selected, repo_name) if include_tree else None
    output = render_output(repo_name, root, selected, tree_str)

    if destination == Destination.STDOUT:
        sys.stdout.write(output)
        sys.stdout.flush()
        return 0, [f"wrote {len(output):,} bytes to stdout."]

    if destination == Destination.SEND:
        return _emit_to_feed(output.encode("utf-8"), pick_output_path(repo_name).name)

    messages: list[str] = []
    if destination == Destination.CLIPBOARD:
        if copy_to_clipboard(output):
            return 0, [f"copied {len(output):,} bytes to clipboard."]
        messages.append(
            "no clipboard tool found (pbcopy/wl-copy/xclip/xsel); falling back to a file."
        )

    out_path = pick_output_path(repo_name)
    try:
        out_path.write_text(output, encoding="utf-8")
    except OSError as e:
        messages.append(f"error writing output: {e}")
        return 1, messages
    messages.append(f"wrote {out_path}")
    return 0, messages


def _run_picker_verb(result: PickResult, root: Path, *, include_diff: bool) -> int:
    """Dispatch a non-BUNDLE picker verb (COMMIT/PR/ITEM) to its cmd_* handler.

    Shared by the bare-CLI path (`include_diff=True`) and the TUI picker loop
    (`include_diff=False`); both must stay in lock-step on how ITEM validates."""
    if result.verb == Verb.COMMIT:
        return cmd_commit(str(root), destination=result.destination)
    if result.verb == Verb.PR:
        return cmd_pr(str(root), None, destination=result.destination)
    if result.verb == Verb.ITEM:
        if result.item_kind is None or result.item_id is None:
            raise NomnomError("item verb selected without an id")
        return cmd_item(
            str(root),
            result.item_kind,
            result.item_id,
            include_diff=include_diff,
            destination=result.destination,
        )
    raise NomnomError(f"unsupported verb {result.verb}")
