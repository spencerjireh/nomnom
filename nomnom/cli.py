"""Argument parsing and the `nomnom` entry point."""

from __future__ import annotations

import argparse
import curses
import locale
import os
import sys
import time
from pathlib import Path

from .bundler.emit import (
    _emit_bundle,
    _run_picker_verb,
)
from .bundler.git import (
    _is_inside_git_repo,
)
from .bundler.gitcmds import (
    cmd_commit,
    cmd_pr,
)
from .bundler.gitignore import (
    GitignoreMatcher,
    load_gitignore,
)
from .bundler.items import (
    ITEM_KINDS,
    cmd_item,
)
from .bundler.picker import (
    Verb,
    pick,
)
from .bundler.rebuild import (
    cmd_rebuild,
)
from .bundler.register import (
    KINDS,
    cmd_register,
)
from .bundler.scan import (
    apply_include_exclude,
    collect_stats,
    scan_repo,
)
from .bundler.tree import (
    build_tree,
)
from .bundler.types import (
    Destination,
)
from .cache import (
    _FEED_PAGE,
)
from .commands import (
    cmd_channel,
    cmd_init,
    cmd_join,
    cmd_peers,
    cmd_relay,
    cmd_reset,
)
from .crypto import (
    _DEFAULT_RELAY_URL,
)
from .errors import (
    NomnomError,
)
from .feed_commands import (
    cmd_delete,
    cmd_edit,
    cmd_export,
    cmd_feed,
    cmd_pin,
    cmd_post,
    cmd_save,
    cmd_unpin,
)
from .store import (
    _load_feeds_config,
    _load_known_peers,
)
from .tui.app import (
    _run_picker_loop,
    _scan_to_nodes,
)
from .tui.state import _set_tui_active
from .version import (
    __version__,
)

# ---------- main ----------

try:
    locale.setlocale(locale.LC_ALL, "")
except locale.Error:
    pass


def _build_subcommand_parser(verb: str) -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog=f"nomnom {verb}",
        description=(
            f"{verb.capitalize()} an entry in the auto-managed extension "
            "lists in nomnom.py. After it runs, review with `git diff "
            "nomnom.py` and commit when happy."
        ),
    )
    sub.add_argument(
        "kind",
        choices=list(KINDS),
        help="which list to edit: text | binary | name | secret",
    )
    sub.add_argument(
        "values",
        nargs="+",
        help="one or more entries (e.g. .rmeta, MODULE.bazel, '*.creds')",
    )
    return sub


def _add_destination_flags(sub: argparse.ArgumentParser) -> None:
    """Attach `--clipboard` / `--stdout` to a verb parser; default is FILE."""
    grp = sub.add_mutually_exclusive_group()
    grp.add_argument(
        "--clipboard",
        action="store_true",
        help="Copy output to the system clipboard instead of writing a file.",
    )
    grp.add_argument(
        "--stdout",
        action="store_true",
        help="Pipe output to stdout (script-friendly, no TTY required).",
    )


def _destination_from_args(args) -> Destination:
    if getattr(args, "stdout", False):
        return Destination.STDOUT
    if getattr(args, "clipboard", False):
        return Destination.CLIPBOARD
    return Destination.FILE


def _add_repo_positional(sub: argparse.ArgumentParser, *, flag: bool = False) -> None:
    """Attach the shared repo argument: a `repo` positional, or `--repo` flag."""
    help_text = "Path to the project repo (default: current directory)."
    if flag:
        sub.add_argument("--repo", default=".", help=help_text)
    else:
        sub.add_argument("repo", nargs="?", default=".", help=help_text)


def _build_commit_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom commit",
        description=(
            "Bundle git context (status, diffs, recent commits) into a .txt "
            "for an LLM to draft a commit message."
        ),
    )
    _add_repo_positional(sub)
    _add_destination_flags(sub)
    return sub


def _build_pr_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom pr",
        description=(
            "Bundle git + gh context (commits since base, full diff, "
            "existing PR body) into a .txt for an LLM to draft a PR body."
        ),
    )
    _add_repo_positional(sub)
    _add_destination_flags(sub)
    sub.add_argument(
        "--base",
        default=None,
        help="Base branch to diff against (default: gh repo default branch).",
    )
    return sub


def _build_item_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom item",
        description=(
            "Bundle gh context for a GitHub item (pr / issue / discussion / "
            "commit / release / workflow run / job) into a .txt for an LLM. "
            "Pass a bare id and nomnom infers the kind; or pass `<kind> <id>` "
            "explicitly (required for run/discussion/job, since their ids "
            "live in separate namespaces from pr/issue numbers)."
        ),
    )
    sub.add_argument(
        "kind_or_id",
        help=(
            "Either a bare id (number / commit sha / tag) for auto-detect, "
            "or one of: " + ", ".join(ITEM_KINDS) + "."
        ),
    )
    sub.add_argument(
        "ident",
        nargs="?",
        default=None,
        help="Id when the first argument names a kind (e.g. `pr 123`).",
    )
    _add_repo_positional(sub, flag=True)
    sub.add_argument(
        "--diff",
        action="store_true",
        help=(
            "Include the full diff for pr/commit (off by default; inline "
            "review comments carry their own diff hunks)."
        ),
    )
    sub.add_argument(
        "--all-logs",
        action="store_true",
        help=("For run/job: include all logs instead of only the failing step output."),
    )
    _add_destination_flags(sub)
    return sub


def _build_rebuild_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom rebuild",
        description=(
            "Reconstruct a file tree from a nomnom bundle (the .txt output of "
            "the main `nomnom` command). Creates a new folder under the "
            "current directory; auto-suffixes -1, -2, ... on name collisions."
        ),
    )
    sub.add_argument(
        "bundle",
        nargs="?",
        default=None,
        help="Path to a bundle .txt (default: read from stdin).",
    )
    sub.add_argument(
        "--name",
        default=None,
        help=("Override the target folder name (default: the repo name from the bundle's header)."),
    )
    return sub


def _build_feed_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom feed",
        description=(
            "Print your channel's posts, newest first (pinned posts on top), "
            "after syncing them from the relay. Each post starts with a short "
            "id; give it to edit, pin, unpin, delete or save. Posts are cached "
            "on this device, so the feed still prints when the relay is "
            "unreachable."
        ),
    )
    sub.add_argument(
        "query",
        nargs="*",
        help=("Only posts matching every word, looked for in the text, file names and the author."),
    )
    sub.add_argument(
        "-n",
        "--limit",
        type=int,
        default=_FEED_PAGE,
        help=f"How many posts to print (default {_FEED_PAGE}).",
    )
    sub.add_argument("--all", action="store_true", help="Print every matching post.")
    sub.add_argument(
        "--offline",
        action="store_true",
        help="Do not contact the relay; print the feed as last synced.",
    )
    sub.add_argument("--json", action="store_true", help="Print the posts as a JSON array.")
    sub.add_argument(
        "-w",
        "--watch",
        action="store_true",
        help="Stay running and print posts as they arrive or change. Ctrl-C to stop.",
    )
    sub.add_argument(
        "--save-to",
        metavar="DIR",
        help="With --watch: save the files of posts arriving from other devices into DIR.",
    )
    return sub


def _build_post_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom post",
        description=(
            "Publish a post to your channel: a note (markdown), files, "
            "or both. Text comes from the arguments, or from stdin when there "
            "are none (or when the text is `-`)."
        ),
    )
    sub.add_argument("text", nargs="*", help="The note. Omit to read stdin.")
    sub.add_argument(
        "-a",
        "--attach",
        action="append",
        metavar="FILE",
        help="Attach a file (100 MB at most). Repeat for more (up to 32).",
    )
    return sub


_ID_HELP = "The post's id as `nomnom feed` prints it (the first 4 or more characters)."


def _build_id_parser(verb: str, description: str) -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(prog=f"nomnom {verb}", description=description)
    sub.add_argument("id", metavar="ID", help=_ID_HELP)
    return sub


def _build_edit_parser() -> argparse.ArgumentParser:
    sub = _build_id_parser(
        "edit",
        "Replace a post's text; its files stay. The new text comes from the "
        "arguments, from stdin (when piped, or when the text is `-`), or from "
        "$EDITOR when neither is given.",
    )
    sub.add_argument("text", nargs="*", help="The new text.")
    return sub


def _build_delete_parser() -> argparse.ArgumentParser:
    sub = _build_id_parser(
        "delete", "Delete a post and its files, for every device. This cannot be undone."
    )
    sub.add_argument("-y", "--yes", action="store_true", help="Do not ask first.")
    return sub


def _build_save_parser() -> argparse.ArgumentParser:
    sub = _build_id_parser(
        "save",
        "Download a post's files into DIR. Existing files are never overwritten "
        "(a numbered name is used). Prints each path written.",
    )
    sub.add_argument("dir", nargs="?", default=".", metavar="DIR", help="Default: here.")
    return sub


def _build_export_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom export",
        description=(
            "Write every post and file, decrypted, into DIR: one markdown file "
            "per post under posts/, files under attachments/. This is your "
            "backup; the relay only holds ciphertext that needs the channel "
            "password. Run it again into the same folder to update it."
        ),
    )
    sub.add_argument("dir", metavar="DIR", help="Folder to write into (created if missing).")
    sub.add_argument(
        "--offline",
        action="store_true",
        help="Do not contact the relay: export the posts as last synced, without files.",
    )
    return sub


def _build_reset_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="nomnom reset",
        description=(
            "Wipe ~/.config/nomnom/ (identity, pinned peers, relay config) "
            "after a y/N prompt. The channel itself is untouched; rejoin it "
            "with `nomnom join` and its password."
        ),
    )


def _build_relay_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom relay",
        description=(
            "Manage the Cloudflare relay configuration. The relay is a Worker "
            "you deploy to your own Cloudflare account (see relay-worker/)."
        ),
    )
    sp = sub.add_subparsers(dest="action", metavar="ACTION")
    private_help = (
        "Allow URLs that resolve to private / loopback / link-local "
        "addresses (e.g., a local dev Worker). Default refuses them to "
        "block SSRF via a hostile relay blob."
    )
    p_init = sp.add_parser(
        "init",
        help=(
            "First-device setup: prompt URL, generate HMAC secret, save, "
            "print the wrangler commands to push the secret + deploy."
        ),
    )
    p_init.add_argument("--allow-private", action="store_true", help=private_help)
    sp.add_parser(
        "test",
        help="Round-trip check: /health, mint a throwaway channel, post + read, delete it.",
    )
    p_show = sp.add_parser("show", help="Print current config (secret redacted).")
    p_show.add_argument(
        "--token",
        action="store_true",
        help=(
            "Print the bare `host#secret` (relay HMAC, NOT redacted). Lets "
            "another owner device run `nomnom init` against the same relay; "
            "regular devices just need the channel password (`nomnom join`)."
        ),
    )
    sp.add_parser("clear", help="Delete relay.json after confirmation.")
    return sub


def _build_join_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom join",
        description=(
            "Add this device to your channel. The channel password is all "
            "it needs; you are prompted for it (it is never taken as an "
            "argument, so it stays out of shell history). Replaces any "
            "channel already configured on this device."
        ),
    )
    _add_password_args(sub)
    sub.add_argument(
        "--relay",
        default=None,
        metavar="URL",
        help=(
            "Relay the channel lives on. Default: the relay in relay.json if "
            f"this device has one, else {_DEFAULT_RELAY_URL}."
        ),
    )
    sub.add_argument(
        "--allow-private",
        action="store_true",
        help=(
            "Allow a relay URL that resolves to a private / loopback / "
            "link-local address (e.g., a local dev Worker)."
        ),
    )
    return sub


def _add_password_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--password-stdin",
        action="store_true",
        help=(
            "Read the channel password from the first line of stdin instead "
            "of prompting (for scripts). $NOMNOM_PASSWORD also works."
        ),
    )


def _build_init_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom init",
        description=(
            "Set up the relay (first device) and create your one permanent "
            "channel. Run once, on the device that owns the relay. Asks for "
            "a channel password (8+ characters); every other device then "
            "joins with just that password via `nomnom join`."
        ),
    )
    _add_password_args(sub)
    sub.add_argument(
        "--allow-private",
        action="store_true",
        help=(
            "Allow a relay URL that resolves to a private / loopback / "
            "link-local address (e.g., a local dev Worker)."
        ),
    )
    return sub


def _build_channel_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom channel",
        description=(
            "With no action: show the relay your channel lives on and the "
            "devices on it. `rename NAME` changes what this device is called "
            "everywhere. `remove DEVICE` takes another device off the list (by "
            "name, or the start of its fingerprint). `leave` takes this device "
            "off the list and forgets the channel here. To add a device, run "
            "`nomnom join` on it and enter the channel password."
        ),
    )
    sub.add_argument("action", nargs="?", choices=["rename", "remove", "leave"])
    sub.add_argument("value", nargs="?", metavar="NAME|DEVICE")
    sub.add_argument("-y", "--yes", action="store_true", help="Do not ask first.")
    return sub


def _build_peers_parser() -> argparse.ArgumentParser:
    sub = argparse.ArgumentParser(
        prog="nomnom peers",
        description="Inspect and manage the pinned device identities.",
    )
    sp = sub.add_subparsers(dest="action", metavar="ACTION")
    sp.add_parser("list", help="Show all pinned peers.")
    p_nick = sp.add_parser("nickname", help="Set or clear a peer nickname.")
    p_nick.add_argument("peer", help="Peer device id, name, or current nickname.")
    p_nick.add_argument(
        "name", nargs="?", default="", help="New nickname; pass an empty string to clear."
    )
    p_forget = sp.add_parser("forget", help="Drop a pinned peer.")
    p_forget.add_argument("peer", help="Peer device id, name, or nickname.")
    p_fp = sp.add_parser(
        "fingerprint", help="Print a peer's identity fingerprint for OOB verification."
    )
    p_fp.add_argument("peer", help="Peer device id, name, or nickname.")
    return sub


def _refuse_copy_subcommand() -> int:
    print(
        "error: --copy was removed. Use --clipboard for the same effect, "
        "or --stdout | pbcopy to pipe.",
        file=sys.stderr,
    )
    return 2


def _refuse_copy_bare() -> int:
    print(
        "error: --copy was removed. Press `d` in the picker to cycle to "
        "the clipboard destination, or pipe `--stdout` into pbcopy/"
        "wl-copy/xclip.",
        file=sys.stderr,
    )
    return 2


# Verb → (argparser factory, handler). `main()` gates entry on this dict's keys,
# so the dispatcher does a direct lookup with no fallback branch.
_DISPATCH = {
    "register": (
        lambda: _build_subcommand_parser("register"),
        lambda a: cmd_register(a.kind, a.values, remove=False),
    ),
    "unregister": (
        lambda: _build_subcommand_parser("unregister"),
        lambda a: cmd_register(a.kind, a.values, remove=True),
    ),
    "commit": (
        _build_commit_parser,
        lambda a: cmd_commit(a.repo, destination=_destination_from_args(a)),
    ),
    "pr": (
        _build_pr_parser,
        lambda a: cmd_pr(a.repo, a.base, destination=_destination_from_args(a)),
    ),
    "item": (
        _build_item_parser,
        lambda a: cmd_item(
            a.repo,
            a.kind_or_id,
            a.ident,
            include_diff=a.diff,
            all_logs=a.all_logs,
            destination=_destination_from_args(a),
        ),
    ),
    "rebuild": (
        _build_rebuild_parser,
        lambda a: cmd_rebuild(a.bundle, a.name),
    ),
    "feed": (_build_feed_parser, cmd_feed),
    "post": (_build_post_parser, cmd_post),
    "edit": (_build_edit_parser, cmd_edit),
    "pin": (
        lambda: _build_id_parser("pin", "Pin a post to the top of the feed, on every device."),
        cmd_pin,
    ),
    "unpin": (lambda: _build_id_parser("unpin", "Unpin a post."), cmd_unpin),
    "delete": (_build_delete_parser, cmd_delete),
    "save": (_build_save_parser, cmd_save),
    "export": (_build_export_parser, cmd_export),
    "init": (
        _build_init_parser,
        cmd_init,
    ),
    "join": (
        _build_join_parser,
        cmd_join,
    ),
    "channel": (
        _build_channel_parser,
        cmd_channel,
    ),
    "relay": (
        _build_relay_parser,
        cmd_relay,
    ),
    "peers": (
        _build_peers_parser,
        cmd_peers,
    ),
    "reset": (
        _build_reset_parser,
        cmd_reset,
    ),
}

SUBCOMMANDS = tuple(_DISPATCH)


def _dispatch_subcommand(argv: list[str]) -> int:
    # Mixing argparse subparsers with the optional `repo` positional confuses
    # argparse's positional matcher, so we sniff the verb and dispatch by hand.
    if "--copy" in argv[1:]:
        return _refuse_copy_subcommand()
    parser_factory, handler = _DISPATCH[argv[0]]
    try:
        return handler(parser_factory().parse_args(argv[1:]))
    except NomnomError as e:
        print(f"error: {e}", file=sys.stderr)
        return e.exit_code
    except KeyboardInterrupt:
        return 130


_RETIRED_VERBS = {
    "pair": (
        "`nomnom pair` was retired. To add another device, run `nomnom init` "
        "on the first device and choose a channel password; then run "
        "`nomnom join` on the other device and enter it."
    ),
    "open": (
        "`nomnom open` was retired. nomnom now has one permanent channel: run "
        "`nomnom init` once on the first device, then `nomnom join` "
        "on the others."
    ),
    "feeds": (
        "`nomnom feeds` was retired. There's one channel now — use "
        "`nomnom channel` to show its secret and the devices on it."
    ),
    "send": (
        "`nomnom send` was folded into the feed. Use `nomnom post -a FILE` "
        "(add a note if you like: `nomnom post -a FILE some words`)."
    ),
    "receive": (
        "`nomnom receive` was folded into the feed. Use `nomnom feed --watch "
        "--save-to DIR` to save files as they arrive, or `nomnom save ID` for "
        "one post's files."
    ),
    "encrypt": ("`nomnom encrypt` was renamed in v1.5 and removed. Use `nomnom post -a FILE`."),
    "decrypt": (
        "`nomnom decrypt` was renamed in v1.5 and removed. Use `nomnom feed --watch --save-to DIR`."
    ),
}


def _maybe_print_v2_migration_notice() -> None:
    """Print a one-shot heads-up when legacy pins exist but no feeds do.

    Detects v1/v2 pin records (no `sig_pub` field) and points the user at
    the new `init`/`join` flow. Best-effort — failure to print never blocks
    startup.
    """
    try:
        peers = _load_known_peers()
    except Exception:
        return
    legacy = [rec for rec in peers.values() if isinstance(rec, dict) and not rec.get("sig_pub")]
    if not legacy:
        return
    cfg = _load_feeds_config()
    if cfg["feeds"]:
        return
    sys.stderr.write(
        f"nomnom: pair is retired. "
        f"{len(legacy)} legacy pin(s) preserved as identity records but no "
        "longer transport. run `nomnom init` or `nomnom join`.\n",
    )


_OVERVIEW = """\
nomnom: a private feed of notes and files across your own devices, end-to-end
encrypted through a relay you run. It also bundles a repo into one text file
for an LLM.

your feed
  post [text] [-a FILE]     write a note, attach files, or both
  feed [words]              read the feed (--watch to follow, --json for scripts)
  edit ID [text]            change a post's text
  pin ID / unpin ID         keep a post at the top
  delete ID                 delete a post for every device
  save ID [DIR]             download a post's files
  export DIR                write every post and file, decrypted, to a folder

your channel
  init                      first device: set up the relay and create the channel
  join                      another device: join with the channel password
  channel                   show the relay and devices (rename, remove, leave)
  relay                     manage the relay configuration
  peers                     list the devices this one has seen
  reset                     wipe this device's nomnom data

bundle a repo for an LLM
  nomnom [repo]             pick files interactively, or script it with --all
  commit / pr / item        bundle a commit, a pull request, or an issue
  rebuild BUNDLE            recreate the files from a bundle
  register / unregister     edit the file-type lists

with no arguments in a terminal, nomnom opens the interactive view.
"""


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] in ("-V", "--version"):
        # Before anything that reads or creates the config directory.
        print(f"nomnom {__version__}")
        return 0
    # The notice helper loads the pin store, tripping any migration up front
    # so its message lands on stderr before either entry point claims the
    # terminal (curses or CLI).
    if not {"-h", "--help"} & set(sys.argv[1:]):
        # Asking for help must not create the config directory.
        _maybe_print_v2_migration_notice()

    if len(sys.argv) >= 2 and sys.argv[1] in _RETIRED_VERBS:
        print(f"error: {_RETIRED_VERBS[sys.argv[1]]}", file=sys.stderr)
        return 2

    if len(sys.argv) >= 2 and sys.argv[1] in SUBCOMMANDS:
        return _dispatch_subcommand(sys.argv[1:])

    if len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty():
        # Interactive home: the file picker on the current directory. Scan
        # BEFORE curses so progress prints stay off the display and the
        # empty-guard can bail without ever entering the picker loop.
        root = Path.cwd()
        if not root.name:
            print(f"error: cannot derive a repo name from {root}", file=sys.stderr)
            return 1
        try:
            print(f"scanning {root} ...", file=sys.stderr)
            nodes, file_items = _scan_to_nodes(root)
        except NomnomError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if not file_items:
            # A picker with no file nodes returns immediately and would
            # busy-loop the driver; bail here instead. Git verbs live in the
            # picker's `v` cycle, so point at their CLI form when there's
            # nothing to pick in a git repo.
            print("no files found after applying excludes.", file=sys.stderr)
            if _is_inside_git_repo(root):
                print(
                    "  (for git context, run `nomnom commit` / `pr` / `item`.)",
                    file=sys.stderr,
                )
            return 0
        _set_tui_active(True)
        try:
            curses.wrapper(_run_picker_loop, root, nodes)
        except KeyboardInterrupt:
            return 130
        except NomnomError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        finally:
            _set_tui_active(False)
        return 0

    if "--copy" in sys.argv[1:]:
        return _refuse_copy_bare()

    parser = argparse.ArgumentParser(
        prog="nomnom",
        usage="nomnom <command> [options]   |   nomnom [repo] [bundle options]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_OVERVIEW,
        epilog="run `nomnom <command> --help` for a command's options.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"nomnom {__version__}")
    _add_repo_positional(parser)
    parser.add_argument(
        "--all",
        action="store_true",
        help="Skip the picker and bundle every scanned file. Combine with "
        "--include / --exclude to script a filtered bundle.",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="GLOB",
        help="Gitignore-style include pattern (repeatable). Without --all/"
        "--stdout, matching files are pre-selected in the picker.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Gitignore-style exclude pattern (repeatable). Applied after --include.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Skip the picker and write the bundle to stdout. Implies a "
        "fully-scriptable run (no TTY required).",
    )
    parser.add_argument(
        "--include-secrets",
        action="store_true",
        help="Disable the default skip of .env, *.pem, id_rsa*, etc.",
    )
    parser.add_argument(
        "--include-ignored",
        action="store_true",
        help="Bundle files normally excluded by .gitignore rules.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output (also honors the NO_COLOR env var).",
    )
    args = parser.parse_args()

    if args.no_color:
        os.environ["NO_COLOR"] = "1"

    root = Path(args.repo).expanduser().resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 1
    if not root.name:
        print(f"error: cannot derive a repo name from {root}", file=sys.stderr)
        return 1

    skip_picker = args.all or args.stdout
    if not skip_picker and not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(
            "error: nomnom needs a TTY for the interactive picker. "
            "Use --all / --include / --stdout to script.",
            file=sys.stderr,
        )
        return 1

    repo_name = root.name
    print(f"scanning {root} ...", file=sys.stderr)
    gi = GitignoreMatcher([]) if args.include_ignored else load_gitignore(root)
    items = scan_repo(root, gi, skip_secrets=not args.include_secrets)
    file_items = [it for it in items if not it.is_dir]
    if not file_items:
        print("no files found after applying excludes.", file=sys.stderr)
        return 0
    print(f"  {len(file_items)} files, {sum(1 for it in items if it.is_dir)} dirs", file=sys.stderr)

    matched_rels: set[str] | None = None
    if args.include or args.exclude:
        filtered = apply_include_exclude(items, args.include, args.exclude)
        matched_rels = {it.rel for it in filtered if not it.is_dir}
        if not matched_rels:
            print("no files matched --include / --exclude.", file=sys.stderr)
            return 0

    if skip_picker:
        if matched_rels is not None:
            selected = sorted(matched_rels)
        else:
            selected = sorted(it.rel for it in file_items)
        include_tree = True
        destination = Destination.STDOUT if args.stdout else Destination.FILE
    else:
        print("reading file stats...", file=sys.stderr)
        t0 = time.monotonic()
        stats = collect_stats(root, items)
        print(f"  done ({time.monotonic() - t0:.1f}s).", file=sys.stderr)
        nodes = build_tree(items, stats=stats)
        if matched_rels is not None:
            for n in nodes:
                if not n.is_dir and n.rel in matched_rels:
                    n.checked = True
        allow_git_verbs = _is_inside_git_repo(root)
        result = pick(nodes, root=root, allow_git_verbs=allow_git_verbs)
        if result is None:
            print("cancelled.", file=sys.stderr)
            return 130
        if result.verb != Verb.BUNDLE:
            if matched_rels is not None:
                print(
                    f"warning: --include / --exclude are ignored for verb "
                    f"{result.verb.name.lower()}.",
                    file=sys.stderr,
                )
            try:
                return _run_picker_verb(result, root, include_diff=True)
            except NomnomError as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
        if not result.selected:
            print("no files selected.", file=sys.stderr)
            return 0
        selected = sorted(result.selected)
        include_tree = result.include_tree
        destination = result.destination

    rc, lines = _emit_bundle(repo_name, root, selected, include_tree, destination)
    for line in lines:
        print(line, file=sys.stderr)
    return rc


def run() -> None:
    """Console entry point: run `main`, exiting 130 on ctrl-c."""
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ncancelled.", file=sys.stderr)
        sys.exit(130)
