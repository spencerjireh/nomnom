#!/usr/bin/env python3
"""nomnom.py - a private feed for your devices, and a repo bundler for LLMs.

Run: python3 nomnom.py --help
Stdlib only. macOS/Linux. Python 3.9+.

GENERATED FILE. The source is the nomnom/ package in the same repository;
edit that and run `python tools/build_single.py`. The one exception is the
`nomnom:extensions` block below, which `nomnom register` edits in place.
"""

from __future__ import annotations

import argparse
import ast
import base64
import binascii
import contextlib
import curses
import enum
import fnmatch
import getpass
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import locale
import os
import queue
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from dataclasses import dataclass
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from typing import Any, NamedTuple
from typing import Any, NoReturn
from typing import NamedTuple, TypeVar


# ========== nomnom/bundler/types.py ==========
# Small shared types for the bundler.

class Destination(enum.IntEnum):
    FILE = 0
    CLIPBOARD = 1
    STDOUT = 2
    SEND = 3


# ========== nomnom/clipboard.py ==========
# Copy text to the system clipboard.

# ---------- clipboard ----------


def detect_clipboard_cmd() -> list[str] | None:
    if shutil.which("pbcopy"):
        return ["pbcopy"]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"]
    if shutil.which("wl-copy"):
        return ["wl-copy"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"]
    return None


def copy_to_clipboard(text: str) -> bool:
    cmd = detect_clipboard_cmd()
    if not cmd:
        return False
    try:
        subprocess.run(cmd, input=text, text=True, check=True)
        return True
    except (subprocess.SubprocessError, OSError):
        return False


# ========== nomnom/ed25519.py ==========
# HKDF (RFC 5869) and Ed25519 (RFC 8032) in pure Python.

# ----- HKDF (RFC 5869) -----


def _hkdf(*, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256: Extract-then-Expand. Returns `length` bytes (<=255*32)."""
    if length > 255 * 32:
        raise ValueError("hkdf: length too large")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


# ----- Ed25519 (RFC 8032 reference, pure Python) -----
#
# A minimal Ed25519 implementation for sender authentication on feed posts.
# Sign / verify take ~50ms each on CPython. The interface (sign / verify
# / pub-from-seed) is a strict subset of PyNaCl's signing module so the
# logic is easy to spot-check against the spec.
#
# UNAUDITED, and deliberately so: nomnom is a single-file, stdlib-only CLI, so we
# don't pull in libsodium/PyNaCl. This is the *reference* that generates the
# interop test vectors the browser client (which uses the audited @noble/curves)
# is checked against — so the cross-impl agreement tests, including the
# adversarial verify vectors (tests/test_crypto.py::TestEd25519AdversarialVectors
# and nomnom-web's feeds.vectors.test.ts), are the safety net that this and the
# audited library can't diverge unnoticed. `ed25519_verify` uses the strict
# cofactorless equation [S]B == R + [k]A with canonical-S enforcement (s < L);
# that is a deliberate choice and must keep matching @noble/curves.

_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)

# Extended Edwards point: (X, Y, Z, T). Affine = (X/Z, Y/Z); T = XY/Z.
_EdPoint = tuple[int, int, int, int]


def _ed_h(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


# Generator B = (Bx, By) on curve -x^2 + y^2 = 1 + d x^2 y^2 (Edwards).
_ED_BY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
if _ED_BX is None:
    raise RuntimeError("ed25519: failed to recover base point x")
_ED_B = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, _ED_BX * _ED_BY % _ED_P)


def _ed_point_add(P: _EdPoint, Q: _EdPoint) -> _EdPoint:
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _ED_P
    b = (y1 + x1) * (y2 + x2) % _ED_P
    c = 2 * t1 * t2 * _ED_D % _ED_P
    d = 2 * z1 * z2 % _ED_P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)


def _ed_scalar_mult(P: _EdPoint, n: int) -> _EdPoint:
    Q: _EdPoint = (0, 1, 1, 0)  # identity
    while n > 0:
        if n & 1:
            Q = _ed_point_add(Q, P)
        P = _ed_point_add(P, P)
        n >>= 1
    return Q


def _ed_point_encode(P: _EdPoint) -> bytes:
    x, y, z, _ = P
    zi = pow(z, _ED_P - 2, _ED_P)
    x = x * zi % _ED_P
    y = y * zi % _ED_P
    return ((y & ((1 << 255) - 1)) | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_point_decode(s: bytes) -> _EdPoint | None:
    if len(s) != 32:
        return None
    raw = int.from_bytes(s, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _ED_P)


def _ed_clamp(seed_hash: bytes) -> int:
    a = bytearray(seed_hash[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_pub_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte Ed25519 seed."""
    if len(seed) != 32:
        raise ValueError("ed25519: seed must be 32 bytes")
    h = _ed_h(seed)
    a = _ed_clamp(h)
    return _ed_point_encode(_ed_scalar_mult(_ED_B, a))


def ed25519_keypair() -> tuple[bytes, bytes]:
    """Return (seed, pub) where seed is 32 random bytes, pub is 32 bytes."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_pub_from_seed(seed)


def ed25519_sign(msg: bytes, seed: bytes) -> bytes:
    """Sign `msg` under the 32-byte Ed25519 seed. Returns 64 bytes."""
    if len(seed) != 32:
        raise ValueError("ed25519: seed must be 32 bytes")
    h = _ed_h(seed)
    a = _ed_clamp(h)
    prefix = h[32:64]
    pub = _ed_point_encode(_ed_scalar_mult(_ED_B, a))
    r = int.from_bytes(_ed_h(prefix + msg), "little") % _ED_L
    R = _ed_scalar_mult(_ED_B, r)
    R_enc = _ed_point_encode(R)
    k = int.from_bytes(_ed_h(R_enc + pub + msg), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return R_enc + s.to_bytes(32, "little")


def ed25519_verify(msg: bytes, sig: bytes, pub: bytes) -> bool:
    """Verify a 64-byte signature on `msg` under a 32-byte pubkey."""
    if len(sig) != 64 or len(pub) != 32:
        return False
    R = _ed_point_decode(sig[:32])
    A = _ed_point_decode(pub)
    if R is None or A is None:
        return False
    s = int.from_bytes(sig[32:64], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(_ed_h(sig[:32] + pub + msg), "little") % _ED_L
    sB = _ed_scalar_mult(_ED_B, s)
    kA = _ed_scalar_mult(A, k)
    rhs = _ed_point_add(R, kA)
    return _ed_point_encode(sB) == _ed_point_encode(rhs)


# ========== nomnom/errors.py ==========
# Exception types shared across nomnom.

class NomnomError(Exception):
    """Raised when something cannot be done. Carries a user-readable message.

    The CLI dispatcher prints it and exits with `exit_code`; the TUI shows it
    on the status line."""

    exit_code = 1


class NomnomNotJoined(NomnomError):
    """This device has no channel yet: run `nomnom init` or `nomnom join`."""

    exit_code = 3


class NomnomAuthError(NomnomError):
    """The relay does not recognise this channel (wrong password, or the
    channel no longer exists). Retrying cannot help, and every retry counts
    against this network's address in the relay's guess throttle, so loops
    must stop on it rather than back off and try again."""

    exit_code = 4


class NomnomRateLimited(NomnomError):
    """The relay is throttling this network's address after too many failed
    channel lookups. `retry_after` is how many seconds it asked us to wait."""

    exit_code = 5

    def __init__(self, message: str, retry_after: int = 0) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class NomnomTransportError(NomnomError):
    """The relay could not be reached, or answered with a fault that may pass
    (a network error, a 502/503). The request might succeed later, so sync
    leaves its cursor where it is instead of skipping the post."""

    exit_code = 6


class NomnomQuotaError(NomnomError):
    """The channel is at the relay's storage limit."""

    exit_code = 7


# ========== nomnom/extensions.py ==========
# File-type tables the bundler scans with; `nomnom register` edits the marked block.

JUNK_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env",
    "__pycache__", "dist", "build", ".next", ".turbo",
    "target", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".idea", ".vscode", ".cache", ".gradle",
}
BINARY_SNIFF_BYTES = 8192
APPROX_BYTES_PER_TOKEN = 4

# --- nomnom:extensions (auto-managed; edit with `nomnom register`) ---
TEXT_EXTENSIONS = {
    '.bash',
    '.bazel',
    '.bib',
    '.bzl',
    '.c',
    '.cc',
    '.cfg',
    '.cjs',
    '.clj',
    '.cljs',
    '.conf',
    '.cpp',
    '.csv',
    '.css',
    '.dart',
    '.env',
    '.erl',
    '.ex',
    '.exs',
    '.fish',
    '.go',
    '.gql',
    '.graphql',
    '.h',
    '.hcl',
    '.hh',
    '.hpp',
    '.htm',
    '.html',
    '.ini',
    '.java',
    '.jl',
    '.js',
    '.json',
    '.jsonc',
    '.jsx',
    '.kt',
    '.kts',
    '.less',
    '.lock',
    '.lua',
    '.m',
    '.markdown',
    '.md',
    '.mjs',
    '.mm',
    '.nix',
    '.php',
    '.pl',
    '.proto',
    '.py',
    '.pyi',
    '.r',
    '.rb',
    '.rs',
    '.rst',
    '.sass',
    '.scala',
    '.scss',
    '.sh',
    '.sql',
    '.svelte',
    '.svg',
    '.swift',
    '.tex',
    '.tf',
    '.tfvars',
    '.toml',
    '.ts',
    '.tsv',
    '.tsx',
    '.txt',
    '.vue',
    '.xml',
    '.yaml',
    '.yml',
    '.zsh',
}

BINARY_EXTENSIONS = {
    '.7z',
    '.a',
    '.avi',
    '.avif',
    '.bin',
    '.bmp',
    '.bz2',
    '.class',
    '.dat',
    '.db',
    '.dll',
    '.dylib',
    '.ear',
    '.egg',
    '.eot',
    '.exe',
    '.flac',
    '.gem',
    '.gif',
    '.gz',
    '.ico',
    '.jar',
    '.jpeg',
    '.jpg',
    '.mov',
    '.mp3',
    '.mp4',
    '.npy',
    '.npz',
    '.o',
    '.ogg',
    '.otf',
    '.pdf',
    '.pkl',
    '.png',
    '.pyc',
    '.pyo',
    '.rar',
    '.so',
    '.sqlite',
    '.sqlite3',
    '.tar',
    '.tiff',
    '.ttf',
    '.war',
    '.wav',
    '.webm',
    '.webp',
    '.whl',
    '.woff',
    '.woff2',
    '.xz',
    '.zip',
}

KNOWN_TEXT_NAMES = {
    'AUTHORS',
    'CHANGELOG',
    'Dockerfile',
    'Gemfile',
    'LICENSE',
    'Makefile',
    'NOTICE',
    'Procfile',
    'README',
    'Rakefile',
}

SECRET_PATTERNS = [
    '.env',
    '.env.*',
    '*.pem',
    '*.key',
    '*.pfx',
    '*.p12',
    'id_rsa*',
    'id_dsa*',
    'id_ecdsa*',
    'id_ed25519*',
    '.netrc',
    '.npmrc',
    '.pypirc',
    'secrets.yaml',
    'secrets.yml',
    'secrets.json',
    'credentials',
    'credentials.json',
]
# --- end nomnom:extensions ---

# Binary types nomnom can round-trip through a bundle. They stay listed in
# BINARY_EXTENSIONS (previews still say "binary") but scan_repo keeps them;
# render_output embeds them base64-encoded and parse_bundle decodes them on
# rebuild. Must live OUTSIDE the marker block — `register` rewrites only the
# four KINDS sets and would drop anything else placed inside it.
EMBEDDABLE_EXTENSIONS = {'.zip'}

# The file that holds the marker block above: this module in a package
# install, the whole of nomnom.py in the single-file build.
SELF_PATH = Path(__file__).resolve()


def _extension_table(name: str):
    """The live table called `name` (e.g. "TEXT_EXTENSIONS")."""
    return globals()[name]


# ========== nomnom/tui/state.py ==========
# Whether the curses TUI currently owns the terminal.

_TUI_ACTIVE = False


def _in_tui() -> bool:
    """True while the curses TUI (the picker loop or a Screen) owns the terminal.

    Helpers that would otherwise call `input()` or write raw stderr can
    branch on this to avoid corrupting the curses display.
    """
    return _TUI_ACTIVE


def _set_tui_active(active: bool) -> None:
    global _TUI_ACTIVE
    _TUI_ACTIVE = active


# ========== nomnom/tui/widgets.py ==========
# Shared curses widgets: wrapping, text input, modals.

# ---------- picker ----------


def _setup_theme() -> dict[str, int]:
    """Build a curses-attribute theme dict, respecting NO_COLOR."""
    plain = {
        "dir": 0,
        "file": 0,
        "checked": curses.A_BOLD,
        "dim": curses.A_DIM,
        "filter": curses.A_BOLD,
        "cursor": curses.A_REVERSE,
    }
    if os.environ.get("NO_COLOR") is not None:
        return plain
    try:
        if not curses.has_colors():
            return plain
        curses.start_color()
    except curses.error:
        return plain
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    try:
        curses.init_pair(1, curses.COLOR_CYAN, bg)
        curses.init_pair(2, curses.COLOR_GREEN, bg)
        curses.init_pair(3, curses.COLOR_YELLOW, bg)
    except curses.error:
        return plain
    return {
        "dir": curses.color_pair(1),
        "file": 0,
        "checked": curses.color_pair(2) | curses.A_BOLD,
        "dim": curses.A_DIM,
        "filter": curses.color_pair(3) | curses.A_BOLD,
        "cursor": curses.A_REVERSE,
    }


def _apply_filter_key(ch: int, filter_active: bool, filter_buf: str) -> tuple[bool, str]:
    """Update (filter_active, filter_buf) for a key pressed while filter input is open."""
    if ch in (10, 13):
        return False, filter_buf
    if ch == 27:
        return False, ""
    if ch in (curses.KEY_BACKSPACE, 127, 8):
        return filter_active, filter_buf[:-1]
    if 32 <= ch < 127:
        return filter_active, filter_buf + chr(ch)
    return filter_active, filter_buf


def _clip(s: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width <= 1:
        return s[:width]
    return s[: width - 1] + "…"


def _utf8_key(pending: bytes, ch: int) -> tuple[bytes, str]:
    """Feed one byte-sized getch() value into a UTF-8 decoder.

    curses hands over a non-ASCII character one byte at a time. Returns
    (bytes still waiting for the rest of their character, text completed by
    this byte). Bytes that cannot be part of UTF-8 are dropped."""
    data = pending + bytes([ch])
    try:
        return b"", data.decode("utf-8")
    except UnicodeDecodeError as e:
        # "unexpected end of data" at the tail means: wait for more bytes.
        if e.end == len(data) and len(data) < 4 and e.reason == "unexpected end of data":
            return data, ""
        return b"", ""


def _wrap(text: str, width: int) -> list[str]:
    """Simple word-wrap; preserves paragraph order, drops nothing."""
    if width <= 0:
        return [text]
    out: list[str] = []
    for para in text.split("\n"):
        line = ""
        for word in para.split():
            cand = (line + " " + word).strip()
            if len(cand) <= width:
                line = cand
            else:
                if line:
                    out.append(line)
                line = word
        out.append(line)
    return out


class TextBuffer:
    """Text being typed, with a cursor: what every input on a TUI screen uses.

    `key` applies one `getch()` value and says whether it used it, so a screen
    can offer its own keys (publish, cancel) for the rest. Editing keys:
    arrows, home / end (ctrl-a for home), backspace, delete, ctrl-w (word
    back), ctrl-u (to line start), ctrl-k (to line end). In a multiline
    buffer, enter adds a line and up / down move between lines."""

    def __init__(self, text: str = "", *, multiline: bool = False) -> None:
        self.text = text
        self.pos = len(text)
        self.multiline = multiline
        self._pending = b""

    def set(self, text: str) -> None:
        self.text, self.pos, self._pending = text, len(text), b""

    def insert(self, text: str) -> None:
        self.text = self.text[: self.pos] + text + self.text[self.pos :]
        self.pos += len(text)

    def _line_start(self, pos: int | None = None) -> int:
        return self.text.rfind("\n", 0, self.pos if pos is None else pos) + 1

    def _line_end(self, pos: int | None = None) -> int:
        end = self.text.find("\n", self.pos if pos is None else pos)
        return len(self.text) if end < 0 else end

    def _delete(self, start: int, end: int) -> None:
        self.text = self.text[:start] + self.text[end:]
        self.pos = start

    def _vertical(self, down: bool) -> None:
        col = self.pos - self._line_start()
        if down:
            end = self._line_end()
            if end == len(self.text):
                self.pos = end
                return
            start = end + 1
        else:
            here = self._line_start()
            if here == 0:
                self.pos = 0
                return
            start = self._line_start(here - 1)
        self.pos = min(start + col, self._line_end(start))

    def key(self, ch: int) -> bool:
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            if self.pos:
                self._delete(self.pos - 1, self.pos)
        elif ch == curses.KEY_DC:
            if self.pos < len(self.text):
                self._delete(self.pos, self.pos + 1)
        elif ch in (curses.KEY_LEFT, 2):
            self.pos = max(0, self.pos - 1)
        elif ch in (curses.KEY_RIGHT, 6):
            self.pos = min(len(self.text), self.pos + 1)
        elif ch in (curses.KEY_HOME, 1):
            self.pos = self._line_start()
        elif ch == curses.KEY_END:
            self.pos = self._line_end()
        elif ch == 11:  # ctrl-k
            self._delete(self.pos, self._line_end())
        elif ch == 21:  # ctrl-u
            self._delete(self._line_start(), self.pos)
        elif ch == 23:  # ctrl-w
            start = self.pos
            while start > 0 and self.text[start - 1].isspace():
                start -= 1
            while start > 0 and not self.text[start - 1].isspace():
                start -= 1
            self._delete(start, self.pos)
        elif self.multiline and ch in (10, 13):
            self.insert("\n")
        elif self.multiline and ch == 9:
            self.insert("  ")
        elif self.multiline and ch == curses.KEY_UP:
            self._vertical(False)
        elif self.multiline and ch == curses.KEY_DOWN:
            self._vertical(True)
        elif 32 <= ch < 127:
            self.insert(chr(ch))
        elif 128 <= ch < 256:
            self._pending, text = _utf8_key(self._pending, ch)
            if text:
                self.insert(text)
        else:
            return False
        return True

    def layout(self, width: int) -> tuple[list[str], int, int]:
        """The text broken into rows of at most `width` characters, and the
        cursor's (row, column) among them. Long lines break at the column, not
        at a word, so the cursor always maps to exactly one cell."""
        width = max(1, width)
        rows: list[str] = []
        cur = (0, 0)
        offset = 0
        for line in self.text.split("\n"):
            chunks = [line[i : i + width] for i in range(0, len(line), width)] or [""]
            if line and len(line) % width == 0:
                chunks.append("")  # room for a cursor after a full row
            for n, chunk in enumerate(chunks):
                start = offset + n * width
                last = n == len(chunks) - 1
                if start <= self.pos <= start + len(chunk) and (last or self.pos < start + width):
                    cur = (len(rows), self.pos - start)
                rows.append(chunk)
            offset += len(line) + 1
        return rows, cur[0], cur[1]


def _fit_footer(parts: list[str], width: int, sep: str = "  ") -> str:
    """As many key hints as fit in `width`, in order. Put the ones that matter
    most first; the rest are in the `?` help."""
    out = ""
    for part in parts:
        cand = part if not out else out + sep + part
        if len(cand) > width:
            break
        out = cand
    return out


def _text_input_field(
    stdscr,
    y: int,
    x: int,
    label: str,
    buf: str,
    theme,
    width: int,
    *,
    active: bool = False,
    read_only: bool = False,
) -> None:  # pragma: no cover - curses I/O
    """Render `label` on row `y` and the value on row `y+1` at column `x`.

    Used by every screen that takes a free-text field (path, PR number,
    extension value). The caller owns the input state; this helper only
    draws. Clips long buffers to `width` (use the screen's available
    columns).

    `active=True` highlights the label so the focused row stands out.
    `read_only=True` drops the leading `> ` prompt — use for status/toggle
    rows (destination, diff toggle) that the user interacts with via a
    dedicated key, not by typing."""
    try:
        label_attr = theme["cursor"] if active else theme["dim"]
        stdscr.addstr(y, x, label, label_attr)
        line = buf if read_only else "> " + buf
        stdscr.addstr(y + 1, x, line[:width], 0)
    except curses.error:
        pass


def _confirm_modal(
    stdscr,
    title: str,
    lines: list[str],
    default: bool = False,
) -> bool:  # pragma: no cover - curses I/O
    """Centered modal with a y/N (or Y/n) gate. Blocks on getch.

    Returns True for `y`/`Y`, False for `n`/`N`/Esc, and `default` on
    Enter. Useful for destructive confirmations from inside a Screen."""
    prompt = " [Y/n] " if default else " [y/N] "
    body = [title.center(50, "─"), *lines, "─" * 50, prompt]
    _draw_overlay(stdscr, body)
    return _modal_yn(stdscr, default=default)


def _draw_overlay(
    stdscr,
    body: list[str],
    min_w: int = 50,
) -> None:  # pragma: no cover - curses I/O
    h, w = stdscr.getmaxyx()
    box_w = min(max(1, w - 2), max(max(len(r) for r in body) + 4, min_w))
    box_h = min(max(1, h - 2), len(body) + 2)
    y0 = max(0, (h - box_h) // 2)
    x0 = max(0, (w - box_w) // 2)
    for i in range(box_h):
        try:
            stdscr.addstr(y0 + i, x0, " " * box_w, curses.A_REVERSE)
        except curses.error:
            pass
    for i, line in enumerate(body[: box_h - 1]):
        try:
            stdscr.addstr(
                y0 + 1 + i,
                x0 + 2,
                line[: max(0, box_w - 4)],
                curses.A_REVERSE,
            )
        except curses.error:
            pass
    stdscr.refresh()


def _modal_wait_key(stdscr) -> int:  # pragma: no cover - curses I/O
    """Block (forcing timeout(-1)) until a real keypress and return it.

    The caller may have set a non-blocking timeout for a progress poll; force
    blocking so a modal doesn't dismiss itself before it can be read."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        ch = stdscr.getch()
        if ch != -1:
            return ch


def _modal_yn(stdscr, default: bool) -> bool:  # pragma: no cover - curses I/O
    """Block on a y/N gate: y/Y->True, n/N/q/Esc/Ctrl-C->False, Enter->default."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        ch = stdscr.getch()
        if ch in (ord("y"), ord("Y")):
            return True
        if ch in (ord("n"), ord("N"), ord("q"), 27, 3):
            return False
        if ch in (10, 13):
            return default


# ========== nomnom/version.py ==========
# The one place the version is written.

__version__ = "2.0.0"


# ========== nomnom/bundler/gitignore.py ==========
# .gitignore parsing and matching.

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


# ========== nomnom/bundler/output.py ==========
# Render a bundle, pick its output path, and parse one back.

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


# ========== nomnom/bundler/register.py ==========
# `nomnom register` / `unregister`: edit the extension tables in place.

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


# ========== nomnom/store.py ==========
# Local state: device identity, known devices and the channel config.

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]


# ----- identity + known-peer (pin) store -----


def _resolve_nomnom_dir() -> Path:
    """The config dir path, without creating it (`nomnom reset` needs to tell
    "nothing to reset" from an empty dir)."""
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "nomnom"


def _nomnom_config_dir() -> Path:
    """The config dir, created on first use."""
    d = _resolve_nomnom_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        # It holds the signing key and the channel keys: owner only, even if
        # an older version or a loose umask created it wider.
        if d.stat().st_mode & 0o077:
            d.chmod(0o700)
    except OSError:
        pass
    return d


def _warn(message: str) -> None:
    """A warning on stderr, unless curses owns the terminal."""
    if not _in_tui():
        sys.stderr.write(f"warning: {message}\n")


@contextlib.contextmanager
def _config_lock() -> Iterator[None]:
    """Hold the config dir's lock while reading, changing and writing a file
    in it, so two nomnom processes (a `feed --watch` and a `post`, say) cannot
    overwrite each other's change. A no-op where `fcntl` does not exist."""
    if fcntl is None:
        yield
        return
    with open(_nomnom_config_dir() / ".lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _load_json_file(path: Path) -> object | None:
    """Parse a config file. A missing file is None. A file that is there but
    is not JSON is moved aside (never deleted, never silently replaced) and
    reported, then treated as missing."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as e:
        _warn(f"cannot read {path}: {e}")
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        aside = path.with_name(f"{path.name}.corrupt-{int(time.time())}")
        try:
            os.replace(path, aside)
            _warn(f"{path.name} was not readable. kept it as {aside}.")
        except OSError as e:
            _warn(f"{path.name} is not readable ({e}).")
        return None


def _member_id_for(ident: dict) -> str:
    """This device's id on a channel's roster. It comes from the device's
    public key, so joining again (after a reset of the channel config, or
    after the channel is re-created) replaces the device's card instead of
    leaving a stale second one."""
    return hashlib.sha256(bytes.fromhex(ident["sig_pub"])).hexdigest()[:32]


def _set_device_name(name: str) -> dict:
    """Store a new display name for this device and return the identity."""
    name = " ".join(name.split())
    if not name or len(name.encode("utf-8")) > 64:
        raise NomnomError("a device name is 1 to 64 bytes.")
    ident = _load_identity()
    ident["name"] = name
    _atomic_write_text(_nomnom_config_dir() / "identity.json", json.dumps(ident))
    return ident


def _load_identity() -> dict:
    """Return this machine's identity, creating/upgrading it on first use.

    Identity holds:
      - device_id, name
      - sig_priv / sig_pub: Ed25519 seed + public key (hex), used to sign
        outgoing feed posts so receivers can verify a post under the URL-token
        crypto came from this machine and not from another URL holder.
    """
    path = _nomnom_config_dir() / "identity.json"
    loaded = _load_json_file(path)
    ident: dict = loaded if isinstance(loaded, dict) else {}
    changed = False
    if not ident.get("device_id"):
        ident["device_id"] = secrets.token_hex(8)
        changed = True
    if not ident.get("name"):
        ident["name"] = socket.gethostname() or "nomnom"
        changed = True
    if not ident.get("sig_priv") or not ident.get("sig_pub"):
        seed, pub = ed25519_keypair()
        ident["sig_priv"] = seed.hex()
        ident["sig_pub"] = pub.hex()
        changed = True
    if changed:
        try:
            _atomic_write_text(path, json.dumps(ident))
        except OSError as e:
            # A fresh signing key that never reaches disk means peers will see
            # a new identity next run — warn rather than
            # fail silently. (TUI redirects stderr, so this only shows in CLI.)
            sys.stderr.write(f"warning: could not persist identity: {e}\n")
    return ident


_KNOWN_PEERS_SCHEMA = 2


def _known_peers_path() -> Path:
    return _nomnom_config_dir() / "known_peers.json"


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write `content` to `path` atomically.

    Uses `tempfile.mkstemp` so concurrent writers each get a unique tmpfile
    (a fixed `*.tmp` name lets two processes race on unlink/open and clobber
    each other's update). The tmpfile is created in the destination dir so
    `os.replace` is a same-filesystem rename. `os.fchmod` enforces `mode`
    immediately; the umask window is closed before any content lands.
    """
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            # Flush to disk before the rename so a crash can't leave a
            # truncated identity/peer-pin store (the whole point of the helper
            # is durability, not just atomicity of the name swap).
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def _save_known_peers(peers: dict) -> None:
    """Write the peer dict wrapped with the current schema version."""
    body = {"version": _KNOWN_PEERS_SCHEMA, "peers": peers}
    _atomic_write_text(_known_peers_path(), json.dumps(body, indent=2))


def _migrate_known_peers_v2(legacy: dict) -> dict:
    """Wrap a v1 flat-dict pin store in the v2 envelope.

    Pre-feed-v2 the pin store was a flat {device_id: record} dict; the v2
    wrapper adds a `version` envelope. Records are preserved verbatim so a
    feeds-v2 client still recognizes identities pinned by older releases.
    """
    peers = {pid: rec for pid, rec in legacy.items() if isinstance(rec, dict)}
    try:
        _save_known_peers(peers)
    except OSError:
        pass
    if not _in_tui():
        sys.stderr.write(
            f"nomnom: migrated {len(peers)} pinned peer(s) to schema v2.\n",
        )
    return peers


def _load_known_peers() -> dict:
    try:
        data = json.loads(_known_peers_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("version") == _KNOWN_PEERS_SCHEMA and isinstance(data.get("peers"), dict):
        return data["peers"]
    # v1: flat {device_id: record} dict. Rewrap, don't wipe.
    return _migrate_known_peers_v2(data)


def _peer_matches(pid: str, rec: object, needle: str) -> bool:
    """True if non-empty `needle` matches a peer's device id, name, or nickname."""
    if not needle:
        return False
    if needle == pid:
        return True
    if not isinstance(rec, dict):
        return False
    return needle in (rec.get("name", ""), rec.get("nickname", ""))


def _forget_peer(needle: str) -> list:
    """Drop pins matching `needle` (a device id, name, or nickname). Returns dropped names."""
    peers = _load_known_peers()
    dropped = []
    for dev_id in list(peers.keys()):
        rec = peers[dev_id]
        if _peer_matches(dev_id, rec, needle):
            name = rec.get("name", "") if isinstance(rec, dict) else ""
            nickname = rec.get("nickname", "") if isinstance(rec, dict) else ""
            dropped.append(nickname or name or dev_id)
            del peers[dev_id]
    if dropped:
        _save_known_peers(peers)
    return dropped


def _resolve_peer(needle: str) -> list:
    """Find pinned peers matching `needle`. Returns list of (device_id, record).

    Matches against device_id, name, and nickname. Returns [] if no match,
    [(pid, rec)] if exactly one, or all matches when ambiguous.
    """
    matches = []
    for pid, rec in _load_known_peers().items():
        if not isinstance(rec, dict):
            continue
        if _peer_matches(pid, rec, needle):
            matches.append((pid, rec))
    return matches


def _set_peer_nickname(needle: str, nickname: str | None) -> tuple[str, str] | None:
    """Set or clear nickname. Returns (device_id, new_nickname) or None if no match."""
    peers = _load_known_peers()
    target = None
    for pid, rec in peers.items():
        if not isinstance(rec, dict):
            continue
        if _peer_matches(pid, rec, needle):
            target = pid
            break
    if target is None:
        return None
    rec = peers[target]
    if not isinstance(rec, dict):
        return None
    if nickname:
        rec["nickname"] = nickname
    else:
        rec.pop("nickname", None)
    peers[target] = rec
    _save_known_peers(peers)
    return target, nickname or ""


# ---------- fingerprint helper ----------


def _ik_fingerprint(ik_hex: str) -> str:
    """Short, readable fingerprint of an identity public key for display."""
    try:
        # `format(pub, "x")` drops a leading zero nibble, so the hex can be
        # odd-length; pad before decoding (bytes.fromhex rejects odd lengths).
        raw = bytes.fromhex(ik_hex if len(ik_hex) % 2 == 0 else "0" + ik_hex)
    except (ValueError, TypeError):
        return "?"  # display-only sentinel; never compared against a real fingerprint
    d = hashlib.sha256(raw).hexdigest()[:16]
    return ":".join(d[i : i + 4] for i in range(0, 16, 4))


# ----- device pins (keyed by Ed25519 sig_pub) -----
#
# Posts are signed by the sending device's Ed25519 identity key. A channel is
# one person's own devices, all of which hold the channel password, so a newly
# seen device is pinned silently: there is no trust prompt. The pin is a record
# of which identities this device has seen (`nomnom peers`), and the roster
# cache is what a post's signing key is checked against. The synthetic peer id
# is `feed-<sig_pub16>` so these don't collide with any legacy DH pins on disk.


def _feed_peer_id(sig_pub_hex: str) -> str:
    return f"feed-{sig_pub_hex[:16]}"


def _find_pinned_sig(sig_pub_hex: str) -> tuple[str, dict] | None:
    """Return (peer_id, record) for an existing global pin on this sig_pub."""
    if not sig_pub_hex:
        return None
    for pid, rec in _load_known_peers().items():
        if isinstance(rec, dict) and rec.get("sig_pub") == sig_pub_hex:
            return pid, rec
    return None


def _save_feed_pin(sig_pub_hex: str, name: str) -> None:
    """Pin (or refresh) a feed member's Ed25519 identity globally."""
    peers = _load_known_peers()
    existing = _find_pinned_sig(sig_pub_hex)
    if existing is not None:
        pid, rec = existing
        rec["name"] = name
        peers[pid] = rec
    else:
        pid = _feed_peer_id(sig_pub_hex)
        peers[pid] = {
            "name": name,
            "sig_pub": sig_pub_hex,
            "first_seen": int(time.time()),
        }
    _save_known_peers(peers)


def _pin_feed_member(card: dict) -> bool:
    """Pin a channel member's identity if it is new. True iff the card carries
    an identity at all. The card looks like {member_id, identity_pubkey, name}.
    """
    sig_pub = card.get("identity_pubkey")
    name = card.get("name") or "(no name)"
    if not isinstance(sig_pub, str) or not sig_pub:
        return False
    if _find_pinned_sig(sig_pub) is None:
        _save_feed_pin(sig_pub, name)
    return True


# ---------- feeds.json local store ----------
#
# Local persistence of joined feeds. One small file at ~/.config/nomnom/feeds.json
# holds the one channel this device is on: the relay it lives on, the keys
# derived from the channel password (never the password itself), the member id
# this device uses inside it, a roster cache, and the highest post seq
# processed so far (for resume).
#
# Schema:
#   {
#     "version": 3,
#     "default": "<nickname>" | null,
#     "feeds": [Feed.to_dict(), ...]
#   }
#
# Version 2 switched the cursor from a unix timestamp (`last_post_ts`) to the
# relay's monotonic `seq` (`last_seq`) and dropped `expires_at`. A v1 file is
# ignored on load (read as "no channel"): its feed no longer exists on the
# rewritten relay, and "run `nomnom init` / `nomnom join`" is the right prompt.
#
# Version 3 replaced the URL-token credential (`feed_token`, `url`) with keys
# derived from a channel password (`relay_url`, `auth_key`, `feed_key`). A v2
# file is ignored the same way: its channel cannot be reached any more.
#
# Version 4 came with relay protocol 3, which does not carry channels over. A
# v3 file is ignored so every device joins the re-created channel afresh and
# its card is on the new roster. The sync cursor moved to the post cache
# (`cache.db`), which is the only place it lives now.

_FEEDS_CONFIG_SCHEMA = 4

# nomnom has exactly one "channel": a single feed shared across all of a user's
# own devices. It's stored as the lone entry in feeds.json under this fixed
# name. The relay keeps it, and every post in it, until they are deleted.
_CHANNEL_NAME = "channel"


@dataclass
class Feed:
    """The channel this device is on.

    `auth_key` and `feed_key` are hex. They are what the channel password
    derives to (see `_derive_channel`); the password itself is never stored.
    `relay_url` is kept whole (scheme and port included) so a local dev relay
    works, and `allow_private` records the user's opt-in to a private address
    so a joined device does not need relay.json to keep talking to it.
    """

    name: str
    feed_id: str
    relay_url: str
    auth_key: str
    feed_key: str
    joined_at: int
    member_id: str
    members_cache: list[dict] = field(default_factory=list)
    allow_private: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> Feed:
        if not isinstance(d, dict):
            raise ValueError("feed entry is not a JSON object")
        try:
            feed = cls(
                name=str(d["name"]),
                feed_id=str(d["feed_id"]),
                relay_url=str(d["relay_url"]),
                auth_key=str(d["auth_key"]),
                feed_key=str(d["feed_key"]),
                joined_at=int(d["joined_at"]),
                member_id=str(d["member_id"]),
                members_cache=list(d.get("members_cache", [])),
                allow_private=d.get("allow_private") is True,
            )
            for key in (feed.auth_key, feed.feed_key):
                if len(bytes.fromhex(key)) != 32:
                    raise ValueError("key is not 32 bytes of hex")
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"feed entry missing/invalid field: {e}") from e
        return feed


def _feed_ctx(feed: Feed) -> tuple[dict, bytes, bytes]:
    """(relay, auth_key, feed_key) for talking to `feed`'s channel.

    `relay` is the dict the HTTP helpers take. The two keys do different jobs
    and must not be swapped: `auth_key` signs requests to the relay, `feed_key`
    seals and opens posts."""
    relay: dict = {"url": feed.relay_url}
    if feed.allow_private:
        relay["allow_private"] = True
    return relay, bytes.fromhex(feed.auth_key), bytes.fromhex(feed.feed_key)


def _feeds_config_path() -> Path:
    return _nomnom_config_dir() / "feeds.json"


def _empty_feeds_config() -> dict:
    return {"version": _FEEDS_CONFIG_SCHEMA, "default": None, "feeds": []}


def _load_feeds_config() -> dict:
    """Return the current feeds config; empty config on missing/malformed file."""
    path = _feeds_config_path()
    data = _load_json_file(path)
    if not isinstance(data, dict):
        return _empty_feeds_config()
    if data.get("version") != _FEEDS_CONFIG_SCHEMA:
        return _empty_feeds_config()
    raw = data.get("feeds")
    raw_feeds = raw if isinstance(raw, list) else []
    feeds: list[Feed] = []
    for entry in raw_feeds:
        try:
            feeds.append(Feed.from_dict(entry))
        except ValueError:
            continue
    default = data.get("default")
    if not isinstance(default, str):
        default = None
    # Default must point at an existing feed; otherwise drop it.
    if default is not None and not any(f.name == default for f in feeds):
        default = None
    return {
        "version": _FEEDS_CONFIG_SCHEMA,
        "default": default,
        "feeds": feeds,
    }


def _save_feeds_config(config: dict) -> None:
    """Write the feeds config atomically. Accepts the shape returned by _load."""
    feeds = config.get("feeds") or []
    body = {
        "version": _FEEDS_CONFIG_SCHEMA,
        "default": config.get("default"),
        "feeds": [f.to_dict() if isinstance(f, Feed) else f for f in feeds],
    }
    _atomic_write_text(_feeds_config_path(), json.dumps(body, indent=2))


def _find_feed(config: dict, nickname: str) -> Feed | None:
    """Return the Feed with the given nickname, or None."""
    for f in config.get("feeds") or []:
        if isinstance(f, Feed) and f.name == nickname:
            return f
    return None


def _add_or_replace_feed(config: dict, feed: Feed) -> dict:
    """Insert `feed` into config (replacing any existing entry with the same name).

    If this is the first feed, mark it as the default. Returns the updated
    config dict (mutated in place for convenience).
    """
    feeds = config.get("feeds") or []
    feeds = [f for f in feeds if not (isinstance(f, Feed) and f.name == feed.name)]
    feeds.append(feed)
    config["feeds"] = feeds
    if not config.get("default") and len(feeds) == 1:
        config["default"] = feed.name
    return config


def _persist_members_cache(feed: Feed) -> None:
    """Write feed.members_cache through to the stored copy in feeds.json."""
    with _config_lock():
        cfg = _load_feeds_config()
        existing = _find_feed(cfg, feed.name)
        if existing is not None:
            existing.members_cache = feed.members_cache
            _save_feeds_config(cfg)


# ========== nomnom/tui/screen.py ==========
# The Screen base class every TUI screen implements.

class ScreenAction(enum.Enum):
    CONTINUE = "continue"
    BACK = "back"
    QUIT = "quit"


class Screen:
    """Base class for TUI screens. Subclasses override render/handle_key.

    Returning another Screen instance from handle_key pushes it onto the
    stack. ScreenAction.BACK pops, ScreenAction.QUIT exits the app,
    ScreenAction.CONTINUE redraws."""

    title: str = "nomnom"
    help_lines: list[str] = []
    # Where the terminal cursor belongs after a render, as (row, column), or
    # None to hide it. Set by screens that have a text input open.
    cursor_at: tuple[int, int] | None = None

    @property
    def typing(self) -> bool:
        """True while keys are going into a text input. The driver then sends
        every key to the screen, `?` included, instead of opening help."""
        return False

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        raise NotImplementedError

    def handle_key(self, ch: int, stdscr=None) -> ScreenAction | Screen:  # pragma: no cover
        raise NotImplementedError

    def on_idle(self, stdscr) -> ScreenAction | Screen:  # pragma: no cover
        """Called when getch() times out (the screen set a non-blocking
        timeout). Screens with background work collect its results here; the
        default is a no-op redraw."""
        return ScreenAction.CONTINUE

    def on_resume(self) -> None:
        """Called when a screen this one opened has closed and this one is on
        top again. Override to pick up what the other screen changed."""


class _Jobs:
    """Runs a screen's relay and password work off the curses thread, one job
    at a time, so the screen keeps drawing while the network is slow.

    The real driver sets `threaded` (screens do it in `render`) and calls
    `drain` from `on_idle`; the job's callbacks then run on the curses thread.
    Without `threaded` (tests, which never render) a job runs where it is
    called. `busy` is what the running job is doing, for the status line."""

    _SPINNER = "|/-\\"

    def __init__(self) -> None:
        self.busy = ""
        self.threaded = False
        self._done: queue.Queue = queue.Queue()

    def run(self, doing: str, fn, ok=None, failed=None) -> bool:
        """Start `fn`. `ok(result)` or `failed(message)` is called when it
        ends. Returns False, starting nothing, if a job is still running."""
        if self.busy:
            return False

        def work():
            with contextlib.redirect_stderr(io.StringIO()):
                return fn()

        if not self.threaded:
            try:
                result = work()
            except (NomnomError, OSError) as e:
                if failed is not None:
                    failed(str(e))
                return True
            if ok is not None:
                ok(result)
            return True

        def threaded() -> None:  # pragma: no cover - background thread
            try:
                self._done.put((ok, work()))
            except (NomnomError, OSError) as e:
                self._done.put((failed, str(e)))
            except Exception as e:  # never lose the TUI to a job
                self._done.put((failed, f"unexpected: {e}"))

        self.busy = doing
        threading.Thread(target=threaded, daemon=True).start()
        return True

    def drain(self) -> None:
        """Deliver finished jobs' results. Call on the curses thread."""
        while True:
            try:
                callback, value = self._done.get_nowait()
            except queue.Empty:
                return
            self.busy = ""
            if callback is not None:
                callback(value)

    def status(self, tick: int) -> str:
        return f"{self.busy} {self._SPINNER[tick % len(self._SPINNER)]}" if self.busy else ""


# ========== nomnom/bundler/rebuild.py ==========
# `nomnom rebuild`: write a bundle back out as files.

def cmd_rebuild(bundle_path: str | None, name: str | None) -> int:
    if bundle_path is None:
        text = sys.stdin.read()
        source_label = "<stdin>"
    else:
        p = Path(bundle_path).expanduser()
        if not p.is_file():
            print(f"error: not a file: {p}", file=sys.stderr)
            return 1
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"error: cannot read {p}: {e}", file=sys.stderr)
            return 1
        source_label = str(p)

    try:
        repo_name, files = parse_bundle(text)
    except ValueError as e:
        print(f"error: {e} (from {source_label})", file=sys.stderr)
        return 1

    folder_name = (name or repo_name).strip()
    if not folder_name:
        print("error: empty target folder name", file=sys.stderr)
        return 1
    # Sanitize: collapse path separators so --name foo/bar can't escape cwd.
    if "/" in folder_name or "\\" in folder_name:
        print(
            f"error: --name must not contain path separators: {folder_name!r}",
            file=sys.stderr,
        )
        return 1

    cwd = Path.cwd()
    target = pick_target_dir(cwd, folder_name)
    written, err = _write_bundle_files(target, files)
    if err is not None:
        print(f"error: {err}", file=sys.stderr)
        return 1

    try:
        rel_target: Path | str = target.relative_to(cwd)
    except ValueError:
        rel_target = target
    print(f"rebuilt {written} files in {rel_target}/", file=sys.stderr)
    return 0


# ========== nomnom/bundler/scan.py ==========
# Walk a repo and decide which files are text, binary, secret or junk.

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


# ========== nomnom/crypto.py ==========
# Channel keys, post sealing and signatures.

# ---------- stream cipher ----------
#
# HMAC-SHA256 in counter mode: HMAC is a PRF under its key, so
# HMAC(key, nonce || counter) is a sound keystream. Posts and blobs are
# encrypted with it and authenticated separately (encrypt-then-MAC).


def _stream_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    block_size = 32  # HMAC-SHA256 output
    if len(data) > block_size * (2**32):
        # The block counter is a 32-bit BE value; past 2**32 blocks it would
        # wrap and reuse keystream. Unreachable for real payloads, but guard it.
        raise ValueError("stream_xor: input too large for 32-bit block counter")
    out = bytearray(len(data))
    counter = 0
    for off in range(0, len(data), block_size):
        ks = hmac.new(
            enc_key,
            nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        chunk = data[off : off + block_size]
        # XOR the whole block at once at C speed rather than byte-by-byte; the
        # fixed width preserves leading zero bytes.
        xored = int.from_bytes(chunk, "big") ^ int.from_bytes(ks[: len(chunk)], "big")
        out[off : off + len(chunk)] = xored.to_bytes(len(chunk), "big")
        counter += 1
    return bytes(out)


def _pick_decrypted_path(parent: Path, name: str) -> Path:
    return _unique_path(parent / name, start=1)


# ---------- feed crypto ----------
#
# Feeds v2 transport.
#
# The only credential is the channel password. `_derive_channel` stretches it
# with scrypt and splits the result into three independent values: a public
# feed id (the channel's address on the relay), an auth key (registered with
# the relay at creation; signs every request), and the feed key (never leaves
# the devices; encrypts and authenticates posts). The relay can check requests
# but cannot derive the feed key from anything it holds.
#
# Sender authenticity comes from a separate Ed25519 signature over each post's
# transcript: posts unsigned (or signed by a key that doesn't match the
# claimed member's identity in the roster) are dropped.

_FEED_MAGIC = b"NMNF\x01"  # 4-byte tag + 1-byte format version
_FEED_NONCE_LEN = 12
_FEED_MAC_LEN = 32
_FEED_HEADER_LEN = len(_FEED_MAGIC) + _FEED_NONCE_LEN + _FEED_MAC_LEN
_FEED_ENC_INFO = b"nomnom-feed-enc"
_FEED_MAC_INFO = b"nomnom-feed-mac"
_FEED_SIG_DOMAIN = b"nomnom-feed-sig-v2"
# An attachment travels as its own sealed blob (same keys, its own magic) so a
# post's text can be read without downloading its files.
_BLOB_MAGIC = b"NMNB\x01"
_POST_VERSION = 2
_POST_MAX_ATTACHMENTS = 32
_POST_MAX_NAME_BYTES = 255
_POST_MAX_MIME_BYTES = 127
_POST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# --- channel password -> keys ---
#
# These constants define every channel's address: changing any of them (or the
# normalisation below) moves every channel. The web client mirrors them in
# nomnom-web/src/crypto/channel.ts and the shared fixtures pin both.

_DEFAULT_RELAY_URL = "https://relay.spencerjireh.com"
_CHANNEL_SALT_PREFIX = b"nomnom-channel-v1|"
_CHANNEL_SCRYPT_N = 2**16  # ~64 MiB, well under a second natively
_CHANNEL_SCRYPT_R = 8
_CHANNEL_SCRYPT_P = 1
_CHANNEL_SCRYPT_MAXMEM = 128 * 1024 * 1024
_CHANNEL_ID_INFO = b"nomnom-channel-id"
_CHANNEL_AUTH_INFO = b"nomnom-auth"
_CHANNEL_ENC_INFO = b"nomnom-enc-root"
_CHANNEL_MIN_PASSWORD = 8  # code points, after normalisation


def _require_scrypt() -> None:
    """Channel keys need hashlib.scrypt, which some Python builds lack (notably
    macOS's /usr/bin/python3, linked against LibreSSL)."""
    if not hasattr(hashlib, "scrypt"):
        raise NomnomError(
            "this Python has no hashlib.scrypt (its OpenSSL is too old), which "
            "nomnom needs to turn the channel password into keys. run nomnom "
            "with a Homebrew, python.org or uv-managed Python instead "
            "(e.g. `uv run nomnom.py ...`).",
        )


def _canonical_relay_host(url: str) -> str:
    """The relay's `host[:port]`, lowercased, default port dropped.

    This string salts the password stretch, so it must come out identical on
    every device (and match the browser's `new URL(url).host`). Consequence:
    one relay reached under two names is two different sets of channels."""
    host, port, _, is_https = _relay_split_url(url)
    host = host.lower()
    if not host.isascii():
        raise NomnomError(
            f"relay host must be plain ASCII (use its punycode form): {host!r}",
        )
    if ":" in host:
        host = f"[{host}]"  # IPv6 literal, as URL.host renders it
    if port != (443 if is_https else 80):
        host = f"{host}:{port}"
    return host


def _normalize_password(password: str) -> str:
    """NFKC-normalise and length-check a channel password. No trimming: the
    password is exactly what was typed."""
    norm = unicodedata.normalize("NFKC", password)
    if len(norm) < _CHANNEL_MIN_PASSWORD:
        raise NomnomError(
            f"channel password must be at least {_CHANNEL_MIN_PASSWORD} characters.",
        )
    return norm


def _derive_channel(password: str, relay_url: str) -> tuple[str, bytes, bytes]:
    """Turn a channel password into (feed_id, auth_key, feed_key).

    scrypt over the normalised password, salted with the relay host, gives a
    32-byte root; HKDF with three distinct info strings splits it. `feed_id`
    is public (it is in every request path). `auth_key` is shared with the
    relay. `feed_key` is not, and nothing the relay holds leads back to it.
    """
    _require_scrypt()
    norm = _normalize_password(password)
    salt = _CHANNEL_SALT_PREFIX + _canonical_relay_host(relay_url).encode("ascii")
    root = hashlib.scrypt(
        norm.encode("utf-8"),
        salt=salt,
        n=_CHANNEL_SCRYPT_N,
        r=_CHANNEL_SCRYPT_R,
        p=_CHANNEL_SCRYPT_P,
        maxmem=_CHANNEL_SCRYPT_MAXMEM,
        dklen=32,
    )
    feed_id = (
        base64.urlsafe_b64encode(
            _hkdf(salt=b"", ikm=root, info=_CHANNEL_ID_INFO, length=16),
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    auth_key = _hkdf(salt=b"", ikm=root, info=_CHANNEL_AUTH_INFO, length=32)
    feed_key = _hkdf(salt=b"", ikm=root, info=_CHANNEL_ENC_INFO, length=32)
    return feed_id, auth_key, feed_key


def _feed_subkeys(feed_key: bytes) -> tuple[bytes, bytes]:
    """Derive (enc_key, mac_key) from the feed key via HKDF-Expand."""
    enc = _hkdf(salt=b"", ikm=feed_key, info=_FEED_ENC_INFO, length=32)
    mac = _hkdf(salt=b"", ikm=feed_key, info=_FEED_MAC_INFO, length=32)
    return enc, mac


def _canonical_query(query: str) -> str:
    """The query string as the relay signs it: every parameter except `auth`,
    as `k=v` pairs sorted by key then value, joined with `&`."""
    pairs = [
        (k, v) for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True) if k != "auth"
    ]
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def _request_mac(key: bytes, method: str, path: str, ts: int, body: bytes | None = None) -> str:
    """Sign one relay request.

    The MAC covers the method, the path, the query, the timestamp and the
    SHA-256 of the body (empty for a request without one), so a captured
    signature cannot be replayed against another route or with other content.
    `path` may carry a query string. Both auth schemes use this; they differ
    only in the key (relay secret or the channel's auth key).
    """
    bare, _, query = path.partition("?")
    body_hash = "" if body is None else hashlib.sha256(body).hexdigest()
    msg = f"{method}\n{bare}\n{_canonical_query(query)}\n{ts}\n{body_hash}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _check_attachment(att) -> dict:
    """Validate one attachment entry of a post header; return a clean copy.

    Every field is checked because the list is attacker-shaped input once a
    password leaks: the filename is used to write a file, the id is used in a
    URL path."""
    if not isinstance(att, dict):
        raise ValueError("feed attachment is not an object")
    bid, fn, fs, ch, mime = (att.get(k) for k in ("bid", "fn", "fs", "ch", "mime"))
    if not isinstance(bid, str) or not _POST_ID_RE.match(bid):
        raise ValueError("feed attachment has a bad id")
    if (
        not isinstance(fn, str)
        or not fn
        or fn in (".", "..")
        or "/" in fn
        or "\\" in fn
        or "\x00" in fn
        or len(fn.encode("utf-8")) > _POST_MAX_NAME_BYTES
    ):
        raise ValueError(f"refusing unsafe filename in feed post: {fn!r}")
    if not isinstance(fs, int) or isinstance(fs, bool) or fs < 0:
        raise ValueError("feed attachment has a bad size")
    if not isinstance(ch, str) or not _HEX64_RE.match(ch):
        raise ValueError("feed attachment has a bad content hash")
    if not isinstance(mime, str) or len(mime.encode("utf-8")) > _POST_MAX_MIME_BYTES:
        raise ValueError("feed attachment has a bad media type")
    return {"bid": bid, "fn": fn, "fs": fs, "ch": ch, "mime": mime}


def _feed_sig_transcript(
    *,
    feed_id: str,
    post_id: str,
    sender_member_id: str,
    sender_sig_pub_hex: str,
    posted_at: int,
    edited_at: int,
    rev: int,
    text_size: int,
    text_hash: bytes,
    attachments: list,
    nonce: bytes,
) -> bytes:
    """Hash the bound-together fields a sender signs over.

    Binds the post to its feed, its slot and its revision (so a signed post
    cannot be replayed as a different post or an older edit passed off as the
    current one), the text, and every attachment's name, size and hash.
    Includes the AEAD nonce so a captured signature can't be replayed against
    a different ciphertext. Each part is length-prefixed, so no two different
    field lists share an encoding; the attachment list is a count followed by
    its fields, never serialized JSON.
    """
    parts = [
        _FEED_SIG_DOMAIN,
        feed_id.encode("ascii"),
        post_id.encode("ascii"),
        sender_member_id.encode("ascii"),
        bytes.fromhex(sender_sig_pub_hex),
        posted_at.to_bytes(8, "big"),
        edited_at.to_bytes(8, "big"),
        rev.to_bytes(8, "big"),
        text_size.to_bytes(8, "big"),
        text_hash,
        len(attachments).to_bytes(8, "big"),
    ]
    for att in attachments:
        parts += [
            att["bid"].encode("ascii"),
            att["fn"].encode("utf-8"),
            att["fs"].to_bytes(8, "big"),
            bytes.fromhex(att["ch"]),
            att["mime"].encode("utf-8"),
        ]
    parts.append(nonce)
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(2, "big"))
        h.update(p)
    return h.digest()


def _feed_pack_header(header: dict) -> bytes:
    """Pack a JSON header with a 2-byte length prefix (max 64 KB)."""
    raw = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > 0xFFFF:
        raise ValueError("feed header too large")
    return len(raw).to_bytes(2, "big") + raw


def _feed_unpack_header(plaintext: bytes) -> tuple[dict, bytes]:
    """Inverse of _feed_pack_header. Returns (header_dict, body_bytes)."""
    if len(plaintext) < 2:
        raise ValueError("feed plaintext truncated")
    n = int.from_bytes(plaintext[:2], "big")
    if len(plaintext) < 2 + n:
        raise ValueError("feed plaintext truncated")
    try:
        header = json.loads(plaintext[2 : 2 + n].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"feed header is not valid JSON: {e}") from e
    if not isinstance(header, dict):
        raise ValueError("feed header is not a JSON object")
    return header, plaintext[2 + n :]


def _feed_aead_seal(magic: bytes, feed_key: bytes, plaintext: bytes, nonce: bytes) -> bytes:
    """magic || nonce(12) || mac(32) || ciphertext, encrypt-then-MAC."""
    enc_key, mac_key = _feed_subkeys(feed_key)
    ciphertext = _stream_xor(enc_key, nonce, plaintext)
    mac = hmac.new(mac_key, magic + nonce + ciphertext, hashlib.sha256).digest()
    return magic + nonce + mac + ciphertext


def _feed_aead_open(magic: bytes, feed_key: bytes, blob: bytes, what: str) -> tuple[bytes, bytes]:
    """Inverse of _feed_aead_seal. Returns (nonce, plaintext); raises ValueError."""
    if len(blob) < _FEED_HEADER_LEN:
        raise ValueError(f"{what} too short")
    if blob[: len(magic)] != magic:
        raise ValueError(f"not a {what} (bad magic)")
    off = len(magic)
    nonce = blob[off : off + _FEED_NONCE_LEN]
    off += _FEED_NONCE_LEN
    mac = blob[off : off + _FEED_MAC_LEN]
    off += _FEED_MAC_LEN
    ciphertext = blob[off:]
    enc_key, mac_key = _feed_subkeys(feed_key)
    expected = hmac.new(mac_key, magic + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError(f"{what} authentication failed")
    return nonce, _stream_xor(enc_key, nonce, ciphertext)


def blob_seal(*, feed_key: bytes, data: bytes, _nonce: bytes | None = None) -> bytes:
    """Encrypt one attachment. Unsigned on its own: the post that names it
    carries its SHA-256 under the sender's signature (see `blob_open`)."""
    nonce = _nonce if _nonce is not None else secrets.token_bytes(_FEED_NONCE_LEN)
    return _feed_aead_seal(_BLOB_MAGIC, feed_key, data, nonce)


def blob_open(*, feed_key: bytes, blob: bytes, attachment: dict) -> bytes:
    """Decrypt one attachment and check it is the file `attachment` (an entry
    of a verified post's `att` list) promised. Raises ValueError otherwise."""
    _nonce, data = _feed_aead_open(_BLOB_MAGIC, feed_key, blob, "feed attachment")
    if len(data) != attachment["fs"]:
        raise ValueError("feed attachment size mismatch")
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), attachment["ch"]):
        raise ValueError("feed attachment content hash mismatch")
    return data


def feed_seal(
    *,
    feed_key: bytes,
    feed_id: str,
    post_id: str,
    sender_member_id: str,
    sender_sig_priv_hex: str,
    sender_sig_pub_hex: str,
    text: str = "",
    attachments: list | None = None,
    rev: int = 1,
    posted_at: int | None = None,
    edited_at: int = 0,
    _nonce: bytes | None = None,
) -> bytes:
    """Encrypt and authenticate a single feed post.

    Wire format:
        magic(5) || nonce(12) || mac(32) || ciphertext

    The ciphertext encrypts a length-prefixed JSON header followed by the
    post's text (UTF-8 markdown, possibly empty). The header carries the
    sender's identity, the slot and revision, the attachment list (each entry
    names a separately uploaded `blob_seal` blob by id, with its filename,
    size, SHA-256 and media type), and an Ed25519 signature over a transcript
    of all of it plus the nonce.

    An edit is the same post sealed again with `rev` one higher, the original
    `posted_at`, and `edited_at` set. `_nonce` is a test hook.
    """
    # Bind the stamped public key to the signing key here — the one place we
    # hold both halves. A mismatched (priv, pub) pair would otherwise produce a
    # post every receiver silently rejects; fail locally instead.
    if bytes.fromhex(sender_sig_pub_hex) != ed25519_pub_from_seed(
        bytes.fromhex(sender_sig_priv_hex),
    ):
        raise ValueError("feed_seal: sig_pub does not match sig_priv")
    if not _POST_ID_RE.match(post_id):
        raise ValueError("feed_seal: bad slot id")
    atts = [_check_attachment(a) for a in (attachments or [])]
    if len(atts) > _POST_MAX_ATTACHMENTS:
        raise ValueError(f"too many attachments (limit {_POST_MAX_ATTACHMENTS})")
    if len({a["bid"] for a in atts}) != len(atts):
        raise ValueError("feed_seal: duplicate attachment id")
    body = text.encode("utf-8")
    nonce = _nonce if _nonce is not None else secrets.token_bytes(_FEED_NONCE_LEN)
    text_hash = hashlib.sha256(body).digest()
    when = posted_at if posted_at is not None else int(time.time())
    transcript = _feed_sig_transcript(
        feed_id=feed_id,
        post_id=post_id,
        sender_member_id=sender_member_id,
        sender_sig_pub_hex=sender_sig_pub_hex,
        posted_at=when,
        edited_at=edited_at,
        rev=rev,
        text_size=len(body),
        text_hash=text_hash,
        attachments=atts,
        nonce=nonce,
    )
    sig = ed25519_sign(transcript, bytes.fromhex(sender_sig_priv_hex))
    # Key order is part of the format: the web client must emit the same bytes.
    header = {
        "v": _POST_VERSION,
        "fid": feed_id,
        "sid": post_id,
        "smid": sender_member_id,
        "sik": sender_sig_pub_hex,
        "pa": when,
        "ea": edited_at,
        "rev": rev,
        "att": atts,
        "fs": len(body),
        "ch": text_hash.hex(),
        "sig": sig.hex(),
    }
    return _feed_aead_seal(_FEED_MAGIC, feed_key, _feed_pack_header(header) + body, nonce)


def feed_open(
    *,
    feed_key: bytes,
    feed_id: str,
    blob: bytes,
    expect_post_id: str | None = None,
    expect_rev: int | None = None,
) -> dict:
    """Verify and decrypt a single feed post.

    Returns the post as a dict: `sid`, `rev`, `smid`, `sik`, `pa`, `ea`,
    `text` (str) and `att` (validated attachment entries). Raises ValueError
    on tamper, signature mismatch, a malformed header, or a post that is not
    the slot/revision the caller asked the relay for (`expect_post_id`,
    `expect_rev`): without that check a relay could answer a request for one
    post with another validly signed one.
    """
    nonce, plaintext = _feed_aead_open(_FEED_MAGIC, feed_key, blob, "feed post")
    header, body = _feed_unpack_header(plaintext)
    if header.get("v") != _POST_VERSION:
        raise ValueError(f"unsupported feed post version: {header.get('v')!r}")
    try:
        fid = header["fid"]
        post_id = header["sid"]
        sender_member_id = header["smid"]
        sender_sig_pub_hex = header["sik"]
        posted_at = header["pa"]
        edited_at = header["ea"]
        rev = header["rev"]
        raw_atts = header["att"]
        text_size = header["fs"]
        text_hash_hex = header["ch"]
        sig_hex = header["sig"]
    except KeyError as e:
        raise ValueError(f"feed header missing field: {e}") from e

    def _uint(v) -> bool:
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**53

    if (
        not isinstance(fid, str)
        or not isinstance(post_id, str)
        or not isinstance(sender_member_id, str)
        or not isinstance(sender_sig_pub_hex, str)
        or not _uint(posted_at)
        or not _uint(edited_at)
        or not _uint(rev)
        or rev < 1
        or not isinstance(raw_atts, list)
        or not _uint(text_size)
        or not isinstance(text_hash_hex, str)
        or not isinstance(sig_hex, str)
    ):
        raise ValueError("feed header has wrong field types")
    if fid != feed_id:
        raise ValueError("feed post belongs to a different feed")
    if not _POST_ID_RE.match(post_id):
        raise ValueError("feed post has a bad slot id")
    if expect_post_id is not None and post_id != expect_post_id:
        raise ValueError("feed post is not the one asked for (slot mismatch)")
    if expect_rev is not None and rev != expect_rev:
        raise ValueError("feed post is not the revision asked for")
    if len(raw_atts) > _POST_MAX_ATTACHMENTS:
        raise ValueError("feed post has too many attachments")
    atts = [_check_attachment(a) for a in raw_atts]
    if len({a["bid"] for a in atts}) != len(atts):
        raise ValueError("feed post repeats an attachment id")
    if text_size != len(body):
        raise ValueError(
            f"feed text size mismatch: header says {text_size}, body has {len(body)}",
        )
    actual_hash = hashlib.sha256(body).digest()
    if not _HEX64_RE.match(text_hash_hex) or not hmac.compare_digest(
        actual_hash,
        bytes.fromhex(text_hash_hex),
    ):
        raise ValueError("feed content hash mismatch (body corrupted)")
    try:
        sig = bytes.fromhex(sig_hex)
        pub = bytes.fromhex(sender_sig_pub_hex)
    except ValueError as e:
        raise ValueError(f"feed signature/pubkey not hex: {e}") from e
    try:
        transcript = _feed_sig_transcript(
            feed_id=feed_id,
            post_id=post_id,
            sender_member_id=sender_member_id,
            sender_sig_pub_hex=sender_sig_pub_hex,
            posted_at=posted_at,
            edited_at=edited_at,
            rev=rev,
            text_size=text_size,
            text_hash=actual_hash,
            attachments=atts,
            nonce=nonce,
        )
    except UnicodeEncodeError as e:
        raise ValueError("feed header has non-ASCII ids") from e
    if not ed25519_verify(transcript, sig, pub):
        raise ValueError("feed sender signature failed")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("feed post text is not UTF-8") from e
    return {
        "sid": post_id,
        "rev": rev,
        "smid": sender_member_id,
        "sik": sender_sig_pub_hex,
        "pa": posted_at,
        "ea": edited_at,
        "text": text,
        "att": atts,
    }


def _relay_split_url(url: str) -> tuple[str, int, str, bool]:
    """Return (host, port, base_path, is_https) or raise NomnomError."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as e:
        raise NomnomError(f"invalid relay URL: {e}") from e
    if parsed.scheme not in ("http", "https"):
        raise NomnomError(f"relay URL must be http(s): {url!r}")
    if not parsed.hostname:
        raise NomnomError(f"relay URL has no host: {url!r}")
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)
    return parsed.hostname, port, parsed.path.rstrip("/"), is_https


# ========== nomnom/tui/extensions.py ==========
# The Extensions screen.

class ExtensionsScreen(Screen):
    """Editable view of the four auto-managed extension lists.

    Section cursor (h/l) selects a list; entry cursor (j/k) selects an
    item within it. `a` opens an add input, `d` deletes the focused
    entry (with confirm). Edits are applied via `cmd_register`, which
    rewrites the marker block in nomnom.py."""

    title = "Extensions"
    help_lines = [
        "h/l or ←/→   switch section",
        "j/k or ↑/↓   move within section",
        "a            add a new value",
        "d            delete the focused entry (confirms)",
        "esc / q      back to the picker",
    ]

    # (display label, register kind, value-source iterable)
    _SECTION_DEFS = (
        ("Text extensions", "text", "TEXT_EXTENSIONS"),
        ("Binary extensions", "binary", "BINARY_EXTENSIONS"),
        ("Known text names", "name", "KNOWN_TEXT_NAMES"),
        ("Secret patterns", "secret", "SECRET_PATTERNS"),
    )

    def __init__(self) -> None:
        self.step = "view"
        self.section_cursor = 0
        self.entry_cursor = 0
        self.add_buf = ""
        self.sections = self._load_sections()
        self.message = ""
        self.error = ""

    @classmethod
    def _load_sections(cls) -> list[tuple[str, str, list[str]]]:
        """Return [(label, kind, sorted entries), ...]."""
        # Read the live tables so a register/unregister shows up on reload.
        return [
            (label, kind, sorted(_extension_table(name))) for label, kind, name in cls._SECTION_DEFS
        ]

    def _current(self) -> tuple[str, str, list[str]]:
        return self.sections[self.section_cursor]

    def _capture_register(self, kind: str, value: str, *, remove: bool) -> int:
        """Apply a register/unregister via the structured `register_values` API
        and translate the outcome into self.message (info) or self.error."""
        self.message = ""
        self.error = ""
        result = register_values(kind, [value], remove=remove)
        if result.conflicts:
            _, other_kind = result.conflicts[0]
            other_name = KINDS[other_kind].target_name
            self.error = (
                f"{value!r} is already in {other_name}. unregister it from {other_kind} first."
            )
            rc = 1
        elif result.added:
            self.message = f"added {value!r} to {result.target_name}"
            rc = 0
        elif result.removed:
            self.message = f"removed {value!r} from {result.target_name}"
            rc = 0
        elif result.no_ops and remove:
            self.message = f"{value!r} not in {result.target_name} (no change)"
            rc = 0
        elif result.no_ops:
            self.message = f"{value!r} already in {result.target_name} (no change)"
            rc = 0
        else:
            self.error = "register failed"
            rc = 1
        self.sections = self._load_sections()
        _, _, entries = self._current()
        if not entries:
            self.entry_cursor = 0
        elif self.entry_cursor >= len(entries):
            self.entry_cursor = len(entries) - 1
        return rc

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        theme = _setup_theme()
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(0, 0, f" {self.title} ".ljust(max(1, w - 1)), theme["filter"])
        except curses.error:
            pass

        if self.step == "add":
            label, kind, _ = self._current()
            _text_input_field(
                stdscr, 2, 2, f"Add to {label} ({kind}):", self.add_buf, theme, max(1, w - 4)
            )
            if self.error:
                try:
                    stdscr.addstr(5, 2, f"error: {self.error}", theme["dim"])
                except curses.error:
                    pass
            footer = "enter:add  esc:cancel  ?:help"
            try:
                stdscr.addstr(h - 1, 0, footer[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
            return

        # view step
        row = 2
        for si, (label, kind, entries) in enumerate(self.sections):
            if row >= h - 4:
                break
            is_active_section = si == self.section_cursor
            head_attr = theme["cursor"] if is_active_section else theme["dim"]
            head = f"  {label} ({kind})  [{len(entries)}]"
            try:
                stdscr.addstr(row, 0, head[: max(1, w - 1)], head_attr)
            except curses.error:
                pass
            row += 1
            if is_active_section and entries:
                # Render entries on a wrapped line, highlight focused one.
                # We render one entry per cell-row for clarity if it fits.
                ec = max(0, min(self.entry_cursor, len(entries) - 1))
                line_parts = []
                for ei, e in enumerate(entries):
                    if ei == ec:
                        line_parts.append(f"[{e}]")
                    else:
                        line_parts.append(e)
                line = "    " + "  ".join(line_parts)
            else:
                line = "    " + "  ".join(entries) if entries else "    (empty)"
            try:
                stdscr.addstr(row, 0, line[: max(1, w - 1)], 0)
            except curses.error:
                pass
            row += 2

        msg_row = h - 3
        if self.message:
            try:
                stdscr.addstr(msg_row, 0, self.message[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
        if self.error:
            try:
                stdscr.addstr(msg_row - 1, 0, f"error: {self.error}"[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
        try:
            stdscr.addstr(
                h - 1,
                0,
                "h/l:section  j/k:entry  a:add  d:delete  esc/q:back  ?:help"[: max(1, w - 1)],
                theme["dim"],
            )
        except curses.error:
            pass

    def handle_key(self, ch: int, stdscr=None):
        if self.step == "add":
            if ch in (ord("q"), 3, 27):
                self.step = "view"
                self.add_buf = ""
                self.error = ""
                return ScreenAction.CONTINUE
            if ch in (10, 13):
                value = self.add_buf.strip()
                if not value:
                    self.error = "empty value"
                    return ScreenAction.CONTINUE
                _, kind, _ = self._current()
                self._capture_register(kind, value, remove=False)
                if not self.error:
                    self.add_buf = ""
                    self.step = "view"
                return ScreenAction.CONTINUE
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                self.add_buf = self.add_buf[:-1]
                return ScreenAction.CONTINUE
            if 32 <= ch < 127:
                self.add_buf += chr(ch)
            return ScreenAction.CONTINUE

        # view step
        if ch in (ord("q"), 3, 27):
            return ScreenAction.BACK
        if ch in (curses.KEY_RIGHT, ord("l")):
            self.section_cursor = (self.section_cursor + 1) % len(self.sections)
            self.entry_cursor = 0
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_LEFT, ord("h")):
            self.section_cursor = (self.section_cursor - 1) % len(self.sections)
            self.entry_cursor = 0
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_DOWN, ord("j")):
            _, _, entries = self._current()
            if entries:
                self.entry_cursor = (self.entry_cursor + 1) % len(entries)
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_UP, ord("k")):
            _, _, entries = self._current()
            if entries:
                self.entry_cursor = (self.entry_cursor - 1) % len(entries)
            return ScreenAction.CONTINUE
        if ch == ord("a"):
            self.step = "add"
            self.add_buf = ""
            self.error = ""
            self.message = ""
            return ScreenAction.CONTINUE
        if ch == ord("d"):
            label, kind, entries = self._current()
            if not entries:
                self.message = "(empty section)"
                return ScreenAction.CONTINUE
            value = entries[max(0, min(self.entry_cursor, len(entries) - 1))]
            if stdscr is not None:
                ok = _confirm_modal(
                    stdscr,
                    f" delete {value!r} from {label}? ",
                    ["This rewrites the marker block in nomnom.py."],
                    default=False,
                )
                if not ok:
                    self.message = "delete cancelled."
                    return ScreenAction.CONTINUE
            self._capture_register(kind, value, remove=True)
            return ScreenAction.CONTINUE
        return ScreenAction.CONTINUE


# ========== nomnom/tui/rebuild.py ==========
# The Rebuild screen.

class RebuildScreen(Screen):
    """Three-step rebuild flow inside the TUI: enter path, preview, confirm.

    Step 1 ('input'): user types a bundle path. Enter parses it.
    Step 2 ('preview'): tree of files to write + target dir; Enter writes,
                        Esc returns to step 1.
    Step 3 ('done'):    write succeeded or failed; Esc back to the picker."""

    title = "Rebuild"
    help_lines = [
        "type a bundle path; enter to parse",
        "in preview: enter to write, esc to re-enter the path",
        "esc / q from input mode returns to the picker",
    ]

    def __init__(self) -> None:
        self.step = "input"
        self.path_buf = ""
        self.error = ""
        self.message = ""
        self._reset_parse_state()

    def _reset_parse_state(self) -> None:
        """Clear the parsed-bundle fields (shared by __init__ and the
        preview->input back path, so a new field can't be forgotten in one)."""
        self.bundle_text = ""
        self.repo_name = ""
        self.files: list[tuple[str, str | bytes]] = []
        self.target: Path | None = None

    def _parse(self) -> None:
        p = Path(self.path_buf.strip()).expanduser()
        if not p.is_file():
            self.error = f"not a file: {p}"
            return
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = f"cannot read {p}: {e}"
            return
        try:
            repo_name, files = parse_bundle(text)
        except ValueError as e:
            self.error = str(e)
            return
        self.bundle_text = text
        self.repo_name = repo_name
        self.files = files
        self.target = pick_target_dir(Path.cwd(), repo_name)
        self.error = ""
        self.step = "preview"

    def _write(self) -> None:
        assert self.target is not None
        written, err = _write_bundle_files(self.target, self.files)
        if err is not None:
            self.error = err
            self.step = "done"
            return
        try:
            shown = self.target.relative_to(Path.cwd())
        except ValueError:
            shown = self.target
        self.message = f"wrote {written} files into {shown}"
        self.step = "done"

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        theme = _setup_theme()
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(0, 0, f" {self.title} ".ljust(max(1, w - 1)), theme["filter"])
        except curses.error:
            pass
        if self.step == "input":
            _text_input_field(stdscr, 2, 2, "Bundle path:", self.path_buf, theme, max(1, w - 4))
            if self.error:
                try:
                    stdscr.addstr(5, 2, f"error: {self.error}", theme["dim"])
                except curses.error:
                    pass
            footer = "enter:parse  esc/q:back  ?:help"
        elif self.step == "preview":
            tree = render_ascii_tree([rel for rel, _ in self.files], self.repo_name)
            lines = tree.splitlines()
            try:
                stdscr.addstr(2, 2, f"target: {self.target}", theme["dim"])
                stdscr.addstr(3, 2, f"files:  {len(self.files)}", theme["dim"])
            except curses.error:
                pass
            for i, line in enumerate(lines):
                if 5 + i >= h - 2:
                    break
                try:
                    stdscr.addstr(5 + i, 2, line[: max(1, w - 3)], 0)
                except curses.error:
                    pass
            footer = "enter:write  esc:re-enter path  ?:help"
        else:
            try:
                stdscr.addstr(
                    2, 2, f"error: {self.error}" if self.error else self.message, theme["dim"]
                )
            except curses.error:
                pass
            footer = "esc/q:back"
        try:
            stdscr.addstr(h - 1, 0, footer[: max(1, w - 1)], theme["dim"])
        except curses.error:
            pass

    def handle_key(self, ch: int, stdscr=None):
        if self.step == "input":
            if ch in (ord("q"), 3, 27):
                return ScreenAction.BACK
            if ch in (10, 13):
                self._parse()
                return ScreenAction.CONTINUE
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                self.path_buf = self.path_buf[:-1]
                return ScreenAction.CONTINUE
            if 32 <= ch < 127:
                self.path_buf += chr(ch)
            return ScreenAction.CONTINUE
        if self.step == "preview":
            if ch in (10, 13):
                self._write()
                return ScreenAction.CONTINUE
            if ch in (ord("q"), 3, 27):
                self.step = "input"
                self._reset_parse_state()
            return ScreenAction.CONTINUE
        # done
        if ch in (ord("q"), 3, 27, 10, 13):
            return ScreenAction.BACK
        return ScreenAction.CONTINUE


# ========== nomnom/bundler/tree.py ==========
# The file tree the picker shows.

# ---------- tree model ----------


@dataclass
class Node:
    rel: str
    name: str
    is_dir: bool
    depth: int
    parent: int | None
    children: list[int] = field(default_factory=list)
    expanded: bool = False
    checked: bool = False
    size: int = 0
    loc: int = 0
    tokens: int = 0
    read_error: bool = False


def build_tree(
    items: list[ScanItem],
    stats: dict[str, tuple[int, int, int] | None] | None = None,
) -> list[Node]:
    nodes: list[Node] = []
    by_rel: dict[str, int] = {}
    for it in items:
        parts = it.rel.split("/")
        depth = len(parts) - 1
        name = parts[-1]
        parent_rel = "/".join(parts[:-1]) if depth > 0 else ""
        parent_idx = by_rel.get(parent_rel) if parent_rel else None
        idx = len(nodes)
        nodes.append(
            Node(
                rel=it.rel,
                name=name,
                is_dir=it.is_dir,
                depth=depth,
                parent=parent_idx,
            )
        )
        if parent_idx is not None:
            nodes[parent_idx].children.append(idx)
        by_rel[it.rel] = idx

    if stats is not None:
        for n in nodes:
            if n.is_dir:
                continue
            s = stats.get(n.rel)
            if s is None:
                n.read_error = True
            else:
                n.size, n.loc, n.tokens = s
        # Post-order aggregate: children precede parents in nodes (parent_idx
        # is set only after the parent is appended), so reverse iteration is
        # safe for summing.
        for n in reversed(nodes):
            if n.is_dir:
                for ci in n.children:
                    c = nodes[ci]
                    n.size += c.size
                    n.loc += c.loc
                    n.tokens += c.tokens
    return nodes


def visible_indices(nodes: list[Node], sort_key=None) -> list[int]:
    """Indices of nodes whose ancestors are all expanded.

    sort_key=None preserves insertion order (alpha, dirs-first within parent).
    Otherwise it's applied within each parent group, mixing dirs and files."""
    out: list[int] = []
    if sort_key is None:
        for i, n in enumerate(nodes):
            cur = n.parent
            ok = True
            while cur is not None:
                if not nodes[cur].expanded:
                    ok = False
                    break
                cur = nodes[cur].parent
            if ok:
                out.append(i)
        return out
    roots = sorted(
        (i for i, n in enumerate(nodes) if n.parent is None),
        key=lambda i: sort_key(nodes[i]),
    )

    def walk(idx: int) -> None:
        out.append(idx)
        n = nodes[idx]
        if not n.expanded:
            return
        for ci in sorted(n.children, key=lambda c: sort_key(nodes[c])):
            walk(ci)

    for r in roots:
        walk(r)
    return out


def cascade_check(nodes: list[Node], idx: int, value: bool) -> None:
    stack = [idx]
    while stack:
        i = stack.pop()
        nodes[i].checked = value
        stack.extend(nodes[i].children)


# ========== nomnom/relay.py ==========
# The relay HTTP client: config, request signing and every relay call.

# ---------- Relay transport ----------
# nomnom moves files through a Cloudflare Worker the user deploys to their
# own account. The Worker is a blind board: each feed is an append-only index
# of ciphertext posts with a monotonic `seq` cursor, kept until deleted. The CLI
# long-polls `GET /feeds/:id/posts?since=<seq>&wait=` (the Worker holds the
# request open for up to 30 seconds until a post lands), then fetches each
# post body. The relay HMAC secret gates minting; a per-channel auth key
# derived from the channel password signs everything else.

_RELAY_AUTH_PREFIX = "NMNM-HMAC-SHA256 "
# Largest upload or download. Cloudflare's edge caps request bodies at 100 MB
# on the Free and Pro plans; the relay enforces the same number.
_RELAY_MAX_BODY = 100 * 1024 * 1024
_RELAY_DEFAULT_WAIT_MS = 30_000
_RELAY_REQUEST_TIMEOUT = 35.0  # long-poll cap + a few seconds slack
_RELAY_USER_AGENT = "nomnom-relay-client/1"


# --- relay config (~/.config/nomnom/relay.json) ---


def _relay_config_path() -> Path:
    return _nomnom_config_dir() / "relay.json"


def _load_relay_config() -> dict | None:
    """Read relay.json; return None if absent or malformed."""
    try:
        data = json.loads(_relay_config_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    url = data.get("url")
    secret = data.get("secret")
    if not (isinstance(url, str) and isinstance(secret, str)):
        return None
    if not url.startswith(("http://", "https://")):
        return None
    out: dict[str, Any] = {"url": url.rstrip("/"), "secret": secret}
    # Carry the user's explicit private-address opt-in (e.g. a local dev
    # Worker) so the per-request SSRF re-check in _relay_open honors it.
    if data.get("allow_private") is True:
        out["allow_private"] = True
    return out


def _url_resolves_private(url: str) -> str | None:
    """Return a human-readable reason if `url`'s host resolves to a
    private / link-local / loopback / metadata address, else None.

    Refuses 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8,
    169.254.0.0/16 (link-local + AWS/GCP metadata), ::1, fc00::/7, and
    fe80::/10. Resolves the host via getaddrinfo so a hostname pointing at a
    private IP is caught too.
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    host = parts.hostname
    if not host:
        return None
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        # DNS failure isn't a rejection — the self-test will catch a
        # genuinely unreachable Worker. We only block when resolution
        # SUCCEEDS and lands inside the private/loopback ranges.
        return None
    for info in infos:
        sockaddr = info[4]
        addr = sockaddr[0]
        try:
            ip = ipaddress.ip_address(str(addr).split("%", 1)[0])
        except ValueError:
            continue
        if (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return f"host {host!r} resolves to private/loopback address {addr}"
    return None


def _save_relay_config(url: str, secret: str, *, allow_private: bool = False) -> None:
    """Write relay.json via _atomic_write_text. Caller is responsible for validation.

    `allow_private=False` (default) refuses URLs whose host resolves to a
    private / loopback / link-local / metadata address — every later
    send/receive sends device metadata and ciphertext to whatever this
    URL points at, so silently accepting an internal endpoint enables SSRF
    via a socially-engineered `nomnom relay import` blob.
    """
    if not allow_private:
        reason = _url_resolves_private(url)
        if reason is not None:
            raise NomnomError(
                f"refusing relay URL: {reason}. "
                "pass --allow-private if this is intentional (e.g., a local "
                "dev Worker).",
            )
    config: dict[str, Any] = {"url": url.rstrip("/"), "secret": secret}
    # Persist the opt-in so _relay_open's per-request re-check doesn't reject a
    # local dev Worker the user deliberately allowed.
    if allow_private:
        config["allow_private"] = True
    _atomic_write_text(_relay_config_path(), json.dumps(config, indent=2))


def _relay_clear_config() -> None:
    with contextlib.suppress(OSError):
        _relay_config_path().unlink()


# --- join token ---

# Format: <host>#<secret>. Host is bare (no scheme, no path, no port). We always
# assume https://. The `#` separator avoids collision with port-in-host (e.g.
# `relay.foo.com:8443`) and keeps the token paste-friendly.


def _format_join_token(host: str, secret: str) -> str:
    return f"{host}#{secret}"


# --- HMAC + HTTP ---


_BODY_HASH_HEADER = "X-Nomnom-Sha256"


def _signed_headers(
    prefix: str, key: bytes, method: str, path: str, body: bytes | None
) -> dict[str, str]:
    """Headers that authenticate one request (see `_request_mac` for what the
    signature covers). The body's hash travels in its own header so the relay
    can check the signature before it has read the body."""
    ts = int(time.time())
    headers = {
        "Authorization": f"{prefix}{ts}:{_request_mac(key, method, path, ts, body)}",
        "User-Agent": _RELAY_USER_AGENT,
    }
    if body is not None:
        headers[_BODY_HASH_HEADER] = hashlib.sha256(body).hexdigest()
    return headers


def _relay_hmac_headers(
    secret: str, method: str, path: str, body: bytes | None = None
) -> dict[str, str]:
    """Sign with the relay secret: only `/auth` and creating a channel need it."""
    return _signed_headers(_RELAY_AUTH_PREFIX, secret.encode("utf-8"), method, path, body)


def _assert_relay_url_allowed(relay: dict) -> None:
    """Re-run the private-address guard on every request, not just at import.

    `_save_relay_config` checks once at write time, but each request re-resolves
    the host at connect — so a name that was public at import can later resolve
    to loopback/metadata (DNS rebinding / TOCTOU). Checking here, the one
    chokepoint every request flows through, closes that gap. (A stronger fix
    pins the vetted literal IP and connects to it; deferred as follow-up.)
    """
    if relay.get("allow_private"):
        return
    reason = _url_resolves_private(relay["url"])
    if reason is not None:
        raise NomnomError(f"refusing relay request: {reason}")


def _relay_open(
    relay: dict,
    *,
    timeout: float = _RELAY_REQUEST_TIMEOUT,
) -> http.client.HTTPConnection:
    _assert_relay_url_allowed(relay)
    host, port, _, is_https = _relay_split_url(relay["url"])
    if is_https:
        return http.client.HTTPSConnection(host, port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _relay_full_path(relay: dict, path: str) -> str:
    _, _, base, _ = _relay_split_url(relay["url"])
    return f"{base}{path}" if base else path


# Waits between attempts when the relay cannot be reached or answers 502/503.
# Two retries: enough to ride out a blip, short enough not to feel hung.
_RELAY_RETRY_DELAYS: tuple[float, ...] = (0.5, 2.0)


class _Reply(tuple):
    """`(status, body)`, plus how many attempts it took. A PUT that needed a
    retry may find its first attempt already landed; callers check `attempts`
    to tell that from a real conflict."""

    attempts: int = 1


def _http_send_once(
    relay: dict, method: str, full_path: str, body: bytes | None, headers: dict[str, str]
) -> tuple[int, bytes]:
    conn = _relay_open(relay)
    try:
        try:
            conn.request(method, full_path, body=body, headers=headers)
            resp = conn.getresponse()
            cl = resp.getheader("Content-Length")
            if cl is not None:
                try:
                    declared = int(cl)
                except ValueError as e:
                    raise NomnomError(
                        f"relay returned invalid Content-Length: {cl!r}",
                    ) from e
                if declared > _RELAY_MAX_BODY:
                    raise NomnomError(
                        f"relay returned oversized body ({declared} > {_RELAY_MAX_BODY} bytes)",
                    )
            data = resp.read(_RELAY_MAX_BODY + 1)
            if len(data) > _RELAY_MAX_BODY:
                raise NomnomError(
                    f"relay returned oversized body (> {_RELAY_MAX_BODY} bytes)",
                )
            return resp.status, data
        except (OSError, http.client.HTTPException) as e:
            raise NomnomTransportError(f"could not reach the relay: {e}") from e
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _http_send(
    relay: dict,
    method: str,
    full_path: str,
    *,
    body: bytes | None,
    headers: dict[str, str],
    content_type: str = "application/octet-stream",
) -> _Reply:
    """Send one request and return `(status, body)`.

    Shared by both auth schemes. A network error or a 502/503 is retried after
    a short wait (every relay request is safe to repeat); a long-poll is not,
    because its caller is already a loop. Enforces the response-size ceiling.
    `_relay_open` is the seam tests replace to answer without a socket."""
    if body is not None:
        headers.setdefault("Content-Length", str(len(body)))
        headers.setdefault("Content-Type", content_type)
    delays = () if "wait=" in full_path else _RELAY_RETRY_DELAYS
    attempt = 0
    while True:
        attempt += 1
        last = attempt > len(delays)
        try:
            status, data = _http_send_once(relay, method, full_path, body, headers)
        except NomnomTransportError:
            if last:
                raise
        else:
            if status not in (502, 503) or last:
                reply = _Reply((status, data))
                reply.attempts = attempt
                return reply
        time.sleep(delays[attempt - 1])


def _relay_request(
    relay: dict,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    signed: bool = True,
) -> _Reply:
    """One-shot HMAC-signed relay request. Returns (status, body)."""
    full_path = _relay_full_path(relay, path)
    headers: dict[str, str] = {}
    if signed:
        headers.update(_relay_hmac_headers(relay["secret"], method, full_path, body))
    if extra_headers:
        headers.update(extra_headers)
    return _http_send(relay, method, full_path, body=body, headers=headers)


def _qs(**params: int) -> str:
    """Build `?k=v&...` from positive int kwargs; empty string if none apply.

    Zero/negative params are omitted, so `since=0` can't be sent explicitly.
    That is a relay contract: the Worker treats an absent `since` as 0 (from
    the beginning), which is the same thing."""
    parts = [f"{k}={int(v)}" for k, v in params.items() if v and v > 0]
    return ("?" + "&".join(parts)) if parts else ""


# --- feed-key-signed HTTP (parallel to the relay HMAC scheme above) ---


_FEED_AUTH_PREFIX = "NMNM-FEEDKEY-SHA256 "


def _feed_auth_headers(
    auth_key: bytes, method: str, path: str, body: bytes | None = None
) -> dict[str, str]:
    """Sign with the channel's auth key, which the relay stored when the
    channel was created: every `/feeds/:id/*` request."""
    return _signed_headers(_FEED_AUTH_PREFIX, auth_key, method, path, body)


def _feed_request(
    relay: dict,
    auth_key: bytes,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    content_type: str = "application/octet-stream",
) -> _Reply:
    """One-shot auth-key-signed request against `relay`. Returns (status, body)."""
    full_path = _relay_full_path(relay, path)
    headers = _feed_auth_headers(auth_key, method, full_path, body)
    return _http_send(
        relay,
        method,
        full_path,
        body=body,
        headers=headers,
        content_type=content_type,
    )


def _decode_relay_reason(body: bytes) -> str:
    """Extract `error` from a JSON body, else the raw text (back-compat)."""
    text = body.decode("utf-8", errors="replace").strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return text
        if isinstance(obj, dict):
            err = obj.get("error")
            if isinstance(err, str):
                return err
    return text


def _raise_feed_error(status: int, body: bytes) -> NoReturn:
    reason = _decode_relay_reason(body)
    if status == 401:
        if reason == "clock-skew":
            raise NomnomError(
                "relay rejected feed request (clock skew). sync the system clock.",
            )
        raise NomnomAuthError(
            "the relay has no channel for that password. check the password "
            "(and that this is the right relay), or create the channel with "
            "`nomnom init`.",
        )
    if status == 429:
        wait = 0
        try:
            wait = max(0, int(json.loads(body).get("retry_after") or 0))
        except (ValueError, AttributeError, TypeError):
            pass
        mins = max(1, round(wait / 60)) if wait else 15
        raise NomnomRateLimited(
            "the relay is throttling this network after too many failed "
            f"channel lookups. wait about {mins} minute{'' if mins == 1 else 's'} and try again.",
            retry_after=wait,
        )
    if status in (400, 403):
        raise NomnomError(f"relay refused feed request: {reason or '(no detail)'}")
    if status == 404:
        raise NomnomError("not found on the relay")
    if status == 409 and reason == "rev-conflict":
        raise NomnomError(
            "that post was changed on another device first. reload it and try again.",
        )
    if status == 409:
        raise NomnomError(f"relay returned 409: {reason or '(no detail)'}")
    if status == 413:
        raise NomnomError("that is too large for the relay (100 MB at most).")
    if status in (502, 503):
        raise NomnomTransportError(
            f"the relay is having trouble ({reason or status}). try again in a moment."
        )
    if status == 507:
        raise NomnomQuotaError(
            "your channel is full (the relay's storage quota is reached). "
            "delete some posts to make room.",
        )
    raise NomnomError(f"relay returned HTTP {status}: {reason or '(no body)'}")


def _relay_mint_feed(
    relay: dict,
    *,
    feed_id: str,
    auth_key: bytes,
    member_card: dict,
) -> dict:
    """POST /feeds — HMAC-gated. Returns {feed_id, created_at}.

    The client names the feed and registers the key its requests will be
    signed with; both come from `_derive_channel`."""
    body = json.dumps(
        {
            "feed_id": feed_id,
            "auth_key": auth_key.hex(),
            "member_card": member_card,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    status, data = _relay_request(
        relay,
        "POST",
        "/feeds",
        body=body,
        extra_headers={"Content-Type": "application/json"},
    )
    if status == 201:
        try:
            return json.loads(data)
        except json.JSONDecodeError as e:
            raise NomnomError(f"relay returned bad JSON: {e}") from e
    if status == 409:
        raise NomnomError(
            "a channel with this password already exists on the relay. "
            "run `nomnom join` to add this device to it.",
        )
    _raise_relay_error(status, data)


def _feed_json(
    relay: dict,
    auth_key: bytes,
    method: str,
    path: str,
    *,
    ok: int = 200,
    body: bytes | None = None,
    content_type: str = "application/octet-stream",
) -> dict:
    """Auth-key request that returns parsed JSON on `ok`, else raises.

    Folds the parse-or-raise tail repeated across the feed GET/POST endpoints."""
    status, data = _feed_request(
        relay,
        auth_key,
        method,
        path,
        body=body,
        content_type=content_type,
    )
    if status == ok:
        try:
            return json.loads(data)
        except json.JSONDecodeError as e:
            raise NomnomError(f"relay returned bad JSON: {e}") from e
    _raise_feed_error(status, data)


def _relay_get_feed_meta(relay: dict, feed_id: str, auth_key: bytes) -> dict:
    return _feed_json(relay, auth_key, "GET", f"/feeds/{feed_id}/meta")


def _relay_put_member(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    member_id: str,
    card: dict,
) -> None:
    body = json.dumps(card, separators=(",", ":")).encode("utf-8")
    status, data = _feed_request(
        relay,
        auth_key,
        "PUT",
        f"/feeds/{feed_id}/members/{member_id}",
        body=body,
        content_type="application/json",
    )
    if status == 204:
        return
    _raise_feed_error(status, data)


def _relay_delete_member(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    member_id: str,
    *,
    strict: bool = False,
) -> None:
    """Remove a device's card from the roster. Removing one that is not there
    is fine. With `strict`, a relay that cannot be reached raises instead of
    being ignored."""
    try:
        status, data = _feed_request(
            relay,
            auth_key,
            "DELETE",
            f"/feeds/{feed_id}/members/{member_id}",
        )
    except NomnomError:
        if strict:
            raise
        return
    if status not in (204, 404):
        _raise_feed_error(status, data)


def _relay_list_members(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    *,
    since: int = 0,
    wait_ms: int = 0,
) -> dict:
    """The roster as `{members, cursor}`. Pass `cursor` back as `since` with
    `wait_ms` to park until a device joins, renames or leaves."""
    return _feed_json(
        relay,
        auth_key,
        "GET",
        f"/feeds/{feed_id}/members{_qs(wait=wait_ms, since=since)}",
    )


def _post_path(feed_id: str, post_id: str, rev: int = 1) -> str:
    base = f"/feeds/{feed_id}/posts/{post_id}"
    return base if rev == 1 else f"{base}/rev/{rev}"


def _relay_put(relay: dict, auth_key: bytes, path: str, body: bytes) -> None:
    if len(body) > _RELAY_MAX_BODY:
        raise NomnomError(
            f"that is too large for the relay: {len(body) / 1048576:.0f} MB, "
            f"and the limit is {_RELAY_MAX_BODY // 1048576} MB.",
        )
    reply = _feed_request(relay, auth_key, "PUT", path, body=body)
    status, data = reply
    if status == 204:
        return
    if (
        status == 409
        and reply.attempts > 1
        and _decode_relay_reason(data) in ("post-exists", "blob-exists")
    ):
        # An earlier attempt got through and only its answer was lost.
        return
    _raise_feed_error(status, data)


def _relay_get(relay: dict, auth_key: bytes, path: str) -> bytes | None:
    # 200 -> bytes, 404 -> None (gone; a permanent, advance-safe outcome).
    # Everything else — a network error or a non-404 status — is a transient
    # fetch failure for THIS object: surface it as NomnomTransportError so the
    # receive loops leave their cursor put and retry, mirroring the web client
    # (which never advances on a GET error). Advancing here would silently
    # and permanently drop an unread post.
    try:
        status, data = _feed_request(relay, auth_key, "GET", path)
    except NomnomError as e:
        raise NomnomTransportError(str(e)) from e
    if status == 200:
        return data
    if status == 404:
        return None
    try:
        _raise_feed_error(status, data)
    except (NomnomAuthError, NomnomRateLimited):
        raise  # not transient: retrying only digs the throttle deeper
    except NomnomError as e:
        raise NomnomTransportError(str(e)) from e


def _relay_put_post(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
    body: bytes,
    rev: int = 1,
) -> None:
    """Upload a sealed post. `rev` 1 creates it; `rev` n > 1 replaces revision
    n - 1 (the relay refuses anything else with 409 rev-conflict)."""
    _relay_put(relay, auth_key, _post_path(feed_id, post_id, rev), body)


def _relay_get_post(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
    rev: int = 1,
) -> bytes | None:
    return _relay_get(relay, auth_key, _post_path(feed_id, post_id, rev))


def _relay_put_blob(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
    blob_id: str,
    body: bytes,
) -> None:
    """Upload one sealed attachment. Must land before the post that names it."""
    _relay_put(
        relay,
        auth_key,
        f"/feeds/{feed_id}/posts/{post_id}/blobs/{blob_id}",
        body,
    )


def _relay_get_blob(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
    blob_id: str,
) -> bytes | None:
    return _relay_get(
        relay,
        auth_key,
        f"/feeds/{feed_id}/posts/{post_id}/blobs/{blob_id}",
    )


def _relay_delete_post(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
) -> None:
    """Delete a post (and its attachments) for every device. Already gone is fine."""
    status, data = _feed_request(
        relay,
        auth_key,
        "DELETE",
        _post_path(feed_id, post_id),
    )
    if status in (204, 404):
        return
    _raise_feed_error(status, data)


def _relay_set_pinned(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    post_id: str,
    pinned: bool,
) -> None:
    status, data = _feed_request(
        relay,
        auth_key,
        "PUT" if pinned else "DELETE",
        _post_path(feed_id, post_id) + "/pin",
    )
    if status == 204:
        return
    _raise_feed_error(status, data)


def _relay_list_posts(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    *,
    since_seq: int = 0,
    wait_ms: int = 0,
) -> list:
    """Post rows changed since `since_seq`, oldest change first:
    [{seq, post_id, created_at, size, rev, pinned, deleted}].

    A row is re-listed (with a new, higher seq) whenever its post is edited,
    pinned, unpinned or deleted, so the cursor carries every kind of change.
    The relay pages long lists; callers just ask again from the last seq.
    With `wait_ms`, the Worker holds the request open (up to 30 s) until
    something changes, so an empty list means the wait timed out."""
    parsed = _feed_json(
        relay,
        auth_key,
        "GET",
        f"/feeds/{feed_id}/posts{_qs(wait=wait_ms, since=since_seq)}",
    )
    return parsed.get("posts") or []


def _relay_health(relay: dict) -> bool:
    try:
        status, data = _relay_request(relay, "GET", "/health", signed=False)
    except NomnomError:
        return False
    if status != 200:
        return False
    try:
        return json.loads(data).get("ok") is True
    except (ValueError, AttributeError):
        return False


def _raise_relay_error(status: int, body: bytes) -> NoReturn:
    reason = _decode_relay_reason(body)
    if status == 401:
        if reason == "clock-skew":
            raise NomnomError(
                "relay rejected request (clock skew). sync the system clock.",
            )
        raise NomnomError(
            "relay rejected authentication (wrong secret?). run `nomnom relay test` to diagnose.",
        )
    # The only HMAC-gated write is POST /feeds; its failures are card-shaped.
    if status in (400, 403, 413):
        raise NomnomError(f"relay refused request: {reason or '(no detail)'}")
    raise NomnomError(f"relay returned HTTP {status}: {reason or '(no body)'}")


# --- relay self-test ---


def _relay_self_test(relay: dict) -> tuple[int, str]:
    """End-to-end check: /health, then mint a throwaway feed (proves the HMAC
    secret), round-trip a 1 KB post through it with the feed's auth key, and
    delete the feed. Takes `relay` directly (not the saved config) so it works
    during `relay init`, before relay.json exists. The throwaway feed's id and
    key are random, not password-derived."""
    if not _relay_health(relay):
        return 1, "relay /health unreachable (URL wrong, or worker not deployed)"
    card = {
        "member_id": secrets.token_hex(16),
        "identity_pubkey": "00" * 32,
        "name": "nomnom-selftest",
    }
    blob = secrets.token_bytes(1024)
    slot = "selftest-" + secrets.token_urlsafe(9)
    start = time.monotonic()
    feed_id = secrets.token_urlsafe(16)
    auth_key = secrets.token_bytes(32)
    try:
        _relay_mint_feed(
            relay,
            feed_id=feed_id,
            auth_key=auth_key,
            member_card=card,
        )
    except NomnomError as e:
        return 1, str(e)
    try:
        status, data = _feed_request(
            relay,
            auth_key,
            "PUT",
            f"/feeds/{feed_id}/posts/{slot}",
            body=blob,
        )
        if status != 204:
            _raise_feed_error(status, data)
        status, got = _feed_request(
            relay,
            auth_key,
            "GET",
            f"/feeds/{feed_id}/posts/{slot}",
        )
        if status != 200:
            _raise_feed_error(status, got)
    except NomnomError as e:
        return 1, str(e)
    finally:
        try:
            _feed_request(relay, auth_key, "DELETE", f"/feeds/{feed_id}")
        except NomnomError:
            pass  # best-effort cleanup; a leftover test feed is one empty row
    if got != blob:
        return 1, "relay round-trip body mismatch (storage wrong?)"
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return 0, f"relay ok (RTT {elapsed_ms}ms)"


def _the_channel() -> Feed | None:
    """Return the single channel feed, or None if this device isn't set up."""
    feeds = _load_feeds_config().get("feeds") or []
    return feeds[0] if feeds else None


# ========== nomnom/posting.py ==========
# Publish posts and receive them.

def _no_channel_hint() -> str:
    return "no channel yet. run `nomnom init` (first device) or `nomnom join` (other devices)."


def _resolve_target_feed() -> Feed | None:
    """Return the channel for send/receive, printing a friendly error on miss."""
    feed = _the_channel()
    if feed is None:
        sys.stderr.write(f"error: {_no_channel_hint()}\n")
    return feed


def _refresh_roster(
    feed: Feed,
    relay: dict,
    auth_key: bytes,
) -> list[dict] | None:
    """Fetch the live roster and silently pin any newly-seen device.

    Returns the fresh roster on success, None if the relay errored. Updates
    `feed.members_cache` in place but does NOT persist — the caller decides
    when to write feeds.json.
    """
    try:
        resp = _relay_list_members(relay, feed.feed_id, auth_key)
    except NomnomError as e:
        sys.stderr.write(f"error: {e}\n")
        return None
    roster = resp.get("members") or []
    for m in roster:
        if isinstance(m, dict) and m.get("member_id") != feed.member_id:
            _pin_feed_member(m)
    feed.members_cache = roster
    return roster


def _guess_mime(filename: str) -> str:
    import mimetypes

    return mimetypes.guess_type(filename)[0] or "application/octet-stream"


def _feed_post(
    target: Feed,
    text: str,
    files: list[tuple[str, bytes]],
) -> tuple[str, int]:
    """Publish one post (markdown text and/or attached files) to the channel.

    Attachments are sealed and uploaded first, then the post that names them,
    so no device ever sees a post pointing at a file that is not there yet.
    Returns (post_id, number of other devices on the channel). Raises
    NomnomError on bad input or a relay failure; a failure part-way leaves
    only unreferenced attachments, which the relay collects after a day.
    """
    if not text and not files:
        raise NomnomError("nothing to post.")
    if len(files) > _POST_MAX_ATTACHMENTS:
        raise NomnomError(
            f"too many attachments ({len(files)}; limit {_POST_MAX_ATTACHMENTS}).",
        )
    for name, data in files:
        if len(data) + _FEED_HEADER_LEN > _RELAY_MAX_BODY:
            raise NomnomError(
                f"{name!r} is too large for relay ({len(data)} bytes; limit {_RELAY_MAX_BODY}).",
            )
    relay, auth_key, feed_key = _feed_ctx(target)

    # Always-fresh roster on send: accurate member counts, new devices pinned.
    roster = _refresh_roster(target, relay, auth_key)
    if roster is None:
        raise NomnomError("could not refresh feed roster.")
    others = [m for m in roster if m.get("member_id") != target.member_id]

    ident = _load_identity()
    post_id = secrets.token_urlsafe(12)
    attachments = []
    for name, data in files:
        att: dict[str, Any] = {
            "bid": secrets.token_urlsafe(9),
            "fn": _safe_filename(name),
            "fs": len(data),
            "ch": hashlib.sha256(data).hexdigest(),
            "mime": _guess_mime(name),
        }
        _relay_put_blob(
            relay,
            target.feed_id,
            auth_key,
            post_id,
            att["bid"],
            blob_seal(feed_key=feed_key, data=data),
        )
        attachments.append(att)
    try:
        blob = feed_seal(
            feed_key=feed_key,
            feed_id=target.feed_id,
            post_id=post_id,
            sender_member_id=target.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text=text,
            attachments=attachments,
        )
    except ValueError as e:
        raise NomnomError(str(e)) from e
    _relay_put_post(relay, target.feed_id, auth_key, post_id, blob)
    # Persist the roster refresh.
    _persist_members_cache(target)
    return post_id, len(others)


def _feed_send_bytes(
    target: Feed,
    data: bytes,
    filename: str,
) -> list[str]:
    """Send `data` to the channel as a post with one attachment. Returns
    status lines. Raises NomnomError on oversize input or a relay failure."""
    _post_id, others = _feed_post(target, "", [(filename, data)])
    lines: list[str] = []
    if not others:
        lines.append(
            "warning: your channel has no other devices yet; the file will "
            "wait until one joins with `nomnom join`.",
        )
    lines.append(
        f"sent {filename!r} ({len(data)} bytes) to your channel ({others} device(s)).",
    )
    return lines


def _has_send_target() -> bool:
    """True when a channel is configured (so SEND is a usable destination)."""
    try:
        return _the_channel() is not None
    except Exception:
        return False


def _emit_to_feed(data: bytes, filename: str) -> tuple[int, list[str]]:
    """Broadcast already-rendered bytes to the channel. (rc, status lines).

    The SEND destination for bundle/commit/pr/item routes here. Targets the
    single channel. Never raises.
    """
    target = _the_channel()
    if target is None:
        return 1, [_no_channel_hint()]
    try:
        return 0, _feed_send_bytes(target, data, _safe_filename(filename))
    except NomnomError as e:
        return 1, [f"send failed: {e}"]


def _safe_filename(name: str) -> str:
    """Strip directory components from a filename; refuse path-escape attempts."""
    base = os.path.basename(name)
    if not base or base in (".", "..") or "/" in base or "\\" in base:
        raise NomnomError(f"refusing unsafe filename: {name!r}")
    return base


def _post_sender_name(feed: Feed, post: dict) -> str:
    """Name the device that signed `post`, from the cached roster.

    Raises NomnomError if the roster knows that member under a different
    identity key: the post is then not from the device it claims."""
    for m in feed.members_cache or []:
        if m.get("member_id") == post["smid"]:
            if m.get("identity_pubkey") and m.get("identity_pubkey") != post["sik"]:
                raise NomnomError(
                    f"feed post sender {post['smid']!r} identity key changed "
                    "from roster cache (possible spoof or rotation); "
                    "re-fetch roster",
                )
            return m.get("name") or "(unknown)"
    return "(unknown)"


def _fetch_post(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    post_id: str,
    rev: int = 1,
) -> dict | None:
    """Fetch and verify one post. None if it is gone from the relay.

    Raises NomnomError on tamper / signature failure / spoofed sender, and
    NomnomTransportError on a transient fetch failure."""
    raw = _relay_get_post(relay, feed.feed_id, auth_key, post_id, rev)
    if raw is None:
        return None
    try:
        post = feed_open(
            feed_key=feed_key,
            feed_id=feed.feed_id,
            blob=raw,
            expect_post_id=post_id,
            expect_rev=rev,
        )
    except ValueError as e:
        raise NomnomError(f"feed post rejected: {e}") from e
    post["sender"] = _post_sender_name(feed, post)
    return post


def _fetch_attachment(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    post_id: str,
    attachment: dict,
) -> bytes | None:
    """Fetch, decrypt and verify one attachment of a verified post."""
    raw = _relay_get_blob(relay, feed.feed_id, auth_key, post_id, attachment["bid"])
    if raw is None:
        return None
    try:
        return blob_open(feed_key=feed_key, blob=raw, attachment=attachment)
    except ValueError as e:
        raise NomnomError(f"feed attachment rejected: {e}") from e


# ========== nomnom/bundler/git.py ==========
# git and gh helpers.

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


# ========== nomnom/cache.py ==========
# The local post cache (cache.db) and syncing it from the relay.

# ---------- the feed: local cache, sync, and actions ----------
#
# `receive` treats the channel as a drop box: save what arrives, once. The
# feed commands and the TUI feed screen treat it as what it is, a list of
# posts that can be edited, pinned and deleted from any device. For that the
# device keeps its own copy of the feed in a small SQLite file, cache.db, next
# to feeds.json, and keeps it equal to the relay's with the relay's change
# counter (see `_relay_list_posts`).
#
# The cache holds decrypted post text, so it is created 0600 like the other
# config files. It holds no attachment bytes. It is only ever a copy: deleting
# it loses nothing, the next sync rebuilds it. `nomnom reset` removes it with
# the rest of the config dir, and joining a different channel drops it.

_CACHE_SCHEMA = 2
_FEED_PAGE = 20  # posts `nomnom feed` prints unless told otherwise


def _cache_path() -> Path:
    return _nomnom_config_dir() / "cache.db"


def _cache_open(path: Path | None = None):
    """Open (creating if needed) the feed cache. Returns a sqlite3 connection.

    A cache written by a different schema version is emptied instead of
    migrated: everything in it can be fetched again."""
    import sqlite3  # lazy: only the feed commands pay for it

    path = path or _cache_path()
    fresh = not path.exists()
    db = sqlite3.connect(str(path))
    if fresh:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    if db.execute("PRAGMA user_version").fetchone()[0] != _CACHE_SCHEMA:
        with db:
            db.execute("DROP TABLE IF EXISTS posts")
            db.execute("DROP TABLE IF EXISTS cursors")
            db.execute(
                "CREATE TABLE posts ("
                " feed_id TEXT NOT NULL, sid TEXT NOT NULL, seq INTEGER NOT NULL,"
                " rev INTEGER NOT NULL, pinned INTEGER NOT NULL,"
                " pa INTEGER NOT NULL, ea INTEGER NOT NULL,"
                " smid TEXT NOT NULL, sik TEXT NOT NULL, sender TEXT NOT NULL,"
                " text TEXT NOT NULL, att TEXT NOT NULL,"
                " PRIMARY KEY (feed_id, sid))",
            )
            db.execute(
                "CREATE TABLE cursors ( feed_id TEXT PRIMARY KEY, cursor INTEGER NOT NULL)",
            )
            db.execute(f"PRAGMA user_version = {_CACHE_SCHEMA}")
    return db


_CACHE_COLS = ("sid", "seq", "rev", "pinned", "pa", "ea", "smid", "sik", "sender", "text", "att")


def _cache_load(db, feed_id: str) -> tuple[dict[str, dict], int]:
    """Every cached post of `feed_id`, by slot id, and the sync cursor."""
    posts: dict[str, dict] = {}
    rows = db.execute(
        f"SELECT {', '.join(_CACHE_COLS)} FROM posts WHERE feed_id = ?",
        (feed_id,),
    )
    for row in rows:
        post = dict(zip(_CACHE_COLS, row))
        post["pinned"] = bool(post["pinned"])
        try:
            post["att"] = json.loads(post["att"])
        except ValueError:
            post["att"] = []
        posts[post["sid"]] = post
    cur = db.execute(
        "SELECT cursor FROM cursors WHERE feed_id = ?",
        (feed_id,),
    ).fetchone()
    return posts, int(cur[0]) if cur else 0


def _cache_apply(
    db,
    feed_id: str,
    *,
    put: list[dict] | tuple = (),
    remove: list[str] | tuple = (),
    cursor: int | None = None,
) -> None:
    """Apply one sync step in one transaction: all of it lands or none does.

    The cursor only ever moves forward."""
    with db:
        for sid in remove:
            db.execute(
                "DELETE FROM posts WHERE feed_id = ? AND sid = ?",
                (feed_id, sid),
            )
        for p in put:
            db.execute(
                "INSERT OR REPLACE INTO posts (feed_id, "
                + ", ".join(_CACHE_COLS)
                + ") VALUES (?"
                + ", ?" * len(_CACHE_COLS)
                + ")",
                (
                    feed_id,
                    p["sid"],
                    int(p["seq"]),
                    int(p["rev"]),
                    1 if p["pinned"] else 0,
                    int(p["pa"]),
                    int(p["ea"]),
                    p["smid"],
                    p["sik"],
                    p["sender"],
                    p["text"],
                    json.dumps(p["att"], separators=(",", ":")),
                ),
            )
        if cursor is not None:
            cur = db.execute(
                "SELECT cursor FROM cursors WHERE feed_id = ?",
                (feed_id,),
            ).fetchone()
            if cur is None or cursor > int(cur[0]):
                db.execute(
                    "INSERT OR REPLACE INTO cursors (feed_id, cursor) VALUES (?, ?)",
                    (feed_id, int(cursor)),
                )


def _cache_drop() -> None:
    """Delete the feed cache (this device left or changed channel)."""
    base = _cache_path()
    for p in (base, base.with_name(base.name + "-journal")):
        try:
            p.unlink()
        except OSError:
            pass


def _cached_post(post: dict, row: dict) -> dict:
    """The cache's form of a verified post plus the relay row that listed it."""
    return {
        "sid": post["sid"],
        "rev": int(post["rev"]),
        "seq": int(row.get("seq") or 0),
        "pinned": bool(row.get("pinned")),
        "pa": int(post["pa"]),
        "ea": int(post["ea"]),
        "smid": post["smid"],
        "sik": post["sik"],
        "sender": post["sender"],
        "text": post["text"],
        "att": list(post["att"]),
    }


def _sync_rows(
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    rows: list,
    cursor: int,
    held: dict[str, dict],
) -> tuple[list[dict], list[str], int, bool]:
    """Turn a page of relay rows into one cache step.

    `held` is what the device has now (slot id -> cached post). Returns
    (put, remove, cursor, complete). A deleted row removes its post. A row
    whose revision the device already holds is a pin change: no download. Any
    other row is fetched, verified and decrypted. A post that is gone by the
    time it is fetched, or that fails verification, is skipped for good.
    `complete` is False when a download failed for a reason that may pass: the
    step then stops BEFORE that row, so the cursor never moves beyond a post
    the device does not have, and the next sync starts there again.

    NomnomAuthError and NomnomRateLimited propagate: retrying cannot help.
    """
    put: dict[str, dict] = {}
    remove: set[str] = set()
    refreshed = False
    complete = True
    for row in rows:
        sid = row.get("post_id")
        seq = int(row.get("seq") or 0)
        if not sid or seq <= cursor:
            continue
        if row.get("deleted"):
            put.pop(sid, None)
            remove.add(sid)
            cursor = seq
            continue
        rev = int(row.get("rev") or 1)
        have = put.get(sid) or (None if sid in remove else held.get(sid))
        if have is not None and have["rev"] == rev:
            put[sid] = {**have, "pinned": bool(row.get("pinned")), "seq": seq}
            cursor = seq
            continue
        try:
            post = _fetch_post(
                feed=feed,
                relay=relay,
                auth_key=auth_key,
                feed_key=feed_key,
                post_id=sid,
                rev=rev,
            )
            if post is not None and post["sender"] == "(unknown)" and not refreshed:
                # Written by a device that joined after the roster was cached.
                refreshed = True
                if _refresh_roster(feed, relay, auth_key) is not None:
                    post["sender"] = _post_sender_name(feed, post)
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomTransportError:
            complete = False
            break
        except NomnomError:
            cursor = seq  # tampered or spoofed: never going to open
            continue
        if post is not None:
            remove.discard(sid)
            put[sid] = _cached_post(post, row)
        cursor = seq
    return list(put.values()), sorted(remove), cursor, complete


def _feed_sync(
    feed: Feed, db, posts: dict[str, dict], cursor: int, *, wait_ms: int = 0
) -> tuple[int, bool]:
    """Bring `posts` (and the cache behind it) up to date with the relay.

    Asks for changes after `cursor` until the relay has no more. Mutates
    `posts` in place. Returns (cursor, complete); see `_sync_rows` for what an
    incomplete sync means. Raises NomnomError if the relay cannot be reached.
    With `wait_ms`, the first request waits that long for something to change
    (for `feed --watch`).
    """
    relay, auth_key, feed_key = _feed_ctx(feed)
    if _refresh_roster(feed, relay, auth_key) is not None:
        _persist_members_cache(feed)
    while True:
        rows = _relay_list_posts(relay, feed.feed_id, auth_key, since_seq=cursor, wait_ms=wait_ms)
        wait_ms = 0
        if not rows:
            return cursor, True
        put, remove, new_cursor, complete = _sync_rows(
            feed,
            relay,
            auth_key,
            feed_key,
            rows,
            cursor,
            posts,
        )
        _cache_apply(db, feed.feed_id, put=put, remove=remove, cursor=new_cursor)
        for sid in remove:
            posts.pop(sid, None)
        for p in put:
            posts[p["sid"]] = p
        if not complete or new_cursor == cursor:
            return new_cursor, complete
        cursor = new_cursor


# ========== nomnom/feed.py ==========
# Feed actions and formatting shared by the CLI and the TUI.

def _feed_edit(feed: Feed, post: dict, text: str) -> None:
    """Replace a post's text, keeping its attachments and when it was posted.

    The new revision is signed by this device. The relay refuses it if the
    post was changed elsewhere first (NomnomError, "changed on another
    device")."""
    if not text and not post["att"]:
        raise NomnomError("a post needs text or a file. delete it instead.")
    relay, auth_key, feed_key = _feed_ctx(feed)
    ident = _load_identity()
    rev = int(post["rev"]) + 1
    try:
        blob = feed_seal(
            feed_key=feed_key,
            feed_id=feed.feed_id,
            post_id=post["sid"],
            sender_member_id=feed.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text=text,
            attachments=post["att"],
            rev=rev,
            posted_at=int(post["pa"]),
            edited_at=max(int(time.time()), int(post["pa"])),
        )
    except ValueError as e:
        raise NomnomError(str(e)) from e
    _relay_put_post(relay, feed.feed_id, auth_key, post["sid"], blob, rev)


def _feed_set_pinned(feed: Feed, post: dict, pinned: bool) -> None:
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_set_pinned(relay, feed.feed_id, auth_key, post["sid"], pinned)


def _feed_delete(feed: Feed, post: dict) -> None:
    """Delete a post and its attachments from the relay, for every device."""
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_post(relay, feed.feed_id, auth_key, post["sid"])


def _feed_save_attachments(feed: Feed, post: dict, dest: Path) -> list[Path]:
    """Download, verify and write a post's attachments into `dest`.

    Existing files are never overwritten (a numbered name is picked)."""
    relay, auth_key, feed_key = _feed_ctx(feed)
    saved: list[Path] = []
    for att in post["att"]:
        data = _fetch_attachment(
            feed=feed,
            relay=relay,
            auth_key=auth_key,
            feed_key=feed_key,
            post_id=post["sid"],
            attachment=att,
        )
        if data is None:
            raise NomnomError(f"{att['fn']!r} is no longer on the relay.")
        out = _pick_decrypted_path(dest, _safe_filename(att["fn"]))
        out.write_bytes(data)
        saved.append(out)
    return saved


def _feed_sorted(posts) -> list[dict]:
    """Pinned posts first, then newest first by when each was written.

    Posts written in the same second fall back to the relay's order."""
    return sorted(
        posts,
        key=lambda p: (not p["pinned"], -int(p["pa"]), -int(p["seq"]), p["sid"]),
    )


def _feed_filter(posts: list[dict], query: str) -> list[dict]:
    """Posts matching every word of `query` (case-insensitive): each word must
    appear in the text, a file name or the author's name. Same rule as the
    web app."""
    words = query.lower().split()
    if not words:
        return list(posts)
    out = []
    for p in posts:
        hay = "\n".join([p["text"], p["sender"], *(a["fn"] for a in p["att"])]).lower()
        if all(w in hay for w in words):
            out.append(p)
    return out


def _fmt_when(ts: int, now: float | None = None) -> str:
    """Local date and time; the year only when it is not this year."""
    t = datetime.fromtimestamp(ts)
    this_year = datetime.fromtimestamp(time.time() if now is None else now).year
    return t.strftime("%m-%d %H:%M" if t.year == this_year else "%Y-%m-%d %H:%M")


def _post_summary(post: dict) -> str:
    """One line standing for a post in a list: its first line of text, else
    its file names."""
    for line in post["text"].splitlines():
        if line.strip():
            first = line.strip()
            break
    else:
        first = ", ".join(a["fn"] for a in post["att"]) or "(empty)"
        return first
    if post["att"]:
        n = len(post["att"])
        first += f"  [{n} file{'' if n == 1 else 's'}]"
    return first


_SHORT_ID_LEN = 6


def _short_id(post_id: str) -> str:
    """The few characters of a post's id that `nomnom feed` prints and the
    edit / pin / delete / save commands accept. Leading dashes are dropped so
    the id never looks like a command-line option."""
    return post_id.lstrip("-")[:_SHORT_ID_LEN]


def _find_post(posts, ref: str) -> dict:
    """The one post whose id starts with `ref`. Raises NomnomError if there is
    none, or more than one."""
    ref = ref.strip().lstrip("-")
    if len(ref) < 4:
        raise NomnomError("give at least 4 characters of the post's id (see `nomnom feed`).")
    hits = [p for p in posts if p["sid"].lstrip("-").startswith(ref)]
    if not hits:
        raise NomnomError(f"no post has an id starting with {ref!r}. run `nomnom feed` for ids.")
    if len(hits) > 1:
        raise NomnomError(f"{len(hits)} posts have ids starting with {ref!r}. give more of it.")
    return hits[0]


def _iso(ts: int) -> str:
    """A timestamp as local ISO 8601 with its UTC offset."""
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _post_record(post: dict, feed: Feed) -> dict:
    """A post as plain data, for `feed --json` and `export`."""
    return {
        "id": post["sid"],
        "author": post["sender"],
        "mine": post["smid"] == feed.member_id,
        "created": _iso(post["pa"]),
        "edited": _iso(post["ea"]) if post["ea"] else None,
        "pinned": bool(post["pinned"]),
        "text": post["text"],
        "attachments": [
            {"name": a["fn"], "size": a["fs"], "type": a.get("mime") or ""} for a in post["att"]
        ],
    }


def _post_lines(post: dict, feed: Feed, *, now: float | None = None) -> list[str]:
    """A post printed in full, for `nomnom feed`."""
    who = "you" if post["smid"] == feed.member_id else post["sender"]
    head = f"{_short_id(post['sid'])}  {_fmt_when(post['pa'], now)}  {who}"
    if post["ea"]:
        head += "  (edited)"
    if post["pinned"]:
        head += "  [pinned]"
    lines = [head]
    lines += ["  " + ln for ln in post["text"].splitlines()]
    lines += [f"  + {a['fn']} ({_fmt_size(a['fs'])})" for a in post["att"]]
    return lines


# ========== nomnom/bundler/gitcmds.py ==========
# `nomnom commit` and `nomnom pr`.

def cmd_commit(repo: str, destination: Destination = Destination.FILE) -> int:
    root, repo_name = _resolve_git_repo(repo)

    _, staged_diff, _ = _run(["git", "diff", "--staged"], root)
    _, unstaged_diff, _ = _run(["git", "diff"], root)
    if not staged_diff.strip() and not unstaged_diff.strip():
        raise NomnomError("nothing to commit (no staged or unstaged changes).")

    branch = _current_branch(root)
    branch_label = branch if branch else _short_sha(root)

    _, status, _ = _run(["git", "status", "--porcelain=v1"], root)
    _, staged_stat, _ = _run(["git", "diff", "--staged", "--stat"], root)
    _, unstaged_stat, _ = _run(["git", "diff", "--stat"], root)
    _, untracked, _ = _run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        root,
    )
    _, recent_commits, _ = _run(["git", "log", "-n", "20"], root)

    diff_summary_parts: list[str] = []
    if staged_stat.strip():
        diff_summary_parts.append("# staged\n" + staged_stat.rstrip())
    if unstaged_stat.strip():
        diff_summary_parts.append("# unstaged\n" + unstaged_stat.rstrip())
    diff_summary = "\n\n".join(diff_summary_parts)

    sections: list[tuple[str, str]] = []
    sections.append(("git_status", status.rstrip() or "(clean)"))
    if diff_summary:
        sections.append(("diff_summary", diff_summary))
    if staged_diff.strip():
        sections.append(("staged_diff", staged_diff.rstrip()))
    if unstaged_diff.strip():
        sections.append(("unstaged_diff", unstaged_diff.rstrip()))
    if untracked.strip():
        sections.append(("untracked", untracked.rstrip()))
    if recent_commits.strip():
        sections.append(("recent_commits", recent_commits.rstrip()))

    changed = _changed_files(root, base=None)
    tree = render_ascii_tree(changed, repo_name) if changed else None

    return _emit_git_bundle(
        repo_name,
        "commit",
        branch_label,
        sections,
        tree,
        destination,
    )


def cmd_pr(repo: str, base: str | None, destination: Destination = Destination.FILE) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    branch = _current_branch(root)
    if branch is None:
        raise NomnomError("HEAD is detached; check out a branch before running pr.")

    if base is None:
        base = _default_base_branch(root)

    rc, log_out, log_err = _run(["git", "log", f"{base}...HEAD"], root)
    if rc != 0:
        raise NomnomError(f"git log {base}...HEAD failed: {log_err.strip()}")
    _, diff_stat, _ = _run(["git", "diff", f"{base}...HEAD", "--stat"], root)
    _, diff_full, _ = _run(["git", "diff", f"{base}...HEAD"], root)

    pr_rc, pr_view, _ = _run(
        ["gh", "pr", "view", "--json", "number,url,title,body,headRefName,baseRefName"],
        root,
    )
    existing_pr_section: str
    pr_url: str | None = None
    if pr_rc == 0 and pr_view.strip():
        try:
            data = json.loads(pr_view)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            pr_url = data.get("url")
            existing_pr_section = (
                f"#{data.get('number', '?')}: {data.get('title', '')}\n"
                f"url:  {data.get('url', '')}\n"
                f"head: {data.get('headRefName', '')}\n"
                f"base: {data.get('baseRefName', '')}\n\n"
                f"{(data.get('body') or '').rstrip()}"
            )
        else:
            existing_pr_section = "none"
    else:
        existing_pr_section = "none"

    _, merged_json, _ = _run(
        ["gh", "pr", "list", "--state", "merged", "--limit", "10", "--json", "title,body"],
        root,
    )
    merged_lines: list[str] = []
    if merged_json.strip():
        try:
            merged = json.loads(merged_json)
        except json.JSONDecodeError:
            merged = []
        for item in merged or []:
            title = (item.get("title") or "").strip()
            body = (item.get("body") or "").strip()
            if len(body) > 500:
                body = body[:500] + "…"
            merged_lines.append(f"## {title}\n{body}".rstrip())
    recent_merged = "\n\n".join(merged_lines) if merged_lines else "(none)"

    branch_info = f"branch: {branch}\nbase:   {base}"
    if pr_url:
        branch_info += f"\npr:     {pr_url}"

    sections: list[tuple[str, str]] = [
        ("branch_info", branch_info),
        ("commits_since_base", log_out.rstrip() or "(none)"),
    ]
    if diff_stat.strip():
        sections.append(("diff_summary", diff_stat.rstrip()))
    if diff_full.strip():
        sections.append(("diff", diff_full.rstrip()))
    sections.append(("existing_pr", existing_pr_section))
    sections.append(("recent_merged_prs", recent_merged))

    changed = _changed_files(root, base=base)
    tree = render_ascii_tree(changed, repo_name) if changed else None

    return _emit_git_bundle(
        repo_name,
        "pr",
        branch,
        sections,
        tree,
        destination,
    )


# ========== nomnom/bundler/items.py ==========
# `nomnom item`: bundle a PR, issue, discussion, commit, release or run.

# ---------- item: pr (formerly review) ----------

_PR_TIMELINE_KEEP = frozenset(
    {
        "review_requested",
        "assigned",
        "unassigned",
        "ready_for_review",
        "convert_to_draft",
        "merged",
        "closed",
        "reopened",
        "head_ref_force_pushed",
    }
)

_PR_REVIEW_THREADS_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      reviewThreads(first: 100) {
        nodes {
          isResolved
          isOutdated
          path
          line
          comments(first: 50) {
            nodes {
              author { login }
              body
              createdAt
            }
          }
        }
      }
    }
  }
}
"""


def _kv_block(pairs: list[tuple[str, str]]) -> str:
    """Render aligned `key: value` lines.

    The value column is computed from the longest key, so adding a field can't
    silently misalign the block the way the old hand-counted padding could."""
    width = max((len(k) for k, _ in pairs), default=0)
    return "\n".join(f"{k + ':':<{width + 1}} {v}" for k, v in pairs)


def _format_pr_meta(pr: dict) -> str:
    author = ((pr.get("author") or {}).get("login")) or "?"
    labels = ", ".join(l.get("name", "") for l in (pr.get("labels") or []) if l) or "(none)"
    milestone = ((pr.get("milestone") or {}).get("title")) or "(none)"
    return _kv_block(
        [
            ("number", f"#{pr.get('number', '?')}"),
            ("title", pr.get("title", "")),
            ("url", pr.get("url", "")),
            ("author", f"@{author}"),
            ("state", pr.get("state", "?")),
            ("draft", "true" if pr.get("isDraft") else "false"),
            ("head", pr.get("headRefName", "")),
            ("base", pr.get("baseRefName", "")),
            ("labels", labels),
            ("milestone", milestone),
            ("created", pr.get("createdAt", "")),
            ("updated", pr.get("updatedAt", "")),
        ]
    )


def _format_linked_issues(issues: list) -> str:
    if not issues:
        return ""
    lines: list[str] = []
    for it in issues:
        num = it.get("number", "?")
        title = (it.get("title") or "").strip()
        url = it.get("url") or ""
        state = it.get("state")
        head = f"#{num}"
        if state:
            head += f" [{state}]"
        line = f"{head}: {title}".rstrip()
        if url:
            line += f"  {url}"
        lines.append(line)
    return "\n".join(lines)


def _format_commits(commits: list) -> str:
    if not commits:
        return ""
    lines: list[str] = []
    for c in commits:
        sha = (c.get("oid") or "")[:7]
        head = (c.get("messageHeadline") or "").strip()
        lines.append(f"{sha}  {head}".rstrip())
    return "\n".join(lines)


def _format_diff_summary(files: list) -> str:
    if not files:
        return ""
    width = max((len(f.get("path", "")) for f in files), default=0)
    lines: list[str] = []
    total_add = total_del = 0
    for f in files:
        path = f.get("path", "")
        add = int(f.get("additions") or 0)
        rem = int(f.get("deletions") or 0)
        total_add += add
        total_del += rem
        lines.append(f"{path:<{width}}  +{add}  -{rem}")
    lines.append(f"total: {len(files)} files, +{total_add} -{total_del}")
    return "\n".join(lines)


def _format_comment_blocks(items: list, head_fn) -> str:
    """Render `## <header>\\n<body-or-(no body)>` blocks joined by blank lines.

    Shared by the review/issue-comment/commit-comment formatters, which differ
    only in how each block's header line is built (passed as `head_fn`)."""
    if not items:
        return ""
    parts: list[str] = []
    for c in items:
        body = (c.get("body") or "").rstrip()
        parts.append(head_fn(c) + "\n" + (body or "(no body)"))
    return "\n\n".join(parts)


def _format_reviews(reviews: list) -> str:
    def head(r: dict) -> str:
        login = ((r.get("user") or {}).get("login")) or "?"
        return f"## @{login} [{r.get('state') or ''}] {r.get('submitted_at') or ''}".rstrip()

    return _format_comment_blocks(reviews, head)


def _format_issue_comments(comments: list) -> str:
    def head(c: dict) -> str:
        login = ((c.get("user") or {}).get("login")) or "?"
        return f"## @{login} {c.get('created_at') or ''}".rstrip()

    return _format_comment_blocks(comments, head)


def _format_review_threads(graphql_result: dict) -> str:
    try:
        threads = graphql_result["data"]["repository"]["pullRequest"]["reviewThreads"]["nodes"]
    except (KeyError, TypeError):
        return ""
    if not threads:
        return ""

    def sort_key(t: dict) -> tuple[str, int]:
        return (t.get("path") or "", t.get("line") or 0)

    parts: list[str] = []
    for t in sorted(threads, key=sort_key):
        path = t.get("path") or "?"
        line = t.get("line")
        line_label = str(line) if line is not None else "?"
        tags: list[str] = []
        if t.get("isResolved"):
            tags.append("[resolved]")
        if t.get("isOutdated"):
            tags.append("[outdated]")
        head = f"## {path}:{line_label}"
        if tags:
            head += "  " + " ".join(tags)
        comments = ((t.get("comments") or {}).get("nodes")) or []
        comment_lines: list[str] = []
        for c in comments:
            login = ((c.get("author") or {}).get("login")) or "?"
            when = c.get("createdAt") or ""
            body = (c.get("body") or "").rstrip()
            if body:
                first, *rest = body.split("\n")
                comment_lines.append(f"- @{login} {when}: {first}")
                for line_b in rest:
                    comment_lines.append(f"  {line_b}")
            else:
                comment_lines.append(f"- @{login} {when}: (no body)")
        parts.append(head + "\n" + "\n".join(comment_lines))
    return "\n\n".join(parts)


_ISSUE_TIMELINE_KEEP = frozenset(
    {
        "assigned",
        "unassigned",
        "labeled",
        "unlabeled",
        "milestoned",
        "demilestoned",
        "renamed",
        "cross-referenced",
        "referenced",
        "closed",
        "reopened",
        "locked",
        "unlocked",
        "pinned",
        "unpinned",
        "transferred",
        "moved_columns_in_project",
        "added_to_project",
        "removed_from_project",
    }
)


def _format_timeline(events: list, keep: frozenset[str]) -> str:
    if not events:
        return ""
    lines: list[str] = []
    for ev in events:
        kind = ev.get("event")
        if kind not in keep:
            continue
        actor = ((ev.get("actor") or {}).get("login")) or "?"
        when = ev.get("created_at") or ""
        suffix = ""
        if kind == "review_requested":
            req = ev.get("requested_reviewer") or ev.get("requested_team") or {}
            who = req.get("login") or req.get("name") or "?"
            suffix = f": requested @{who}"
        elif kind in ("assigned", "unassigned"):
            who = ((ev.get("assignee") or {}).get("login")) or "?"
            suffix = f": @{who}"
        elif kind in ("labeled", "unlabeled"):
            label = ((ev.get("label") or {}).get("name")) or "?"
            suffix = f": {label}"
        elif kind in ("milestoned", "demilestoned"):
            title = ((ev.get("milestone") or {}).get("title")) or "?"
            suffix = f": {title}"
        elif kind == "renamed":
            ren = ev.get("rename") or {}
            suffix = f": {ren.get('from', '?')!r} -> {ren.get('to', '?')!r}"
        elif kind == "cross-referenced":
            src = (ev.get("source") or {}).get("issue") or {}
            num = src.get("number")
            ttl = src.get("title") or ""
            url = src.get("html_url") or ""
            suffix = f": #{num} {ttl}  {url}".rstrip()
        elif kind == "referenced":
            sha = (ev.get("commit_id") or "")[:7]
            url = ev.get("commit_url") or ""
            suffix = f": commit {sha}  {url}".rstrip()
        elif kind == "head_ref_force_pushed":
            before = (ev.get("before") or "")[:7]
            after = (ev.get("after") or "")[:7]
            if before or after:
                suffix = f": {before} -> {after}"
        lines.append(f"{when}  {kind} by @{actor}{suffix}")
    return "\n".join(lines)


def _format_checks(checks: list) -> str:
    if not checks:
        return ""
    width = max((len(c.get("name", "")) for c in checks), default=0)
    lines: list[str] = []
    for c in checks:
        name = c.get("name", "")
        state = c.get("state") or c.get("bucket") or "?"
        wf = c.get("workflow") or ""
        link = c.get("link") or ""
        lines.append(f"{state:<10} {name:<{width}}  {wf}  {link}".rstrip())
    return "\n".join(lines)


def _section(name: str, body: str) -> tuple[str, str]:
    return name, body if body else "(none)"


def cmd_item_pr(
    repo: str,
    pr_number: int | None,
    include_diff: bool,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    if pr_number is None:
        rc, view_out, err = _run(
            ["gh", "pr", "view", "--json", "number", "-q", ".number"],
            root,
        )
        if rc != 0 or not view_out.strip():
            raise NomnomError("no PR found for current branch; pass a PR number explicitly")
        try:
            pr_number = int(view_out.strip())
        except ValueError as e:
            raise NomnomError(f"gh pr view returned non-numeric: {view_out.strip()!r}") from e

    _require_positive("pr number", pr_number)

    owner, name = _resolve_owner_repo(root)

    fields = (
        "number,url,title,body,author,state,headRefName,baseRefName,"
        "labels,milestone,isDraft,createdAt,updatedAt,commits,files,"
        "closingIssuesReferences"
    )
    rc, pr_view, err = _run(
        ["gh", "pr", "view", str(pr_number), "--json", fields],
        root,
    )
    if rc != 0:
        raise NomnomError(f"gh pr view #{pr_number} failed: {err.strip() or 'unknown error'}")
    try:
        pr = json.loads(pr_view) if pr_view.strip() else {}
    except json.JSONDecodeError as e:
        raise NomnomError(f"gh pr view returned invalid json: {e}") from e

    issue_comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{pr_number}/comments",
                "--paginate",
            ],
        )
        or []
    )

    reviews = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/pulls/{pr_number}/reviews",
                "--paginate",
            ],
        )
        or []
    )

    threads_result = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={pr_number}",
                "-f",
                f"query={_PR_REVIEW_THREADS_QUERY}",
            ],
        )
        or {}
    )

    timeline = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{pr_number}/timeline",
                "--paginate",
            ],
        )
        or []
    )

    _, checks_json, _ = _run(
        ["gh", "pr", "checks", str(pr_number), "--json", "bucket,name,state,workflow,link"],
        root,
    )
    try:
        checks = json.loads(checks_json) if checks_json.strip() else []
    except json.JSONDecodeError:
        checks = []

    diff_full = ""
    if include_diff:
        _, diff_full, _ = _run(
            ["gh", "pr", "diff", str(pr_number)],
            root,
        )

    sections: list[tuple[str, str]] = [
        _section("pr_meta", _format_pr_meta(pr)),
        _section("pr_body", (pr.get("body") or "").rstrip()),
        _section(
            "linked_issues",
            _format_linked_issues(pr.get("closingIssuesReferences") or []),
        ),
        _section("commits", _format_commits(pr.get("commits") or [])),
        _section("diff_summary", _format_diff_summary(pr.get("files") or [])),
    ]
    if include_diff:
        sections.append(_section("diff", diff_full.rstrip()))
    sections.extend(
        [
            _section("reviews", _format_reviews(reviews)),
            _section("issue_comments", _format_issue_comments(issue_comments)),
            _section("review_comments", _format_review_threads(threads_result)),
            _section("timeline", _format_timeline(timeline, _PR_TIMELINE_KEEP)),
            _section("checks", _format_checks(checks)),
        ]
    )

    changed = sorted({f.get("path") or "" for f in (pr.get("files") or []) if f.get("path")})
    tree = render_ascii_tree(changed, repo_name) if changed else None

    branch_label = f"pr-{pr_number}"
    return _emit_git_bundle(
        repo_name,
        "pr",
        branch_label,
        sections,
        tree,
        destination,
        item_id=str(pr_number),
    )


# ---------- item: shared helpers ----------


def _require_positive(label: str, n: int) -> None:
    """Guard an item id; `label` names the kind (e.g. 'pr number', 'run id')."""
    if n <= 0:
        raise NomnomError(f"{label} must be positive, got {n}")


def _resolve_owner_repo(root: Path) -> tuple[str, str]:
    rc, owner_repo, err = _run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        root,
    )
    owner_repo = owner_repo.strip()
    if rc != 0 or "/" not in owner_repo:
        raise NomnomError(
            f"could not resolve gh repo: {err.strip() or owner_repo or 'unknown error'}"
        )
    owner, name = owner_repo.split("/", 1)
    return owner, name


def _gh_api_json(root: Path, args: list[str]) -> Any:
    rc, out, err = _run(args, root)
    if rc != 0:
        msg = err.strip() or out.strip() or "(no error message)"
        print(
            f"warn: {' '.join(args[:3])} … exited {rc}: {msg}",
            file=sys.stderr,
        )
        return None
    if not out.strip():
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


# ---------- item: issue ----------


_ISSUE_LINKED_PRS_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    issue(number: $number) {
      closedByPullRequestsReferences(first: 30, includeClosedPrs: true) {
        nodes { number title url state }
      }
    }
  }
}
"""


def _format_issue_meta(issue: dict) -> str:
    user = ((issue.get("user") or {}).get("login")) or "?"
    labels = (
        ", ".join(
            (l.get("name") if isinstance(l, dict) else l) or "" for l in (issue.get("labels") or [])
        )
        or "(none)"
    )
    assignees = (
        ", ".join(f"@{(a.get('login') or '?')}" for a in (issue.get("assignees") or [])) or "(none)"
    )
    milestone = ((issue.get("milestone") or {}).get("title")) or "(none)"
    return _kv_block(
        [
            ("number", f"#{issue.get('number', '?')}"),
            ("title", issue.get("title", "")),
            ("url", issue.get("html_url", "")),
            ("author", f"@{user}"),
            ("state", issue.get("state", "?")),
            ("labels", labels),
            ("milestone", milestone),
            ("assignees", assignees),
            ("created", issue.get("created_at", "")),
            ("updated", issue.get("updated_at", "")),
        ]
    )


def cmd_item_issue(
    repo: str,
    issue_number: int,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    _require_positive("issue number", issue_number)

    owner, name = _resolve_owner_repo(root)

    issue = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/issues/{issue_number}",
        ],
    )
    if not isinstance(issue, dict) or not issue:
        raise NomnomError(f"gh api /issues/{issue_number} returned no data")
    if isinstance(issue.get("pull_request"), dict):
        raise NomnomError(f"#{issue_number} is a pull request; use `nomnom item pr {issue_number}`")

    comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{issue_number}/comments",
                "--paginate",
            ],
        )
        or []
    )

    timeline = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{issue_number}/timeline",
                "--paginate",
            ],
        )
        or []
    )

    linked_data = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={issue_number}",
                "-f",
                f"query={_ISSUE_LINKED_PRS_QUERY}",
            ],
        )
        or {}
    )
    try:
        linked_prs = (
            (linked_data["data"]["repository"]["issue"]["closedByPullRequestsReferences"]["nodes"])
            or []
        )
    except (KeyError, TypeError):
        linked_prs = []

    sections: list[tuple[str, str]] = [
        _section("issue_meta", _format_issue_meta(issue)),
        _section("issue_body", (issue.get("body") or "").rstrip()),
        _section("linked_prs", _format_linked_issues(linked_prs)),
        _section("issue_comments", _format_issue_comments(comments)),
        _section("timeline", _format_timeline(timeline, _ISSUE_TIMELINE_KEEP)),
    ]

    branch_label = f"issue-{issue_number}"
    return _emit_git_bundle(
        repo_name,
        "issue",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(issue_number),
    )


# ---------- item: discussion ----------


_DISCUSSION_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    discussion(number: $number) {
      number
      title
      url
      author { login }
      createdAt
      updatedAt
      category { name }
      labels(first: 20) { nodes { name } }
      body
      answer { id author { login } body createdAt }
      comments(first: 50) {
        nodes {
          id
          author { login }
          body
          createdAt
          replies(first: 20) {
            nodes {
              author { login }
              body
              createdAt
            }
          }
        }
      }
    }
  }
}
"""


def _format_discussion_meta(d: dict) -> str:
    author = ((d.get("author") or {}).get("login")) or "?"
    category = ((d.get("category") or {}).get("name")) or "(none)"
    labels = (
        ", ".join(n.get("name") or "" for n in ((d.get("labels") or {}).get("nodes") or []))
        or "(none)"
    )
    return _kv_block(
        [
            ("number", f"#{d.get('number', '?')}"),
            ("title", d.get("title", "")),
            ("url", d.get("url", "")),
            ("author", f"@{author}"),
            ("category", category),
            ("labels", labels),
            ("created", d.get("createdAt", "")),
            ("updated", d.get("updatedAt", "")),
        ]
    )


def _format_discussion_comments(d: dict) -> str:
    nodes = ((d.get("comments") or {}).get("nodes")) or []
    if not nodes:
        return ""
    answer = d.get("answer") or {}
    answer_id = answer.get("id") if isinstance(answer, dict) else None
    parts: list[str] = []
    for c in nodes:
        login = ((c.get("author") or {}).get("login")) or "?"
        when = c.get("createdAt") or ""
        body = (c.get("body") or "").rstrip()
        tag = "  [answer]" if c.get("id") == answer_id and answer_id else ""
        head = f"## @{login} {when}{tag}".rstrip()
        parts.append(head + "\n" + (body if body else "(no body)"))
        replies = ((c.get("replies") or {}).get("nodes")) or []
        for r in replies:
            r_login = ((r.get("author") or {}).get("login")) or "?"
            r_when = r.get("createdAt") or ""
            r_body = (r.get("body") or "").rstrip()
            indented = "\n".join("    " + line for line in (r_body or "(no body)").split("\n"))
            parts.append(f"    > @{r_login} {r_when}\n{indented}")
    return "\n\n".join(parts)


def _format_discussion_answer(d: dict) -> str:
    answer = d.get("answer")
    if not isinstance(answer, dict) or not answer:
        return ""
    login = ((answer.get("author") or {}).get("login")) or "?"
    when = answer.get("createdAt") or ""
    body = (answer.get("body") or "").rstrip()
    return f"@{login} {when}\n{body if body else '(no body)'}"


def cmd_item_discussion(
    repo: str,
    discussion_number: int,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    _require_positive("discussion number", discussion_number)

    owner, name = _resolve_owner_repo(root)

    result = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={discussion_number}",
                "-f",
                f"query={_DISCUSSION_QUERY}",
            ],
        )
        or {}
    )
    try:
        d = result["data"]["repository"]["discussion"]
    except (KeyError, TypeError):
        d = None
    if not isinstance(d, dict) or not d:
        raise NomnomError(
            f"discussion #{discussion_number} not found (or discussions are disabled for this repo)"
        )

    sections: list[tuple[str, str]] = [
        _section("discussion_meta", _format_discussion_meta(d)),
        _section("discussion_body", (d.get("body") or "").rstrip()),
        _section("answer", _format_discussion_answer(d)),
        _section("comments", _format_discussion_comments(d)),
    ]

    branch_label = f"discussion-{discussion_number}"
    return _emit_git_bundle(
        repo_name,
        "discussion",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(discussion_number),
    )


# ---------- item: commit ----------


_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def _format_commit_meta(commit: dict) -> str:
    sha = commit.get("sha", "?")
    info = commit.get("commit") or {}
    author = info.get("author") or {}
    committer = info.get("committer") or {}
    parents = (
        ", ".join((p.get("sha", "") or "")[:7] for p in (commit.get("parents") or [])) or "(none)"
    )
    stats = commit.get("stats") or {}
    return _kv_block(
        [
            ("sha", sha),
            ("short", sha[:7] if sha != "?" else "?"),
            ("url", commit.get("html_url", "")),
            ("author", f"{author.get('name', '?')} <{author.get('email', '')}>"),
            ("authored", author.get("date", "")),
            ("committer", f"{committer.get('name', '?')} <{committer.get('email', '')}>"),
            ("committed", committer.get("date", "")),
            ("parents", parents),
            (
                "stats",
                f"+{stats.get('additions', 0)} -{stats.get('deletions', 0)} "
                f"({stats.get('total', 0)})",
            ),
        ]
    )


def _format_commit_comments(comments: list) -> str:
    def head(c: dict) -> str:
        login = ((c.get("user") or {}).get("login")) or "?"
        when = c.get("created_at") or ""
        path = c.get("path") or ""
        line = c.get("line") or c.get("position")
        if path:
            return f"## {path}:{line if line is not None else '?'}  @{login} {when}".rstrip()
        return f"## @{login} {when}".rstrip()

    return _format_comment_blocks(comments, head)


def _commit_diff(root: Path, owner: str, name: str, sha: str) -> str:
    rc, out, _ = _run(["git", "show", "--format=", sha], root)
    if rc == 0:
        return out
    rc, out, _ = _run(
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/commits/{sha}",
            "-H",
            "Accept: application/vnd.github.diff",
        ],
        root,
    )
    return out if rc == 0 else ""


def cmd_item_commit(
    repo: str,
    sha: str,
    include_diff: bool,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    sha = sha.strip()
    if not _COMMIT_SHA_RE.match(sha):
        raise NomnomError(f"commit sha must be 7-40 hex chars, got {sha!r}")

    owner, name = _resolve_owner_repo(root)

    commit = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/commits/{sha}",
        ],
    )
    if not isinstance(commit, dict) or not commit:
        raise NomnomError(f"gh api /commits/{sha} returned no data")

    comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/commits/{sha}/comments",
                "--paginate",
            ],
        )
        or []
    )

    files_for_summary = [
        {
            "path": f.get("filename", "") or "",
            "additions": f.get("additions", 0),
            "deletions": f.get("deletions", 0),
        }
        for f in (commit.get("files") or [])
    ]

    diff_full = ""
    if include_diff:
        diff_full = _commit_diff(root, owner, name, sha)

    message = ((commit.get("commit") or {}).get("message") or "").rstrip()

    sections: list[tuple[str, str]] = [
        _section("commit_meta", _format_commit_meta(commit)),
        _section("commit_message", message),
        _section("diff_summary", _format_diff_summary(files_for_summary)),
    ]
    if include_diff:
        sections.append(_section("diff", diff_full.rstrip()))
    sections.append(_section("commit_comments", _format_commit_comments(comments)))

    changed = sorted(
        {(f.get("filename") or "") for f in (commit.get("files") or []) if f.get("filename")}
    )
    tree = render_ascii_tree(changed, repo_name) if changed else None

    sha7 = (commit.get("sha") or sha)[:7]
    branch_label = f"commit-{sha7}"
    return _emit_git_bundle(
        repo_name,
        "commit",
        branch_label,
        sections,
        tree,
        destination,
        item_id=sha7,
    )


# ---------- item: release ----------


def _format_release_meta(rel: dict) -> str:
    author = ((rel.get("author") or {}).get("login")) or "?"
    return _kv_block(
        [
            ("tag", rel.get("tag_name", "?")),
            ("name", rel.get("name", "") or "(none)"),
            ("url", rel.get("html_url", "")),
            ("author", f"@{author}"),
            ("target", rel.get("target_commitish", "")),
            ("published", rel.get("published_at", "")),
            ("created", rel.get("created_at", "")),
            ("draft", "true" if rel.get("draft") else "false"),
            ("prerelease", "true" if rel.get("prerelease") else "false"),
        ]
    )


def _format_release_assets(assets: list) -> str:
    if not assets:
        return ""
    lines: list[str] = []
    for a in assets:
        name = a.get("name", "") or "?"
        size = a.get("size", 0) or 0
        url = a.get("browser_download_url", "") or ""
        downloads = a.get("download_count", 0) or 0
        lines.append(f"{name}  ({_fmt_size(size)})  downloads:{downloads}  {url}".rstrip())
    return "\n".join(lines)


def cmd_item_release(
    repo: str,
    tag_or_id: str,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    tag_or_id = tag_or_id.strip()
    if not tag_or_id:
        raise NomnomError("release tag must not be empty")

    owner, name = _resolve_owner_repo(root)

    encoded_tag = urllib.parse.quote(tag_or_id, safe="")
    release = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/releases/tags/{encoded_tag}",
        ],
    )
    if not isinstance(release, dict) and tag_or_id.isdigit():
        release = _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/releases/{tag_or_id}",
            ],
        )
    if not isinstance(release, dict) or not release:
        raise NomnomError(f"release {tag_or_id!r} not found")

    sections: list[tuple[str, str]] = [
        _section("release_meta", _format_release_meta(release)),
        _section("release_notes", (release.get("body") or "").rstrip()),
        _section("assets", _format_release_assets(release.get("assets") or [])),
    ]

    tag = release.get("tag_name") or tag_or_id
    branch_label = f"release-{tag}"
    return _emit_git_bundle(
        repo_name,
        "release",
        branch_label,
        sections,
        None,
        destination,
        item_id=tag,
    )


# ---------- item: workflow run / job ----------


def _format_run_meta(run: dict) -> str:
    sha = (run.get("headSha") or "")[:7]
    return _kv_block(
        [
            ("id", f"{run.get('databaseId') or run.get('id', '?')}"),
            ("number", f"{run.get('number', '?')}"),
            ("workflow", run.get("workflowName", "")),
            ("title", run.get("displayTitle", "")),
            ("url", run.get("url", "")),
            ("branch", run.get("headBranch", "")),
            ("sha", sha),
            ("event", run.get("event", "")),
            ("status", run.get("status", "")),
            ("conclusion", run.get("conclusion", "")),
            ("attempt", f"{run.get('attempt', '?')}"),
            ("created", run.get("createdAt", "")),
            ("updated", run.get("updatedAt", "")),
        ]
    )


def _format_run_jobs(jobs: list) -> str:
    if not jobs:
        return ""
    width = max((len(j.get("name", "") or "?") for j in jobs), default=0)
    lines: list[str] = []
    for j in jobs:
        name = j.get("name", "") or "?"
        status = j.get("status", "") or ""
        conclusion = j.get("conclusion", "") or ""
        url = j.get("url", "") or ""
        started = j.get("startedAt", "")
        completed = j.get("completedAt", "")
        label = conclusion or status or "?"
        lines.append(f"{label:<12} {name:<{width}}  {started} -> {completed}  {url}".rstrip())
    return "\n".join(lines)


def _format_job_meta(job: dict) -> str:
    return _kv_block(
        [
            ("id", f"{job.get('id', '?')}"),
            ("name", job.get("name", "")),
            ("run_id", f"{job.get('run_id', '?')}"),
            ("run_url", job.get("run_url", "")),
            ("url", job.get("html_url", "")),
            ("workflow", job.get("workflow_name", "")),
            ("status", job.get("status", "")),
            ("conclusion", job.get("conclusion", "")),
            ("started", job.get("started_at", "")),
            ("completed", job.get("completed_at", "")),
            ("runner", job.get("runner_name", "")),
        ]
    )


def _format_job_steps(steps: list) -> str:
    if not steps:
        return ""
    width = max((len(s.get("name", "") or "?") for s in steps), default=0)
    lines: list[str] = []
    for s in steps:
        n = s.get("name", "") or "?"
        st = s.get("status", "") or ""
        co = s.get("conclusion", "") or ""
        label = co or st or "?"
        lines.append(f"{label:<12} {n:<{width}}")
    return "\n".join(lines)


def _format_log_slice(log_text: str, max_lines_per_step: int = 200) -> str:
    if not log_text.strip():
        return ""
    groups: list[tuple[str, list[str]]] = []
    current_key: str | None = None
    for line in log_text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0]:
            key = f"{parts[0]} / {parts[1]}"
        else:
            key = current_key or "(unknown)"
        if key != current_key:
            groups.append((key, []))
            current_key = key
        groups[-1][1].append(line)

    out: list[str] = []
    for key, lines in groups:
        if len(lines) > max_lines_per_step:
            kept = lines[-max_lines_per_step:]
            out.append(f"--- {key} (last {max_lines_per_step} of {len(lines)} lines) ---")
            out.extend(kept)
        else:
            out.append(f"--- {key} ({len(lines)} lines) ---")
            out.extend(lines)
    return "\n".join(out)


def cmd_item_run(
    repo: str,
    run_id: int,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)
    _require_positive("run id", run_id)

    fields = (
        "databaseId,number,attempt,status,conclusion,event,workflowName,"
        "displayTitle,headBranch,headSha,jobs,createdAt,updatedAt,url"
    )
    rc, run_view, err = _run(
        ["gh", "run", "view", str(run_id), "--json", fields],
        root,
    )
    if rc != 0:
        raise NomnomError(f"gh run view {run_id} failed: {err.strip() or 'unknown error'}")
    try:
        run = json.loads(run_view) if run_view.strip() else {}
    except json.JSONDecodeError as e:
        raise NomnomError(f"gh run view returned invalid json: {e}") from e

    log_flag = "--log" if all_logs else "--log-failed"
    _, log_text, _ = _run(
        ["gh", "run", "view", str(run_id), log_flag],
        root,
    )
    log_section = log_text if all_logs else _format_log_slice(log_text)

    sections: list[tuple[str, str]] = [
        _section("run_meta", _format_run_meta(run)),
        _section("jobs", _format_run_jobs(run.get("jobs") or [])),
        _section("logs" if all_logs else "failed_logs", log_section),
    ]

    branch_label = f"run-{run_id}"
    return _emit_git_bundle(
        repo_name,
        "run",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(run_id),
    )


def cmd_item_job(
    repo: str,
    job_id: int,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)
    _require_positive("job id", job_id)

    owner, name = _resolve_owner_repo(root)

    job = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/actions/jobs/{job_id}",
        ],
    )
    if not isinstance(job, dict) or not job:
        raise NomnomError(f"gh api /actions/jobs/{job_id} returned no data")

    log_text = ""
    run_id = job.get("run_id")
    if run_id:
        log_flag = "--log" if all_logs else "--log-failed"
        _, log_text, _ = _run(
            ["gh", "run", "view", str(run_id), "--job", str(job_id), log_flag],
            root,
        )
    log_section = log_text if all_logs else _format_log_slice(log_text)

    sections: list[tuple[str, str]] = [
        _section("job_meta", _format_job_meta(job)),
        _section("steps", _format_job_steps(job.get("steps") or [])),
        _section("logs" if all_logs else "failed_logs", log_section),
    ]

    branch_label = f"job-{job_id}"
    return _emit_git_bundle(
        repo_name,
        "job",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(job_id),
    )


# ---------- item: dispatcher + auto-detect ----------


ITEM_KINDS = ("pr", "issue", "discussion", "commit", "release", "run", "job")


def _classify_item_id(value: str) -> str | None:
    """Infer kind from `value`'s shape. Returns None for ambiguous numeric ids."""
    value = value.strip()
    if not value:
        return None
    if _COMMIT_SHA_RE.match(value):
        return "commit"  # hex-shaped: assume commit; a rare hex tag needs `item release`
    if not value.isdigit():
        return "release"
    return None


def _probe_numeric_id(
    root: Path,
    owner: str,
    name: str,
    n: int,
) -> list[tuple[str, str]]:
    """Probe /issues/{n} and /actions/runs/{n} in parallel. Returns [(kind, label)].

    /issues/{n} serves both issues and PRs (PRs have a `pull_request` key),
    so we don't need a separate /pulls/{n} fetch.
    """
    results: dict[str, Any] = {"issue": None, "run": None}

    def _fetch(key: str, path: str) -> None:
        rc, out, _ = _run(
            ["gh", "api", f"repos/{owner}/{name}/{path}"],
            root,
        )
        if rc != 0 or not out.strip():
            return
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return
        if isinstance(data, dict):
            results[key] = data

    threads = [
        threading.Thread(target=_fetch, args=("issue", f"issues/{n}")),
        threading.Thread(target=_fetch, args=("run", f"actions/runs/{n}")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    matches: list[tuple[str, str]] = []
    issue = results["issue"]
    if isinstance(issue, dict):
        title = issue.get("title") or ""
        if isinstance(issue.get("pull_request"), dict):
            matches.append(("pr", title))
        else:
            matches.append(("issue", title))
    run = results["run"]
    if isinstance(run, dict):
        label = run.get("name") or run.get("display_title") or run.get("workflow_name") or ""
        matches.append(("run", label))
    return matches


def _parse_item_int(kind: str, ident: str) -> int:
    try:
        return int(ident)
    except (TypeError, ValueError) as e:
        raise NomnomError(f"invalid {kind} id: {ident!r}") from e


def _dispatch_item_kind(
    repo: str,
    kind: str,
    ident: str,
    include_diff: bool,
    all_logs: bool,
    destination: Destination,
) -> int:
    if kind == "pr":
        return cmd_item_pr(
            repo,
            _parse_item_int("pr", ident),
            include_diff,
            destination,
        )
    if kind == "issue":
        return cmd_item_issue(
            repo,
            _parse_item_int("issue", ident),
            destination,
        )
    if kind == "discussion":
        return cmd_item_discussion(
            repo,
            _parse_item_int("discussion", ident),
            destination,
        )
    if kind == "commit":
        return cmd_item_commit(repo, ident, include_diff, destination)
    if kind == "release":
        return cmd_item_release(repo, ident, destination)
    if kind == "run":
        return cmd_item_run(
            repo,
            _parse_item_int("run", ident),
            all_logs,
            destination,
        )
    if kind == "job":
        return cmd_item_job(
            repo,
            _parse_item_int("job", ident),
            all_logs,
            destination,
        )
    raise NomnomError(f"unknown item kind: {kind!r}")


def cmd_item(
    repo: str,
    kind_or_id: str,
    ident: str | None = None,
    include_diff: bool = False,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()

    if kind_or_id in ITEM_KINDS:
        kind = kind_or_id
        if ident is None:
            if kind == "pr":
                return cmd_item_pr(repo, None, include_diff, destination)
            raise NomnomError(f"`item {kind}` requires an id")
        return _dispatch_item_kind(
            repo,
            kind,
            ident,
            include_diff,
            all_logs,
            destination,
        )

    if ident is not None:
        raise NomnomError(f"unknown kind {kind_or_id!r}; valid: {', '.join(ITEM_KINDS)}")

    value = kind_or_id.strip()
    if not value:
        raise NomnomError("item id required")

    inferred = _classify_item_id(value)
    if inferred == "commit":
        return cmd_item_commit(repo, value, include_diff, destination)
    if inferred == "release":
        return cmd_item_release(repo, value, destination)

    if not value.isdigit():
        raise NomnomError(f"could not infer kind from {value!r}")

    n = int(value)
    root, _ = _resolve_git_repo(repo)
    owner, name = _resolve_owner_repo(root)
    matches = _probe_numeric_id(root, owner, name, n)
    if not matches:
        raise NomnomError(f"no PR, issue, or workflow run found for #{n}")
    if len(matches) > 1:
        opts = " / ".join(f"{k} (#{n}: {label})" for k, label in matches)
        raise NomnomError(
            f"ambiguous: #{n} matches multiple kinds: {opts}. "
            f"Disambiguate with `nomnom item <kind> {n}`"
        )
    kind = matches[0][0]
    return _dispatch_item_kind(
        repo,
        kind,
        value,
        include_diff,
        all_logs,
        destination,
    )


# ========== nomnom/commands.py ==========
# Channel command handlers: feed, post, relay, init, join, channel, reset, peers.

# ---------- relay + peers subcommand handlers ----------


def cmd_relay(args) -> int:
    action = getattr(args, "action", None)
    handlers = {
        "init": _cmd_relay_init,
        "test": _cmd_relay_test,
        "show": _cmd_relay_show,
        "clear": _cmd_relay_clear,
    }
    if action is None:
        sys.stderr.write(
            "usage: nomnom relay {init,test,show,clear}\n",
        )
        return 2
    return handlers[action](args)


def _wrangler_deploy_hint(secret: str) -> str:
    """The two-line `wrangler secret put / deploy` hint shown on the Worker side."""
    return (
        f"  echo {secret!r} | npx wrangler secret put NOMNOM_HMAC_SECRET\n  npx wrangler deploy\n"
    )


def _cmd_relay_init_interactive(*, allow_private: bool = False) -> dict | None:
    """First-device flow: prompt URL, generate secret, self-test, save, print wrangler commands."""
    sys.stderr.write(
        "relay URL (e.g. https://nomnom-relay.<account>.workers.dev): ",
    )
    sys.stderr.flush()
    try:
        url = input().strip()
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("\ninit cancelled.\n")
        return None
    if not url:
        sys.stderr.write("error: empty URL.\n")
        return None
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    # 9 random bytes → 12 url-safe base64 chars (~72 bits). Replaces the old
    # 6-word diceware passphrase: now that the secret is generated and
    # pasted (via `relay show --token`) instead of typed, readability stops
    # mattering and entropy density wins.
    secret = secrets.token_urlsafe(9)
    candidate = {"url": url, "secret": secret}
    rc, msg = _relay_self_test(candidate)
    if rc != 0:
        sys.stderr.write(
            f"error: {msg}\n"
            "the Worker rejected the self-test. did you push this secret to it "
            "yet? see the commands below; you can re-run `nomnom relay init` "
            "after deploying.\n",
        )
        sys.stderr.write("\non the Worker side, run:\n")
        sys.stderr.write(_wrangler_deploy_hint(secret))
        return None
    try:
        _save_relay_config(url, secret, allow_private=allow_private)
    except NomnomError as e:
        sys.stderr.write(f"error: {e}\n")
        return None
    sys.stderr.write(f"saved to {_relay_config_path()} ({msg})\n")
    sys.stderr.write("\non the Worker side, run (if you haven't already):\n")
    sys.stderr.write(_wrangler_deploy_hint(secret))
    return candidate


def _cmd_relay_init(args) -> int:
    cfg = _cmd_relay_init_interactive(
        allow_private=getattr(args, "allow_private", False),
    )
    return 0 if cfg is not None else 1


def _read_password(args, *, confirm: bool) -> str:
    """Get the channel password without it touching shell history or argv.

    Order: `--password-stdin` (first line of stdin), then $NOMNOM_PASSWORD,
    then a no-echo prompt. `confirm` asks twice at the prompt: when creating a
    channel a typo would make one nobody can join."""
    if getattr(args, "password_stdin", False):
        line = sys.stdin.readline()
        return line[:-1] if line.endswith("\n") else line
    env = os.environ.get("NOMNOM_PASSWORD")
    if env:
        return env
    if not sys.stdin.isatty():
        raise NomnomError(
            "no channel password given. pass --password-stdin, set "
            "NOMNOM_PASSWORD, or run interactively.",
        )
    try:
        password = getpass.getpass("channel password: ")
        if confirm and getpass.getpass("again, to confirm: ") != password:
            raise NomnomError("the two passwords did not match.")
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("\n")
        raise NomnomError("cancelled.") from None
    return password


def _relay_for_join(relay_url: str | None, allow_private: bool) -> dict:
    """Which relay a joining device talks to: `--relay`, else the configured
    relay.json, else the built-in default. No relay secret is involved; only
    the URL (and the private-address opt-in) matter here."""
    cfg = _load_relay_config()
    if relay_url:
        url = relay_url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
    elif cfg is not None:
        url = cfg["url"]
    else:
        url = _DEFAULT_RELAY_URL
    relay: dict = {"url": url}
    if allow_private or (cfg is not None and cfg["url"] == url and cfg.get("allow_private")):
        relay["allow_private"] = True
    _relay_split_url(url)  # validate shape before anything is derived from it
    return relay


def _store_channel(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    feed_key: bytes,
    *,
    member_id: str,
    joined_at: int,
    members: list[dict],
) -> Feed:
    """Make `feed_id` this device's one channel, replacing any other."""
    feed = Feed(
        name=_CHANNEL_NAME,
        feed_id=feed_id,
        relay_url=relay["url"],
        auth_key=auth_key.hex(),
        feed_key=feed_key.hex(),
        joined_at=joined_at,
        member_id=member_id,
        members_cache=members,
        allow_private=bool(relay.get("allow_private")),
    )
    with _config_lock():
        cfg = _load_feeds_config()
        if any(f.feed_id != feed_id for f in cfg.get("feeds") or []):
            _cache_drop()  # the cached posts belong to the channel being replaced
        cfg["feeds"] = [feed]
        cfg["default"] = _CHANNEL_NAME
        _save_feeds_config(cfg)
    return feed


def _join_hint(relay_url: str) -> str:
    """How another device joins: just `nomnom join`, plus `--relay` when the
    channel is not on the built-in default relay (the relay's host is part of
    what the password is stretched with, so it has to match)."""
    if relay_url.rstrip("/") == _DEFAULT_RELAY_URL:
        return "`nomnom join`"
    return f"`nomnom join --relay {relay_url}`"


def cmd_init(args) -> int:
    """Set up the relay (first device) and create your one permanent channel.

    Run once, on the device that owns the relay. Configures relay.json if it's
    missing, asks for a channel password, and creates the channel that password
    names. Every other device then needs only the password (`nomnom join`).
    """
    if _the_channel() is not None:
        sys.stderr.write(
            "error: a channel already exists on this device. run "
            "`nomnom channel` to see it, or `nomnom reset` to start over.\n",
        )
        return 1

    relay = _load_relay_config()
    if relay is None:
        if not sys.stdin.isatty():
            sys.stderr.write(
                "error: no relay configured, and stdin is not a tty so the "
                "setup prompts can't run. run `nomnom init` interactively on "
                "the device that owns the relay.\n",
            )
            return 1
        relay = _cmd_relay_init_interactive(
            allow_private=getattr(args, "allow_private", False),
        )
        if relay is None:
            return 1

    # NomnomError propagates to the dispatcher, which prints + returns 1.
    password = _read_password(args, confirm=True)
    feed_id, auth_key, feed_key = _derive_channel(password, relay["url"])

    ident = _load_identity()
    member_id = _member_id_for(ident)
    card = {
        "member_id": member_id,
        "identity_pubkey": ident["sig_pub"],
        "name": ident["name"],
    }
    result = _relay_mint_feed(
        relay,
        feed_id=feed_id,
        auth_key=auth_key,
        member_card=card,
    )
    created_at = int(result.get("created_at") or time.time())
    _store_channel(
        relay,
        feed_id,
        auth_key,
        feed_key,
        member_id=member_id,
        joined_at=created_at,
        members=[{**card, "joined_at": created_at}],
    )
    sys.stderr.write(
        "channel created. on your other devices, run "
        f"{_join_hint(relay['url'])} and enter the same password.\n",
    )
    return 0


def _refresh_channel_roster(feed: Feed) -> list[dict]:
    """Fetch the channel roster and persist it onto `feed` and the stored copy.

    Shared by `cmd_channel` and the TUI ChannelScreen so both cache identically
    (mirrors the CLI/TUI parity goal of `_join_channel`). Raises NomnomError on
    relay failure."""
    relay, auth_key, _ = _feed_ctx(feed)
    members = _relay_list_members(relay, feed.feed_id, auth_key).get("members") or []
    for m in members:
        if isinstance(m, dict) and m.get("member_id") != feed.member_id:
            _pin_feed_member(m)
    feed.members_cache = members
    _persist_members_cache(feed)
    return members


def _forget_channel() -> None:
    """Drop the channel and its cached posts from this device."""
    with _config_lock():
        cfg = _load_feeds_config()
        cfg["feeds"] = []
        cfg["default"] = None
        _save_feeds_config(cfg)
    _cache_drop()


def _leave_channel(feed: Feed) -> None:
    """Take this device off the channel's roster, then forget the channel.

    The roster entry goes first: if the relay cannot be reached the device
    stays joined, instead of leaving a card nobody can remove from here.
    Shared by `nomnom channel leave` and the TUI."""
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_member(relay, feed.feed_id, auth_key, feed.member_id, strict=True)
    _forget_channel()


def _rename_device(feed: Feed | None, name: str) -> str:
    """Rename this device, here and on the channel's roster. Returns the name."""
    ident = _set_device_name(name)
    if feed is not None:
        relay, auth_key, _ = _feed_ctx(feed)
        card = {
            "member_id": feed.member_id,
            "identity_pubkey": ident["sig_pub"],
            "name": ident["name"],
        }
        _relay_put_member(relay, feed.feed_id, auth_key, feed.member_id, card)
        _refresh_channel_roster(feed)
    return ident["name"]


def _find_device(members: list[dict], ref: str) -> dict:
    """The one roster entry `ref` names: an exact name, or the start of a
    fingerprint as `nomnom channel` prints it."""
    want = ref.strip().lower()
    by_name = [m for m in members if str(m.get("name", "")).lower() == want]
    by_fp = [
        m
        for m in members
        if want.replace(":", "")
        and _ik_fingerprint(m.get("identity_pubkey", ""))
        .replace(":", "")
        .startswith(want.replace(":", ""))
    ]
    hits = by_name or by_fp
    if not hits:
        raise NomnomError(f"no device named {ref!r}. run `nomnom channel` to list them.")
    if len(hits) > 1:
        raise NomnomError(
            f"{len(hits)} devices match {ref!r}. give the start of the fingerprint instead."
        )
    return hits[0]


def _remove_device(feed: Feed, member: dict) -> None:
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_member(relay, feed.feed_id, auth_key, str(member["member_id"]), strict=True)


def _confirm(question: str, *, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        raise NomnomError("pass -y to confirm in a script.")
    try:
        return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _print_devices(feed: Feed, members: list[dict]) -> None:
    sys.stderr.write(f"\ndevices ({len(members)}):\n")
    for m in members:
        marker = " *" if m.get("member_id") == feed.member_id else "  "
        fp = (
            _ik_fingerprint(m.get("identity_pubkey", ""))
            if m.get("identity_pubkey")
            else "(no key)"
        )
        sys.stderr.write(f"{marker} {m.get('name', '?'):<28} {fp}\n")


def cmd_channel(args) -> int:
    """Show the channel and its devices, or rename / remove / leave.

    There is no secret to print: the channel is its password, which is not
    stored. To add a device, run `nomnom join` there and type the password."""
    action = getattr(args, "action", None)
    value = getattr(args, "value", None)
    yes = bool(getattr(args, "yes", False))
    feed = _the_channel()
    if action == "rename":
        if not value:
            raise NomnomError("usage: nomnom channel rename NAME")
        name = _rename_device(feed, value)
        sys.stderr.write(f"this device is now {name!r}.\n")
        return 0
    if feed is None:
        raise NomnomNotJoined(_no_channel_hint())
    if action == "leave":
        if not _confirm(
            "take this device off the channel? its posts stay; rejoin with the password.",
            yes=yes,
        ):
            sys.stderr.write("still joined.\n")
            return 1
        _leave_channel(feed)
        sys.stderr.write("left the channel.\n")
        return 0
    if action == "remove":
        if not value:
            raise NomnomError("usage: nomnom channel remove DEVICE")
        member = _find_device(_refresh_channel_roster(feed), value)
        if member.get("member_id") == feed.member_id:
            raise NomnomError("that is this device. use `nomnom channel leave`.")
        if not _confirm(
            f"remove {member.get('name', '?')!r} from the device list? "
            "it can rejoin while it knows the password.",
            yes=yes,
        ):
            sys.stderr.write("kept.\n")
            return 1
        _remove_device(feed, member)
        sys.stderr.write(f"removed {member.get('name', '?')!r}.\n")
        return 0
    print(f"relay: {feed.relay_url}")
    sys.stderr.write(
        f"to add a device, run {_join_hint(feed.relay_url)} on it and enter "
        "your channel password.\n",
    )
    try:
        members = _refresh_channel_roster(feed)
    except NomnomError as e:
        sys.stderr.write(f"\nwarning: could not fetch devices: {e}\n")
        return 0
    _print_devices(feed, members)
    return 0


def _join_channel(
    password: str,
    relay_url: str | None = None,
    *,
    allow_private: bool = False,
) -> Feed:
    """Add this device to the channel `password` names on the relay.

    Performs the relay handshake, replaces any channel already stored on this
    device, persists feeds.json, and returns the stored Feed. Raises
    NomnomError on a bad password or a relay failure (a wrong password and a
    channel that does not exist are the same answer from the relay). Shared by
    `cmd_join` (CLI) and the TUI ChannelScreen so both behave identically.
    """
    relay = _relay_for_join(relay_url, allow_private)
    feed_id, auth_key, feed_key = _derive_channel(password, relay["url"])
    # Probe before publishing a member card: a wrong password stops here.
    _relay_get_feed_meta(relay, feed_id, auth_key)
    ident = _load_identity()
    member_id = _member_id_for(ident)
    card = {
        "member_id": member_id,
        "identity_pubkey": ident["sig_pub"],
        "name": ident["name"],
    }
    _relay_put_member(relay, feed_id, auth_key, member_id, card)
    roster = list(_relay_list_members(relay, feed_id, auth_key).get("members") or [])
    for m in roster:
        if isinstance(m, dict) and m.get("member_id") != member_id:
            _pin_feed_member(m)
    return _store_channel(
        relay,
        feed_id,
        auth_key,
        feed_key,
        member_id=member_id,
        joined_at=int(time.time()),
        members=roster,
    )


def cmd_join(args) -> int:
    """Add this device to your channel with its password.

    Needs nothing but the password: no relay secret, nothing to paste.
    Replaces any channel already configured on this device, so re-pairing is
    just running this again.
    """
    # NomnomError propagates to the dispatcher, which prints + returns 1.
    password = _read_password(args, confirm=False)
    feed = _join_channel(
        password,
        getattr(args, "relay", None),
        allow_private=getattr(args, "allow_private", False),
    )
    sys.stderr.write(
        f"joined the channel ({len(feed.members_cache)} device(s)).\n",
    )
    return 0


def _cmd_relay_test(_args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("error: no relay configured.\n")
        return 1
    rc, msg = _relay_self_test(cfg)
    sys.stderr.write(msg + "\n")
    return rc


def _cmd_relay_show(args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("no relay configured.\n")
        return 1
    if getattr(args, "token", False):
        # Reduce the stored https://host URL back to the bare host the token
        # format expects. `_load_relay_config` already rejects http(s)-less
        # URLs and strips trailing slashes.
        host = cfg["url"].split("://", 1)[1]
        print(_format_join_token(host, cfg["secret"]))
        return 0
    redacted = cfg["secret"]
    redacted = "*" * max(0, len(redacted) - 4) + redacted[-4:] if redacted else ""
    print(f"url:    {cfg['url']}")
    print(f"secret: {redacted}")
    return 0


def _cmd_relay_clear(_args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("no relay configured.\n")
        return 0
    try:
        ans = input(f"delete {_relay_config_path()}? [y/N]: ").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("y", "yes"):
        sys.stderr.write("aborted.\n")
        return 1
    _relay_clear_config()
    sys.stderr.write("cleared.\n")
    return 0


def cmd_reset(_args) -> int:
    """Wipe ~/.config/nomnom/ after y/N confirmation.

    Refuses on a non-tty stdin so a piped invocation can't accidentally
    blow away the user's pins and identity. Identity rotation invalidates
    every remote pin, so this is intentionally a one-shot foot-gun.
    """
    target = _resolve_nomnom_dir()
    if not target.exists():
        sys.stderr.write(f"nothing to reset ({target} does not exist).\n")
        return 0
    if not sys.stdin.isatty():
        sys.stderr.write(
            "error: `nomnom reset` requires a tty (refuses non-interactive "
            "stdin to avoid accidental wipe).\n",
        )
        return 2
    try:
        entries = sorted(p.name for p in target.iterdir())
    except OSError as e:
        sys.stderr.write(f"error: cannot read {target}: {e}\n")
        return 1
    if not entries:
        sys.stderr.write(f"nothing to reset ({target} is empty).\n")
        return 0
    sys.stderr.write(
        f"about to delete {target} and {len(entries)} entries "
        f"({', '.join(entries)}).\n"
        f"this wipes identity, pinned identities, the channel, its cached "
        f"posts, and relay config, and takes this device off the channel's list. "
        f"the channel and its posts are untouched: rejoin with `nomnom join` and "
        f"the password.\n",
    )
    try:
        ans = input("proceed? [y/N]: ").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("y", "yes"):
        sys.stderr.write("aborted.\n")
        return 1
    feed = _the_channel()
    if feed is not None:
        try:
            _leave_channel(feed)
        except NomnomError as e:
            sys.stderr.write(
                f"warning: could not take this device off the channel's list ({e}). "
                "remove it from another device with `nomnom channel remove`.\n"
            )
    try:
        shutil.rmtree(target)
    except OSError as e:
        sys.stderr.write(f"error: rmtree failed: {e}\n")
        return 1
    sys.stderr.write(f"cleared {target}.\n")
    return 0


def cmd_peers(args) -> int:
    action = getattr(args, "action", None)
    handlers = {
        "list": _cmd_peers_list,
        "nickname": _cmd_peers_nickname,
        "forget": _cmd_peers_forget,
        "fingerprint": _cmd_peers_fingerprint,
    }
    if action is None:
        return _cmd_peers_list(args)
    return handlers[action](args)


def _cmd_peers_list(_args) -> int:
    peers = _load_known_peers()
    if not peers:
        sys.stderr.write("no pinned peers.\n")
        return 0
    rows = []
    for pid, rec in peers.items():
        if not isinstance(rec, dict):
            continue
        name = rec.get("name") or "?"
        nickname = rec.get("nickname") or ""
        fp = _ik_fingerprint(rec.get("sig_pub") or rec.get("ik_pub", ""))
        last = rec.get("last_transfer")
        last_str = (
            datetime.fromtimestamp(int(last)).strftime("%Y-%m-%d %H:%M")
            if isinstance(last, (int, float)) and last
            else "never"
        )
        count = rec.get("transfer_count") or 0
        rows.append((nickname or name, name, pid, fp, last_str, count))
    if not rows:
        sys.stderr.write("no pinned peers.\n")
        return 0
    width = max(len(r[0]) for r in rows)
    for nick, name, pid, fp, last, count in rows:
        primary = nick.ljust(width)
        name_str = f"({name})" if nick and nick != name else ""
        print(f"{primary}  {fp}  {pid[:12]}.. xfers={count} last={last} {name_str}")
    return 0


def _cmd_peers_nickname(args) -> int:
    result = _set_peer_nickname(args.peer, args.name or None)
    if result is None:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    pid, nick = result
    if nick:
        sys.stderr.write(f"set nickname of {pid[:12]}.. -> {nick!r}.\n")
    else:
        sys.stderr.write(f"cleared nickname of {pid[:12]}..\n")
    return 0


def _cmd_peers_forget(args) -> int:
    dropped = _forget_peer(args.peer)
    if not dropped:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    sys.stderr.write(f"dropped pin for {', '.join(dropped)}.\n")
    return 0


def _cmd_peers_fingerprint(args) -> int:
    matches = _resolve_peer(args.peer)
    if not matches:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    if len(matches) > 1:
        sys.stderr.write(f"error: peer {args.peer!r} is ambiguous.\n")
        return 1
    _pid, rec = matches[0]
    print(_ik_fingerprint(rec.get("sig_pub") or rec.get("ik_pub", "")))
    return 0


# ========== nomnom/feed_commands.py ==========
# Feed commands: feed, post, edit, pin, unpin, delete, save, export.

# How long `feed --watch` waits after the relay cannot be reached, doubling up
# to the last value.
_WATCH_BACKOFF = (5, 15, 60)


def _require_channel() -> Feed:
    feed = _the_channel()
    if feed is None:
        raise NomnomNotJoined(_no_channel_hint())
    return feed


class _Synced:
    """The channel's posts as this device holds them, synced on request.

    Opens the post cache, loads it, and (unless `offline`) brings it up to
    date. A relay that cannot be reached is a warning, not an error: reading
    works from the cache. Commands that change something pass `must_sync` so
    they never act on a stale copy."""

    def __init__(self, feed: Feed, *, offline: bool = False, must_sync: bool = False) -> None:
        self.feed = feed
        self.db = _cache_open()
        try:
            self.posts, self.cursor = _cache_load(self.db, feed.feed_id)
            if not offline:
                self.sync(must=must_sync)
        except BaseException:
            self.db.close()
            raise

    def sync(self, *, must: bool = False, wait_ms: int = 0) -> None:
        try:
            self.cursor, complete = _feed_sync(
                self.feed, self.db, self.posts, self.cursor, wait_ms=wait_ms
            )
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomError as e:
            if must:
                raise
            sys.stderr.write(f"warning: {e}\nshowing the feed as last synced.\n")
            return
        if not complete:
            sys.stderr.write(
                "warning: some posts could not be downloaded; showing what this device has.\n"
            )

    def __enter__(self) -> _Synced:
        return self

    def __exit__(self, *exc: object) -> None:
        self.db.close()


def _print_posts(posts: list[dict], feed: Feed) -> None:
    out: list[str] = []
    for p in posts:
        out += _post_lines(p, feed) + [""]
    sys.stdout.write("\n".join(out))
    sys.stdout.flush()


def _watch(state: _Synced, save_to: Path | None) -> int:
    """Print posts as they arrive or change, until Ctrl-C."""
    feed = state.feed
    sys.stderr.write("watching your channel. ctrl-c to stop.\n")
    failures = 0
    while True:
        before = {sid: (p["rev"], p["pinned"]) for sid, p in state.posts.items()}
        try:
            state.sync(must=True, wait_ms=_RELAY_DEFAULT_WAIT_MS)
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomError as e:
            wait = _WATCH_BACKOFF[min(failures, len(_WATCH_BACKOFF) - 1)]
            if failures == 0:
                sys.stderr.write(f"warning: {e}\nstill watching; will keep retrying.\n")
            failures += 1
            time.sleep(wait)
            continue
        if failures:
            sys.stderr.write("reconnected.\n")
            failures = 0
        for sid in before.keys() - state.posts.keys():
            sys.stdout.write(f"{_short_id(sid)}  deleted\n\n")
        changed = [
            p for p in state.posts.values() if before.get(p["sid"]) != (p["rev"], p["pinned"])
        ]
        changed.sort(key=lambda p: p["seq"])
        _print_posts(changed, feed)
        if save_to is None:
            continue
        for p in changed:
            if p["sid"] in before or p["smid"] == feed.member_id or not p["att"]:
                continue
            try:
                for path in _feed_save_attachments(feed, p, save_to):
                    sys.stderr.write(f"saved {path}\n")
            except NomnomError as e:
                sys.stderr.write(f"warning: could not save files of {_short_id(p['sid'])}: {e}\n")


def cmd_feed(args) -> int:
    """Print the channel's feed, newest first, after syncing it."""
    feed = _require_channel()
    save_to: Path | None = None
    if args.save_to is not None:
        if not args.watch:
            raise NomnomError("--save-to goes with --watch. for one post, use `nomnom save ID`.")
        save_to = Path(args.save_to).expanduser()
        if not save_to.is_dir():
            raise NomnomError(f"not a directory: {save_to}")
    with _Synced(feed, offline=args.offline) as state:
        matching = _feed_filter(_feed_sorted(state.posts.values()), " ".join(args.query))
        limit = len(matching) if args.all else max(1, args.limit)
        if args.json:
            json.dump([_post_record(p, feed) for p in matching[:limit]], sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        if matching:
            _print_posts(matching[:limit], feed)
            if len(matching) > limit:
                sys.stderr.write(
                    f"({len(matching) - limit} older not shown; -n N or --all for more)\n"
                )
        elif not args.watch:
            sys.stderr.write(
                "no posts match.\n"
                if state.posts
                else "no posts yet. write one with `nomnom post`.\n"
            )
        if args.watch:
            return _watch(state, save_to)
    return 0


def cmd_post(args) -> int:
    """Publish a note, files, or both as one post."""
    text = " ".join(args.text)
    if text == "-" or (not text and not args.attach and not sys.stdin.isatty()):
        text = sys.stdin.read()
    text = text.strip()
    files: list[tuple[str, bytes]] = []
    for raw in args.attach or []:
        p = Path(raw).expanduser()
        if not p.is_file():
            raise NomnomError(f"not a file: {p}")
        try:
            files.append((p.name, p.read_bytes()))
        except OSError as e:
            raise NomnomError(f"cannot read {p}: {e}") from e
    if not text and not files:
        raise NomnomError("nothing to post. give some text, pipe it in, or attach a file with -a.")
    feed = _require_channel()
    post_id, others = _feed_post(feed, text, files)
    sys.stderr.write(f"posted {_short_id(post_id)} to your channel ({others} other device(s)).\n")
    return 0


def _edit_in_editor(text: str) -> str | None:
    """Open `text` in $VISUAL / $EDITOR and return the result, or None if the
    editor failed or there is none to run."""
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not editor:
        return None
    fd, name = tempfile.mkstemp(prefix="nomnom-", suffix=".md")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if subprocess.call([*shlex.split(editor), name]) != 0:
            return None
        return Path(name).read_text(encoding="utf-8")
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass


def cmd_edit(args) -> int:
    """Replace a post's text."""
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        text = " ".join(args.text)
        if text == "-" or (not text and not sys.stdin.isatty()):
            text = sys.stdin.read()
        elif not text:
            edited = _edit_in_editor(post["text"])
            if edited is None:
                raise NomnomError(
                    "give the new text after the id, pipe it in, or set $EDITOR to edit it there."
                )
            text = edited
        text = text.strip()
        if text == post["text"]:
            sys.stderr.write("no changes.\n")
            return 0
        _feed_edit(feed, post, text)
        state.sync()
    sys.stderr.write(f"edited {_short_id(post['sid'])}.\n")
    return 0


def _cmd_pin(args, pinned: bool) -> int:
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        word = "pinned" if pinned else "unpinned"
        if bool(post["pinned"]) == pinned:
            sys.stderr.write(f"{_short_id(post['sid'])} is already {word}.\n")
            return 0
        _feed_set_pinned(feed, post, pinned)
        state.sync()
    sys.stderr.write(f"{word} {_short_id(post['sid'])}.\n")
    return 0


def cmd_pin(args) -> int:
    """Pin a post to the top of the feed, on every device."""
    return _cmd_pin(args, True)


def cmd_unpin(args) -> int:
    return _cmd_pin(args, False)


def cmd_delete(args) -> int:
    """Delete a post, and its files, for every device."""
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        if not args.yes:
            if not sys.stdin.isatty():
                raise NomnomError("deleting is permanent. pass -y to confirm in a script.")
            sys.stderr.write(f"{_post_summary(post)}\n")
            try:
                ans = input("delete this post for every device? [y/N]: ").strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                sys.stderr.write("kept.\n")
                return 1
        _feed_delete(feed, post)
        state.sync()
    sys.stderr.write(f"deleted {_short_id(post['sid'])}.\n")
    return 0


def cmd_save(args) -> int:
    """Download a post's files."""
    feed = _require_channel()
    dest = Path(args.dir).expanduser()
    if not dest.is_dir():
        raise NomnomError(f"not a directory: {dest}")
    with _Synced(feed) as state:
        post = _find_post(state.posts.values(), args.id)
    if not post["att"]:
        raise NomnomError("that post has no files.")
    for path in _feed_save_attachments(feed, post, dest):
        sys.stdout.write(f"{path}\n")
    return 0


def _front_matter(record: dict, files: list[str]) -> str:
    lines = [
        "---",
        f"id: {record['id']}",
        f"author: {json.dumps(record['author'], ensure_ascii=False)}",
        f"created: {record['created']}",
    ]
    if record["edited"]:
        lines.append(f"edited: {record['edited']}")
    if record["pinned"]:
        lines.append("pinned: true")
    if files:
        lines.append("attachments:")
        lines += [f"  - {json.dumps(f, ensure_ascii=False)}" for f in files]
    lines.append("---")
    return "\n".join(lines) + "\n"


def cmd_export(args) -> int:
    """Write every post and file, decrypted, into a folder.

    One markdown file per post under `posts/`, named by date and id, and its
    files under `attachments/<id>/`. Running it again into the same folder
    updates changed posts and downloads only files that are missing."""
    feed = _require_channel()
    root = Path(args.dir).expanduser()
    posts_dir = root / "posts"
    posts_dir.mkdir(parents=True, exist_ok=True)
    with _Synced(feed, offline=args.offline) as state:
        posts = sorted(state.posts.values(), key=lambda p: (p["pa"], p["seq"]))
    relay, auth_key, feed_key = _feed_ctx(feed)
    files = missing = 0
    for post in posts:
        record = _post_record(post, feed)
        short = _short_id(post["sid"])
        listed: list[str] = []
        for att in post["att"]:
            rel = Path("attachments") / short / _safe_filename(att["fn"])
            listed.append(rel.as_posix())
            out = root / rel
            if out.is_file() and out.stat().st_size == att["fs"]:
                continue
            data = None
            if not args.offline:
                try:
                    data = _fetch_attachment(
                        feed=feed,
                        relay=relay,
                        auth_key=auth_key,
                        feed_key=feed_key,
                        post_id=post["sid"],
                        attachment=att,
                    )
                except (NomnomAuthError, NomnomRateLimited):
                    raise
                except NomnomError as e:
                    sys.stderr.write(f"warning: {att['fn']!r} of {short}: {e}\n")
            if data is None:
                missing += 1
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            files += 1
        name = f"{record['created'][:10]}-{short}.md"
        (posts_dir / name).write_text(
            _front_matter(record, listed) + "\n" + post["text"] + "\n", encoding="utf-8"
        )
    sys.stderr.write(f"exported {len(posts)} post(s) and downloaded {files} file(s) to {root}.\n")
    if missing:
        sys.stderr.write(
            f"warning: {missing} file(s) could not be downloaded. run it again to retry.\n"
        )
        return 1
    return 0


# ========== nomnom/tui/channel.py ==========
# The Channel screen: this device's channel, its devices, joining and leaving.

class ChannelScreen(Screen):
    """The channel on this device: its relay and devices, with the actions
    that change them.

    With no channel it opens on the password prompt, so a new device can join
    without leaving the TUI. Anything that asks the relay, and the password
    stretch on joining, runs through `_Jobs`, so the screen never freezes.
    """

    title = "Channel"
    help_lines = [
        "j / k        move through the devices",
        "r            refresh the device list from the relay",
        "p            type the channel password (join, or join again)",
        "n            rename this device",
        "x            remove the selected device from the channel",
        "l            leave the channel on this device (asks first)",
        "esc / q      back",
    ]
    _TICK_MS = 250

    def __init__(self) -> None:
        self.feed = _the_channel()
        self.jobs = _Jobs()
        self.error = ""
        self.message = ""
        self.input = TextBuffer()
        # view | join | rename | leave | remove
        self.mode = "view" if self.feed is not None else "join"
        self.devices: list[dict] = list(self.feed.members_cache) if self.feed else []
        self.sel = 0
        self.cursor_at = None
        self._tick = 0

    @property
    def typing(self) -> bool:
        return self.mode in ("join", "rename")

    def _selected(self) -> dict | None:
        if not self.devices:
            return None
        self.sel = max(0, min(self.sel, len(self.devices) - 1))
        return self.devices[self.sel]

    def _is_me(self, member: dict) -> bool:
        return self.feed is not None and member.get("member_id") == self.feed.member_id

    # ----- what is on screen -----

    def _footer(self, w: int) -> str:
        if self.mode == "join":
            return _fit_footer(["enter:join", "esc:cancel"], w)
        if self.mode == "rename":
            return _fit_footer(["enter:rename", "esc:cancel"], w)
        if self.mode == "leave":
            return _clip("leave the channel on this device?  y:leave  n:stay", w)
        if self.mode == "remove":
            name = (self._selected() or {}).get("name", "?")
            return _clip(f"remove {name} from the channel?  y:remove  n:keep", w)
        return _fit_footer(
            ["esc:back", "?:help", "r:refresh", "n:rename", "x:remove", "p:password", "l:leave"],
            w,
        )

    def view(self, h: int, w: int) -> list[tuple[str, str]]:
        """The screen as rows of (text, style), like `FeedScreen.view`."""
        w = max(20, w)
        self.cursor_at = None
        rows: list[tuple[str, str]] = [(f" {self.title}", "filter"), ("", "")]
        if self.mode == "join":
            rows.append(("  type your channel password, then enter:", "dim"))
            rows.append(("", ""))
            rows.append(("  " + "*" * len(self.input.text), ""))
            self.cursor_at = (len(rows) - 1, 2 + self.input.pos)
            if self.feed is None:
                rows += [("", "")]
                rows += [
                    ("  " + ln, "dim")
                    for ln in _wrap(
                        "no channel yet? create one with `nomnom init`, then join it "
                        "from your other devices with the same password.",
                        w - 4,
                    )
                ]
        elif self.mode == "rename":
            rows.append(("  new name for this device:", "dim"))
            rows.append(("", ""))
            rows.append(("  " + self.input.text, ""))
            self.cursor_at = (len(rows) - 1, 2 + self.input.pos)
        else:
            rows.append(("  relay", "dim"))
            rows.append(("  " + (self.feed.relay_url if self.feed else ""), ""))
            rows += [("", ""), (f"  devices ({len(self.devices)})", "dim")]
            self._selected()  # clamp
            room = max(1, h - 2 - len(rows))
            top = max(0, min(self.sel - room // 2, len(self.devices) - room))
            for i, m in enumerate(self.devices[top : top + room], start=top):
                sig_pub = m.get("identity_pubkey", "")
                fp = _ik_fingerprint(sig_pub) if sig_pub else "?"
                mine = "  (this device)" if self._is_me(m) else ""
                line = f"  {_clip(str(m.get('name', '?')), 22):<22}  {fp}{mine}"
                rows.append((line, "cursor" if i == self.sel else ""))
        rows = [(_clip(text, w - 1), style) for text, style in rows]
        while len(rows) < h - 2:
            rows.append(("", ""))
        del rows[max(1, h - 2) :]
        message = self.jobs.status(self._tick) or self.error or self.message
        rows.append((_clip(" " + message, w - 1), "dim"))
        rows.append((self._footer(w - 1), "dim"))
        if self.cursor_at is not None and self.cursor_at[1] >= w - 1:
            self.cursor_at = (self.cursor_at[0], w - 2)
        return rows

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        self.jobs.threaded = True
        theme = _setup_theme()
        try:
            stdscr.timeout(self._TICK_MS)
        except curses.error:
            pass
        h, w = stdscr.getmaxyx()
        for y, (text, style) in enumerate(self.view(h, w)[:h]):
            try:
                stdscr.addstr(
                    y, 0, text.ljust(max(1, w - 1)) if y == 0 else text, theme.get(style, 0)
                )
            except curses.error:
                pass

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        self._tick += 1
        self.jobs.drain()
        return ScreenAction.CONTINUE

    # ----- actions -----

    def _run(self, doing: str, fn, ok) -> None:
        def failed(message: str) -> None:
            self.error = message

        self.error = self.message = ""
        self.jobs.run(doing, fn, ok, failed)

    def _set_devices(self, devices: list[dict], message: str) -> None:
        self.devices = list(devices)
        self.message = message

    def _join(self, password: str) -> None:
        def joined(feed) -> None:
            self.feed = feed
            self.mode = "view"
            self._set_devices(feed.members_cache, f"joined ({len(feed.members_cache)} device(s))")

        self._run("joining (stretching the password)", lambda: _join_channel(password), joined)

    def _rename(self, name: str) -> None:
        def renamed(new_name: str) -> None:
            self.mode = "view"
            devices = self.feed.members_cache if self.feed else []
            self._set_devices(devices, f"this device is now {new_name}")

        self._run("renaming", lambda: _rename_device(self.feed, name), renamed)

    def _leave(self) -> None:
        def left(_result) -> None:
            self.feed, self.devices = None, []
            self.message = "left the channel; type its password to join again"
            self.mode = "join"

        feed = self.feed
        if feed is not None:
            self._run("leaving", lambda: _leave_channel(feed), left)

    def _remove(self, member: dict) -> None:
        def removed(devices: list[dict]) -> None:
            name = member.get("name", "?")
            self._set_devices(devices, f"removed {name} (it can join again with the password)")

        feed = self.feed
        if feed is None:
            return

        def work() -> list[dict]:
            _remove_device(feed, member)
            return _refresh_channel_roster(feed)

        self._run("removing", work, removed)

    # ----- keys -----

    def _key_input(self, ch: int):
        if ch in (3, 27):  # esc / ctrl-c cancels
            self.input.set("")
            if self.mode == "join" and self.feed is None:
                return ScreenAction.BACK
            self.mode = "view"
        elif ch in (10, 13):
            text = self.input.text
            self.input.set("")
            if self.mode == "join":
                if text:  # verbatim: a password is not trimmed
                    self._join(text)
            elif text.strip():
                self._rename(text.strip())
            else:
                self.mode = "view"
        else:
            self.input.key(ch)
        return ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.jobs.busy:
            return ScreenAction.CONTINUE
        if self.mode in ("join", "rename"):
            return self._key_input(ch)
        if self.mode in ("leave", "remove"):
            confirmed, was = ch in (ord("y"), ord("Y")), self.mode
            self.mode = "view"
            member = self._selected()
            if confirmed and was == "leave":
                self._leave()
            elif confirmed and member is not None:
                self._remove(member)
            return ScreenAction.CONTINUE
        if ch in (ord("q"), 3, 27):
            return ScreenAction.BACK
        self.error = self.message = ""
        if ch == ord("p"):
            self.mode = "join"
            self.input.set("")
        elif self.feed is None:
            pass
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.sel += 1
        elif ch in (curses.KEY_UP, ord("k")):
            self.sel = max(0, self.sel - 1)
        elif ch == ord("r"):
            self._run(
                "refreshing",
                lambda: _refresh_channel_roster(self.feed),
                lambda devices: self._set_devices(devices, f"{len(devices)} device(s)"),
            )
        elif ch == ord("n"):
            self.mode = "rename"
            self.input.set(str(_load_identity().get("name", "")))
        elif ch == ord("l"):
            self.mode = "leave"
        elif ch == ord("x"):
            member = self._selected()
            if member is None:
                pass
            elif self._is_me(member):
                self.message = "that is this device; press l to leave the channel"
            else:
                self.mode = "remove"
        self._selected()
        return ScreenAction.CONTINUE


# ========== nomnom/tui/item_prompt.py ==========
# Modals that ask which PR, issue or other item to bundle.

def _prompt_item_id(
    stdscr,
    root: Path,
) -> tuple[str, str] | None:  # pragma: no cover - curses I/O
    """Centered overlay collecting an item id; auto-detect the kind.

    Returns (kind, ident) on Enter, None on Esc. Hex strings route to
    `commit`, non-numeric strings to `release`, pure numbers run a
    parallel /issues/{n} + /actions/runs/{n} probe to disambiguate
    pr / issue / run (shown as a picker on multiple matches).
    """
    buf = ""
    status = ""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        title = " item id ".center(50, "─")
        prompt = f"  > {buf}_"
        body = [
            title,
            "",
            prompt,
            "",
            "  number / sha / tag — nomnom infers the kind",
            "  or `<kind> <id>` (e.g. `discussion 7`, `job 42`)",
        ]
        if status:
            body.append(f"  {status}")
        body.extend(
            [
                "",
                "─" * 50,
                "  enter: confirm   esc: cancel",
            ]
        )
        _draw_overlay(stdscr, body)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3):
            return None
        if ch in (10, 13):
            value = buf.strip()
            if not value:
                continue
            parts = value.split(maxsplit=1)
            if len(parts) == 2 and parts[0] in ITEM_KINDS:
                return (parts[0], parts[1])
            inferred = _classify_item_id(value)
            if inferred == "commit":
                return ("commit", value)
            if inferred == "release":
                return ("release", value)
            try:
                n = int(value)
            except ValueError:
                status = "invalid id"
                continue
            if n <= 0:
                status = "id must be positive"
                continue
            try:
                owner, name = _resolve_owner_repo(root)
            except NomnomError as e:
                status = str(e)
                continue
            status = "checking github…"
            _draw_overlay(
                stdscr,
                [
                    title,
                    "",
                    prompt,
                    "",
                    f"  {status}",
                    "",
                    "─" * 50,
                    "  enter: confirm   esc: cancel",
                ],
            )
            matches = _probe_numeric_id(root, owner, name, n)
            if not matches:
                status = f"no pr/issue/run found for #{n}"
                continue
            if len(matches) == 1:
                return (matches[0][0], value)
            chosen = _pick_item_kind(stdscr, n, matches)
            if chosen is None:
                status = ""
                continue
            return (chosen, value)
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            buf = buf[:-1]
            status = ""
            continue
        if 32 <= ch < 127:
            buf += chr(ch)
            status = ""


def _pick_item_kind(
    stdscr,
    n: int,
    matches: list[tuple[str, str]],
) -> str | None:  # pragma: no cover - curses I/O
    """Show a picker for ambiguous numeric ids; return chosen kind or None."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    sel = 0
    while True:
        title = " disambiguate ".center(60, "─")
        rows = [title, ""]
        for i, (kind, label) in enumerate(matches):
            mark = ">" if i == sel else " "
            row = f"  {mark} {i + 1}. {kind} #{n}: {label}"
            rows.append(row[:60])
        rows.extend(
            [
                "",
                "─" * 60,
                "  1-9 / ↑↓ select   enter: confirm   esc: cancel",
            ]
        )
        _draw_overlay(stdscr, rows, min_w=60)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3):
            return None
        if ch in (10, 13):
            return matches[sel][0]
        if ord("1") <= ch <= ord("9"):
            idx = ch - ord("1")
            if idx < len(matches):
                return matches[idx][0]
        if ch in (curses.KEY_UP, ord("k")):
            sel = (sel - 1) % len(matches)
        elif ch in (curses.KEY_DOWN, ord("j")):
            sel = (sel + 1) % len(matches)


# ========== nomnom/bundler/picker.py ==========
# The curses file picker.

_E = TypeVar("_E", bound=enum.IntEnum)


def _cycle(value: _E, members: type[_E], allowed: tuple[_E, ...] | None) -> _E:
    """Advance `value` to the next member, restricted to `allowed` if given.

    If `value` isn't in `allowed`, snap to the first allowed entry."""
    if allowed is None:
        return members((int(value) + 1) % len(members))
    if value not in allowed:
        return allowed[0]
    return allowed[(allowed.index(value) + 1) % len(allowed)]


def cycle_destination(
    d: Destination,
    allowed: tuple[Destination, ...] | None = None,
) -> Destination:
    """Advance `d` to the next destination.

    `allowed` restricts the cycle to a subset (used inside the TUI to hide
    STDOUT, which is meaningless when curses owns the terminal)."""
    return _cycle(d, Destination, allowed)


class Verb(enum.IntEnum):
    BUNDLE = 0
    COMMIT = 1
    PR = 2
    ITEM = 3


def cycle_verb(v: Verb, allowed: tuple[Verb, ...] | None = None) -> Verb:
    """Advance `v` to the next verb, restricted to `allowed` if given.

    Non-git directories pass `allowed=(Verb.BUNDLE,)` so cycling is a no-op."""
    return _cycle(v, Verb, allowed)


def compute_summary(nodes: list[Node]) -> tuple[int, int, int]:
    """(file_count, total_bytes, approx_tokens) over checked non-dir nodes."""
    count = 0
    total_bytes = 0
    total_tokens = 0
    for n in nodes:
        if n.is_dir or not n.checked:
            continue
        count += 1
        total_bytes += n.size
        total_tokens += n.tokens
    return count, total_bytes, total_tokens


def format_footer(
    dest: Destination,
    include_tree: bool,
    summary: tuple[int, int, int],
    width: int,
    verb: Verb = Verb.BUNDLE,
) -> str:
    """Render the picker's summary/toggle row, truncated to width.

    Layout: `selected: N files | <size> ~<tok>   verb: V  dest: X  tree: on|off`.
    On narrow widths, drop the size/token block first, then the verb/dest/tree
    block; the selected-count is the last to go."""
    files, total_bytes, approx_tokens = summary
    left = f"selected: {files} files"
    stats = f" | {_fmt_size(total_bytes)} {_fmt_tokens(approx_tokens)}"
    right = (
        f"verb: {verb.name.lower()}  "
        f"dest: {dest.name.lower()}  "
        f"tree: {'on' if include_tree else 'off'}"
    )
    full_left = left + stats
    gap = "  "
    if len(full_left) + len(gap) + len(right) <= width:
        pad = width - len(full_left) - len(right)
        return full_left + " " * pad + right
    if len(left) + len(gap) + len(right) <= width:
        pad = width - len(left) - len(right)
        return left + " " * pad + right
    if len(full_left) <= width:
        return full_left
    return left[:width]


class PickResult(NamedTuple):
    selected: set[str]
    destination: Destination
    include_tree: bool
    verb: Verb = Verb.BUNDLE
    item_kind: str | None = None
    item_id: str | None = None


# Sentinel returned by `_picker_ui` (only when `allow_more=True`) to signal the
# user pressed `m` for the "more" overlay. Keeps the return contract as
# None=cancel/quit, PickResult=emit, PICKER_MORE=excursion — without perturbing
# PickResult's value-compared shape.
PICKER_MORE = object()


PREVIEW_MAX_BYTES = 2_000_000
PREVIEW_MIN_TERMINAL_WIDTH = 100


def render_preview(
    path: Path | None,
    max_lines: int,
    max_cols: int,
) -> list[str]:
    """Pure helper: return up to max_lines preview lines for `path`.

    - Binary / too-large / unreadable files return a one-line stats label.
    - Text files return their first chunk, decoded with errors="replace"
      and clipped to max_cols per line.
    - Lines are not padded; the caller handles column alignment."""
    if path is None or max_lines <= 0 or max_cols <= 0:
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return [_clip("(unreadable)", max_cols)]
    if is_binary(path):
        return [_clip(f"(binary, {_fmt_size(size)})", max_cols)]
    if size > PREVIEW_MAX_BYTES:
        return [_clip(f"(too large to preview, {_fmt_size(size)})", max_cols)]
    try:
        with open(path, "rb") as f:
            raw = f.read(min(8192, max_lines * max_cols * 2))
    except OSError:
        return [_clip("(unreadable)", max_cols)]
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return [_clip("(empty)", max_cols)]
    lines = text.splitlines() or [""]
    return [_clip(line, max_cols) for line in lines[:max_lines]]


def _picker_ui(
    stdscr,
    nodes: list[Node],
    root: Path | None = None,
    initial_destination: Destination = Destination.FILE,
    initial_include_tree: bool = True,
    allow_stdout: bool = True,
    allow_git_verbs: bool = False,
    allow_more: bool = False,
    banner: str | None = None,
    initial_verb: Verb = Verb.BUNDLE,
):
    """Run the picker loop on an existing `stdscr`.

    Returns a `PickResult` (Enter), `None` (q / cancel), or the `PICKER_MORE`
    sentinel (only when `allow_more=True` and the user pressed `m`).

    `pick()` calls this through `curses.wrapper`. The interactive picker loop
    (`_run_picker_loop`) calls it directly, since `curses.wrapper` cannot nest.
    `allow_stdout=False` drops STDOUT from the `d` cycle — meaningless when
    curses owns the terminal. `allow_git_verbs=True` enables the `v` verb cycle
    through Commit/PR/Item in addition to the default Bundle; non-git
    directories should leave it False so the cycle collapses to Bundle.
    `allow_more=True` enables the `m` key (returns `PICKER_MORE`). `banner` is a
    transient one-line status (e.g. "bundled → …") drawn above the footer.
    `initial_verb` seeds the `v` cycle so the loop can carry the verb forward
    (snapped back to Bundle when git verbs are unavailable)."""
    if not nodes:
        dest = initial_destination
        if not allow_stdout and dest == Destination.STDOUT:
            dest = Destination.FILE
        return PickResult(set(), dest, initial_include_tree)

    # STDOUT only when a TTY-free pipe is allowed (CLI); SEND only when a
    # default feed exists to broadcast to.
    base = [Destination.FILE, Destination.CLIPBOARD]
    if allow_stdout:
        base.append(Destination.STDOUT)
    if _has_send_target():
        base.append(Destination.SEND)
    cycle_allowed: tuple[Destination, ...] = tuple(base)
    if initial_destination not in cycle_allowed:
        initial_destination = Destination.FILE

    verb_allowed: tuple[Verb, ...] = (
        (Verb.BUNDLE, Verb.COMMIT, Verb.PR, Verb.ITEM) if allow_git_verbs else (Verb.BUNDLE,)
    )

    cancelled = False
    destination = initial_destination
    include_tree = initial_include_tree
    # Snap a carried-over verb back to Bundle when git verbs aren't available
    # (e.g. re-entering the picker in a non-git dir).
    verb = initial_verb if initial_verb in verb_allowed else Verb.BUNDLE
    item_kind: str | None = None
    item_id: str | None = None
    preview_visible = root is not None

    curses.curs_set(0)
    stdscr.keypad(True)
    # Force blocking getch. A prior "more" excursion (e.g. ReceiveScreen) may
    # have left a non-blocking timeout set; without this the re-entered picker
    # would spin at 100% CPU. No-op on the one-shot `pick()` path.
    stdscr.timeout(-1)
    try:
        curses.mousemask(curses.BUTTON1_CLICKED | curses.BUTTON1_DOUBLE_CLICKED)
    except curses.error:
        pass
    theme = _setup_theme()
    cursor_ni: int = 0
    viewport = 0
    filter_active = False
    filter_buf = ""
    sort_mode = "alpha"
    preview_cache: dict[tuple[int, int, int], list[str]] = {}

    def _sort_key(n: Node):
        return (-n.size, n.name)

    while True:
        sk = _sort_key if sort_mode == "size" else None
        if filter_buf:
            q = filter_buf.lower()
            matches = [i for i, n in enumerate(nodes) if q in n.rel.lower()]
            if sk is not None:
                matches.sort(key=lambda i: sk(nodes[i]))
            visible = matches
        else:
            visible = visible_indices(nodes, sort_key=sk)

        h, w = stdscr.getmaxyx()
        list_h = max(1, h - 3)
        if visible:
            if cursor_ni not in visible:
                cursor_ni = visible[0]
            cursor_pos = visible.index(cursor_ni)
            if cursor_pos < viewport:
                viewport = cursor_pos
            elif cursor_pos >= viewport + list_h:
                viewport = cursor_pos - list_h + 1
        else:
            cursor_pos = 0
            viewport = 0

        show_preview = preview_visible and root is not None and w >= PREVIEW_MIN_TERMINAL_WIDTH
        if show_preview:
            tree_w = max(40, int(w * 0.6))
            preview_x = tree_w + 1
            preview_w = max(0, w - preview_x)
        else:
            tree_w = w
            preview_x = preview_w = 0

        stdscr.erase()
        if not visible:
            try:
                stdscr.addstr(0, 0, "(no matches)", theme["dim"])
            except curses.error:
                pass
        for row in range(list_h):
            vi = viewport + row
            if vi >= len(visible):
                break
            ni = visible[vi]
            n = nodes[ni]
            check = "[x]" if n.checked else "[ ]"
            indent = "" if filter_buf else "  " * n.depth
            if n.is_dir:
                glyph = "v " if n.expanded else "> "
            else:
                glyph = "  "
            label = n.rel if filter_buf else n.name
            if n.is_dir and not label.endswith("/"):
                label += "/"
            prefix = f"{check} {indent}{glyph}{label}"
            if n.read_error:
                stat_variants = ("?  ?  ?", "?  ?", "?")
            else:
                s_size = _fmt_size(n.size)
                s_loc = _fmt_loc(n.loc)
                s_tok = _fmt_tokens(n.tokens)
                stat_variants = (
                    f"{s_size}  {s_loc}  {s_tok}",
                    f"{s_size}  {s_loc}",
                    s_size,
                )
            chosen_suffix = ""
            gap = 2
            avail = tree_w - 1
            for cand in stat_variants:
                if len(prefix) + gap + len(cand) <= avail:
                    chosen_suffix = cand
                    break
            if chosen_suffix:
                pad_len = avail - len(prefix) - len(chosen_suffix)
                main = prefix + " " * pad_len
            else:
                main = prefix[:avail]
            if verb != Verb.BUNDLE:
                attr = theme["dim"]
            elif n.checked:
                attr = theme["checked"]
            elif n.is_dir:
                attr = theme["dir"]
            else:
                attr = theme["file"]
            suffix_attr = theme["dim"]
            if vi == cursor_pos:
                attr |= theme["cursor"]
                suffix_attr |= theme["cursor"]
            try:
                stdscr.addstr(row, 0, main, attr)
                if chosen_suffix:
                    stdscr.addstr(row, len(main), chosen_suffix, suffix_attr)
            except curses.error:
                pass

        if show_preview and preview_w > 0:
            cur_node = nodes[cursor_ni]
            preview_lines: list[str]
            if cur_node.is_dir or root is None:
                preview_lines = []
            else:
                cache_key = (cursor_ni, list_h, preview_w)
                cached = preview_cache.get(cache_key)
                if cached is None:
                    cached = render_preview(
                        root / cur_node.rel,
                        list_h,
                        preview_w,
                    )
                    preview_cache[cache_key] = cached
                preview_lines = cached
            for row, line in enumerate(preview_lines[:list_h]):
                try:
                    stdscr.addstr(row, preview_x, line, theme["dim"])
                except curses.error:
                    pass

        summary = compute_summary(nodes)
        if h >= 3:
            footer = format_footer(
                destination,
                include_tree,
                summary,
                max(1, w - 1),
                verb,
            )
            try:
                stdscr.addstr(h - 3, 0, footer, theme["dim"])
            except curses.error:
                pass
        if filter_active or filter_buf:
            try:
                stdscr.addstr(h - 2, 0, "/ ", theme["filter"])
                stdscr.addstr(filter_buf[: max(0, w - 3)], theme["filter"])
            except curses.error:
                pass
        elif banner:
            # Transient "last action" notice; shares row h-2 with the filter
            # input, so only drawn when the filter is inactive and empty.
            try:
                stdscr.addstr(h - 2, 0, banner[: max(1, w - 1)], theme["filter"])
            except curses.error:
                pass
        more_hint = "  m:more" if allow_more else ""
        if len(verb_allowed) > 1:
            status = (
                "space:toggle  /:filter  v:verb  d:dest  t:tree  p:preview  "
                "s:sort  a:toggle-visible  enter:run" + more_hint + "  q:quit"
            )
        else:
            status = (
                "space:toggle  /:filter  d:dest  t:tree  p:preview  "
                "s:sort  a:toggle-visible  enter:write" + more_hint + "  q:quit"
            )
        try:
            stdscr.addstr(h - 1, 0, status[: w - 1], theme["dim"])
        except curses.error:
            pass
        stdscr.refresh()

        ch = stdscr.getch()

        if ch == curses.KEY_RESIZE:
            continue

        if filter_active:
            filter_active, filter_buf = _apply_filter_key(ch, filter_active, filter_buf)
            continue

        if ch == curses.KEY_MOUSE:
            try:
                _, _mx, my, _mz, bstate = curses.getmouse()
            except curses.error:
                continue
            if 0 <= my < list_h:
                new_pos = viewport + my
                if 0 <= new_pos < len(visible):
                    cursor_pos = new_pos
                    cursor_ni = visible[cursor_pos]
                    n = nodes[cursor_ni]
                    if bstate & curses.BUTTON1_DOUBLE_CLICKED and n.is_dir:
                        n.expanded = not n.expanded
                    elif verb == Verb.BUNDLE:
                        cascade_check(nodes, cursor_ni, not n.checked)
            continue

        if visible and ch in (curses.KEY_DOWN, ord("j")):
            cursor_pos = min(cursor_pos + 1, len(visible) - 1)
            cursor_ni = visible[cursor_pos]
        elif visible and ch in (curses.KEY_UP, ord("k")):
            cursor_pos = max(cursor_pos - 1, 0)
            cursor_ni = visible[cursor_pos]
        elif visible and ch == curses.KEY_NPAGE:
            cursor_pos = min(cursor_pos + list_h, len(visible) - 1)
            cursor_ni = visible[cursor_pos]
        elif visible and ch == curses.KEY_PPAGE:
            cursor_pos = max(cursor_pos - list_h, 0)
            cursor_ni = visible[cursor_pos]
        elif visible and ch in (curses.KEY_HOME, ord("g")):
            cursor_pos = 0
            cursor_ni = visible[0]
        elif visible and ch in (curses.KEY_END, ord("G")):
            cursor_pos = len(visible) - 1
            cursor_ni = visible[cursor_pos]
        elif visible and ch == ord(" ") and verb == Verb.BUNDLE:
            cascade_check(nodes, cursor_ni, not nodes[cursor_ni].checked)
        elif visible and ch in (curses.KEY_RIGHT, ord("l")):
            if nodes[cursor_ni].is_dir:
                nodes[cursor_ni].expanded = True
        elif visible and ch in (curses.KEY_LEFT, ord("h")):
            n = nodes[cursor_ni]
            if n.is_dir and n.expanded:
                n.expanded = False
            elif n.parent is not None:
                cursor_ni = n.parent
        elif ch == ord("E"):
            for nn in nodes:
                if nn.is_dir:
                    nn.expanded = True
        elif ch == ord("C"):
            for nn in nodes:
                if nn.is_dir:
                    nn.expanded = False
        elif ch == ord("/"):
            filter_active = True
        elif ch == 27:
            filter_buf = ""
        elif ch == ord("a") and verb == Verb.BUNDLE:
            any_unchecked = any(not nodes[v].checked for v in visible)
            for v in visible:
                cascade_check(nodes, v, any_unchecked)
        elif ch == ord("s"):
            sort_mode = "size" if sort_mode == "alpha" else "alpha"
        elif ch == ord("d"):
            destination = cycle_destination(destination, cycle_allowed)
        elif ch == ord("t"):
            include_tree = not include_tree
        elif ch == ord("p"):
            preview_visible = not preview_visible
        elif ch == ord("v"):
            verb = cycle_verb(verb, verb_allowed)
        elif ch == ord("m") and allow_more:
            return PICKER_MORE
        elif ch in (10, 13):
            if verb == Verb.ITEM:
                if root is None:
                    continue
                picked = _prompt_item_id(stdscr, root)
                if picked is None:
                    continue
                item_kind, item_id = picked
            break
        elif ch in (ord("q"), 3):
            cancelled = True
            break

    if cancelled:
        return None
    if verb == Verb.BUNDLE:
        selected = {n.rel for n in nodes if n.checked and not n.is_dir}
    else:
        selected = set()
    return PickResult(
        selected=selected,
        destination=destination,
        include_tree=include_tree,
        verb=verb,
        item_kind=item_kind,
        item_id=item_id,
    )


def pick(
    nodes: list[Node],
    root: Path | None = None,
    initial_destination: Destination = Destination.FILE,
    initial_include_tree: bool = True,
    allow_git_verbs: bool = False,
) -> PickResult | None:
    """CLI entry: run `_picker_ui` under its own `curses.wrapper`.

    The interactive picker loop (`_run_picker_loop`) calls `_picker_ui`
    directly instead (curses.wrapper can't nest).
    `allow_git_verbs=True` enables the `v` verb cycle through Commit/PR/Item
    in the footer; callers should pass True only when `root` is a git repo.
    """
    if not nodes:
        return PickResult(set(), initial_destination, initial_include_tree)
    # curses.wrapper passes *args/**kwds through and returns the callable's
    # value (and restores the terminal on exception), so no accumulator needed.
    try:
        return curses.wrapper(
            _picker_ui,
            nodes,
            root,
            initial_destination,
            initial_include_tree,
            allow_stdout=True,
            allow_git_verbs=allow_git_verbs,
        )
    except KeyboardInterrupt:
        return None


# ========== nomnom/tui/feed.py ==========
# The Feed screen: the TUI's home.

_SIDE_W = 28  # the left pane, when the terminal is wide enough for one
_SIDE_MIN_W = 96


class FeedScreen(Screen):
    """The channel as a feed: read, search, write, edit, pin, delete, save.

    Opens on the device's cached copy, so it shows at once and works without
    the relay. A background thread long-polls the relay for changes, turns
    them into cache steps (`_sync_rows`) and queues them; `on_idle` applies
    them to the list and the cache on the curses thread. Things this device
    does (post, edit, pin, delete, save) also run on a thread, so the screen
    keeps drawing while the network is slow, and their effect comes back
    through the sync path: the list only ever shows what the relay holds.

    As the home screen (`home=True`) it also leads to the channel screen (`c`)
    and the repo bundler (`b`); `want` says which the user asked for when the
    screen closes.
    """

    title = "Feed"
    help_lines = [
        "j / k        move            g / G     first / last",
        "enter        open the post   esc       back",
        "n            new post        e         edit the post's text",
        "p            pin / unpin     d         delete (asks first)",
        "s            save the post's files into the current directory",
        "/            search the text, file names and authors",
        "r            reconnect       c         channel and devices",
        "writing:  ctrl-d = publish, esc = cancel, ctrl-e = open in $EDITOR",
        "          ctrl-t = attach a file (new posts)",
        "          arrows, home / end, ctrl-w, ctrl-u, ctrl-k edit the text",
    ]
    _TICK_MS = 250
    _RETRY_S = 2.0
    _THROTTLED_S = 60.0

    def __init__(self, *, home: bool = False) -> None:
        self.home = home
        self.want = ""  # "bundle" when the user asked for the bundler
        self.jobs = _Jobs()
        self._open()

    def _open(self) -> None:
        self.feed = _the_channel()
        self.posts: dict[str, dict] = {}
        self.cursor = 0
        self.db = None
        # list | detail | compose | edit | attach | confirm | discard
        self.mode = "list"
        self.sel = 0
        self.scroll = 0  # first visible line in detail mode
        self.search = TextBuffer()
        self.searching = False
        self.editor = TextBuffer(multiline=True)  # text being written
        self.draft = ""  # an abandoned new post, offered back on `n`
        self.attach: list[str] = []
        self.path = TextBuffer()
        self.editing: dict | None = None
        self.status = ""
        self.error = ""
        self.link = "connecting"  # connecting | live | offline | throttled | stopped
        self.meta: dict | None = None  # {used, quota} from the relay
        self.cursor_at = None
        self._tick = 0
        self._jump_to: str | None = None  # a post just written here; select it on arrival
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if self.feed is None:
            self.error = _no_channel_hint()
            return
        try:
            self.db = _cache_open()
            self.posts, self.cursor = _cache_load(self.db, self.feed.feed_id)
        except Exception as e:  # a broken cache must not take the feed down
            self.db = None
            self.status = f"cache unavailable ({e}); nothing will be kept offline"
        if not self.status:
            self.status = "syncing..."

    # The text inputs, as plain strings.

    @property
    def buf(self) -> str:
        return self.editor.text

    @buf.setter
    def buf(self, text: str) -> None:
        self.editor.set(text)

    @property
    def query(self) -> str:
        return self.search.text

    @query.setter
    def query(self, text: str) -> None:
        self.search.set(text)

    @property
    def path_buf(self) -> str:
        return self.path.text

    @path_buf.setter
    def path_buf(self, text: str) -> None:
        self.path.set(text)

    @property
    def busy(self) -> str:
        return self.jobs.busy

    @property
    def typing(self) -> bool:
        return self.searching or self.mode in ("compose", "edit", "attach")

    # ----- what is on screen -----

    def visible(self) -> list[dict]:
        return _feed_filter(_feed_sorted(self.posts.values()), self.query)

    def current(self) -> dict | None:
        posts = self.visible()
        if not posts:
            return None
        self.sel = max(0, min(self.sel, len(posts) - 1))
        return posts[self.sel]

    def _select(self, sid: str | None) -> None:
        """Keep the cursor on the same post when the list changes under it."""
        if sid is None:
            return
        for i, p in enumerate(self.visible()):
            if p["sid"] == sid:
                self.sel = i
                return

    def _who(self, post: dict) -> str:
        return "you" if post["smid"] == self.feed.member_id else post["sender"]

    def _detail_lines(self, post: dict, width: int) -> list[str]:
        head = f"{self._who(post)} · {_fmt_when(post['pa'])}"
        if post["ea"]:
            head += f" · edited {_fmt_when(post['ea'])}"
        if post["pinned"]:
            head += " · pinned"
        lines = [head, f"id {_short_id(post['sid'])}", ""]
        for para in post["text"].split("\n"):
            lines += _wrap(para, width) if para.strip() else [""]
        if post["att"]:
            lines += ["", f"files ({len(post['att'])}), s to save:"]
            lines += [f"  {a['fn']}  {_fmt_size(a['fs'])}" for a in post["att"]]
        return lines

    def _link_text(self) -> str:
        return {
            "connecting": "connecting...",
            "live": "live",
            "offline": "offline, retrying",
            "throttled": "locked out, waiting",
            "stopped": "not connected (r to retry)",
        }[self.link]

    def _side(self, h: int) -> list[tuple[str, str]]:
        """The left pane: connection, search, devices, storage."""
        rows: list[tuple[str, str]] = [(" nomnom", "filter"), (f" {self._link_text()}", "dim")]
        rows += [("", ""), (" search  /", "dim")]
        rows.append((f"  {self.query}" if self.query else "  (everything)", ""))
        devices = [m for m in self.feed.members_cache if isinstance(m, dict)]
        rows += [("", ""), (f" devices ({len(devices)})  c", "dim")]
        for m in devices:
            mine = " (you)" if m.get("member_id") == self.feed.member_id else ""
            rows.append((f"  {m.get('name', '?')}{mine}", ""))
        used, quota = (int((self.meta or {}).get(k, 0)) for k in ("used", "quota"))
        if quota > 0:
            rows += [("", ""), (" storage", "dim")]
            rows.append((f"  {_fmt_size(used)} of {_fmt_size(quota)}", ""))
        return [(_clip(t, _SIDE_W - 1), st) for t, st in rows[:h]]

    def _list_rows(self, posts: list[dict], body_h: int, w: int) -> list[tuple[str, str]]:
        """The post list with a "pinned" heading over pinned posts, windowed
        so the selected post is on screen."""
        items: list[tuple[str, int]] = []  # (heading, -1) or ("", index into posts)
        labelled = not self.query and any(p["pinned"] for p in posts)
        for i, p in enumerate(posts):
            if labelled and i == 0:
                items.append((" pinned", -1))
            if labelled and i > 0 and posts[i - 1]["pinned"] and not p["pinned"]:
                items.append((" everything else", -1))
            items.append(("", i))
        at = next(n for n, (_, i) in enumerate(items) if i == self.sel)
        top = max(0, min(at - body_h // 2, len(items) - body_h))
        rows: list[tuple[str, str]] = []
        for heading, i in items[top : top + body_h]:
            if i < 0:
                rows.append((heading, "dim"))
                continue
            p = posts[i]
            mark = "*" if p["pinned"] else " "
            who = f"{_clip(self._who(p), 12):<12}"
            line = f" {mark} {_fmt_when(p['pa'])}  {who}  {_post_summary(p)}"
            rows.append((_clip(line, w - 1), "cursor" if i == self.sel else ""))
        return rows

    def _footer(self, w: int) -> str:
        if self.feed is None:
            parts = ["c:set up or join", "b:bundle a repo", "q:quit"] if self.home else []
            return _fit_footer(parts or ["esc/q:back"], w)
        if self.mode == "confirm":
            return _clip("delete this post from every device?  y:delete  n:keep", w)
        if self.mode == "discard":
            return _clip("discard your changes?  y:discard  n:keep editing", w)
        if self.mode in ("compose", "edit"):
            parts = ["ctrl-d:publish", "esc:cancel"]
            parts += ["ctrl-t:attach"] if self.mode == "compose" else []
            return _fit_footer(parts + ["ctrl-e:$EDITOR"], w)
        if self.mode == "attach":
            return _fit_footer(["enter:attach", "esc:cancel"], w)
        if self.searching:
            return _fit_footer(["enter:keep filter", "esc:clear"], w)
        if self.mode == "detail":
            return _fit_footer(
                ["esc:back", "?:help", "j/k:scroll", "e:edit", "p:pin", "d:delete", "s:save files"],
                w,
            )
        parts = ["?:help", "n:new", "enter:open", "/:search"]
        parts += ["q:quit"] if self.home else ["q:back"]
        parts += ["e:edit", "p:pin", "d:delete", "s:save", "c:channel"]
        parts += ["b:bundle"] if self.home else []
        return _fit_footer(parts, w)

    def view(self, h: int, w: int) -> list[tuple[str, str]]:
        """The screen as rows of (text, style) for an h x w terminal, top to
        bottom. Style is a `_setup_theme` key or "". Pure, so it is testable
        without curses; `render` only paints it. Also sets `cursor_at`."""
        w = max(20, w)
        self.cursor_at = None
        side = self._side(h - 2) if self.feed is not None and w >= _SIDE_MIN_W else []
        left = _SIDE_W if side else 0
        mw = w - left  # width of the main column
        rows: list[tuple[str, str]] = []
        posts = self.visible()
        count = f"{len(posts)} of {len(self.posts)}" if self.query else f"{len(self.posts)}"
        title = f" {self.title} · {count} post{'' if len(self.posts) == 1 else 's'}"
        if not side and self.feed is not None and self.link != "live":
            title += f" · {self._link_text()}"
        if self.query or self.searching:
            title += f" · /{self.query}"
            if self.searching:
                self.cursor_at = (0, left + len(title) - len(self.query) + self.search.pos)
        rows.append((title, "filter"))
        body_h = max(1, h - 3)

        if self.feed is None:
            rows += [("", "")] + [("  " + ln, "") for ln in _wrap(self.error, mw - 4)]
            if self.home:
                rows += [
                    ("", ""),
                    ("  c   set up a channel, or join yours with its password", "dim"),
                    ("  b   bundle a repo into one text file for an LLM", "dim"),
                ]
        elif self.mode in ("compose", "edit", "attach", "discard"):
            what = "edit post" if self.editing is not None else "new post"
            rows.append((f" {what}", "dim"))
            lines, crow, ccol = self.editor.layout(mw - 4)
            extra = len(self.attach) + (2 if self.mode == "attach" else 0)
            room = max(1, body_h - 1 - extra)
            top = max(0, min(crow - room + 1, len(lines) - room)) if crow >= room else 0
            rows += [("  " + ln, "") for ln in lines[top : top + room]]
            if self.mode in ("compose", "edit"):
                self.cursor_at = (2 + crow - top, left + 2 + ccol)
            rows += [(f"  + {Path(p).name}", "dim") for p in self.attach]
            if self.mode == "attach":
                prompt = "  file to attach: "
                rows += [("", ""), (prompt + self.path_buf, "")]
                self.cursor_at = (len(rows) - 1, left + len(prompt) + self.path.pos)
        elif self.mode in ("detail", "confirm") and self.current() is not None:
            lines = self._detail_lines(self.current(), mw - 4)
            self.scroll = max(0, min(self.scroll, max(0, len(lines) - body_h)))
            rows += [("  " + ln, "") for ln in lines[self.scroll : self.scroll + body_h]]
        elif not posts:
            empty = (
                "no posts match."
                if self.posts
                else "nothing here yet. press n to write the first post."
            )
            rows += [("", ""), ("  " + empty, "dim")]
        else:
            self.sel = max(0, min(self.sel, len(posts) - 1))
            rows += self._list_rows(posts, body_h, mw)

        rows = [(_clip(text, mw - 1), style) for text, style in rows]
        while len(rows) < h - 2:
            rows.append(("", ""))
        del rows[max(1, h - 2) :]
        if side:
            pad = [("", "")] * (len(rows) - len(side))
            rows = [
                (f"{st:<{_SIDE_W - 1}}|{t}", style or sstyle)
                for (st, sstyle), (t, style) in zip(side + pad, rows)
            ]
        message = self.error if self.feed is not None and self.error else self.status
        message = self.jobs.status(self._tick) or message
        rows.append((_clip(" " + message, w - 1), "dim"))
        rows.append((self._footer(w - 1), "dim"))
        if self.cursor_at is not None and self.cursor_at[1] >= w - 1:
            self.cursor_at = (self.cursor_at[0], w - 2)
        return rows

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        self.jobs.threaded = True
        theme = _setup_theme()
        try:
            stdscr.timeout(self._TICK_MS)
        except curses.error:
            pass
        h, w = stdscr.getmaxyx()
        for y, (text, style) in enumerate(self.view(h, w)[:h]):
            try:
                stdscr.addstr(
                    y, 0, text.ljust(max(1, w - 1)) if y == 0 else text, theme.get(style, 0)
                )
            except curses.error:
                pass

    # ----- sync -----

    def _sync_worker(
        self, held: dict[str, dict], cursor: int
    ) -> None:  # pragma: no cover - background thread/IO
        """Long-poll for changes and queue them as cache steps. Network and
        crypto only; the list and the cache are touched on the curses thread."""
        relay, auth_key, feed_key = _feed_ctx(self.feed)

        def side_info() -> None:
            # The roster and storage figures for the left pane. Best effort.
            try:
                _refresh_roster(self.feed, relay, auth_key)
                self._queue.put(("meta", _relay_get_feed_meta(relay, self.feed.feed_id, auth_key)))
            except (NomnomAuthError, NomnomRateLimited):
                raise
            except NomnomError:
                pass

        with contextlib.redirect_stderr(io.StringIO()):
            wait = 0  # the first ask returns at once, so "syncing" can clear
            while not self._stop.is_set():
                try:
                    side_info()
                    rows = _relay_list_posts(
                        relay,
                        self.feed.feed_id,
                        auth_key,
                        since_seq=cursor,
                        wait_ms=wait,
                    )
                    put, remove, cursor, complete = _sync_rows(
                        self.feed,
                        relay,
                        auth_key,
                        feed_key,
                        rows,
                        cursor,
                        held,
                    )
                except NomnomAuthError as e:
                    self._queue.put(("fatal", str(e)))
                    return
                except NomnomRateLimited as e:
                    self._queue.put(("throttled", str(e)))
                    if self._stop.wait(max(self._THROTTLED_S, float(e.retry_after))):
                        return
                    continue
                except NomnomError as e:
                    self._queue.put(("error", f"offline: {e}"))
                    if self._stop.wait(self._RETRY_S):
                        return
                    continue
                except Exception as e:  # keep the TUI alive on unexpected faults
                    self._queue.put(("fatal", str(e)))
                    return
                for sid in remove:
                    held.pop(sid, None)
                for p in put:
                    held[p["sid"]] = p
                self._queue.put(("changes", (put, remove, cursor, bool(rows))))
                wait = _RELAY_DEFAULT_WAIT_MS if not rows or complete else 0
                if not complete and self._stop.wait(self._RETRY_S):
                    return

    def apply_changes(self, put: list[dict], remove: list[str], cursor: int) -> None:
        """Fold one sync step into the list and the cache."""
        keep = (self.current() or {}).get("sid")
        for sid in remove:
            self.posts.pop(sid, None)
        for p in put:
            self.posts[p["sid"]] = p
        self.cursor = max(self.cursor, cursor)
        if self.db is not None:
            try:
                _cache_apply(self.db, self.feed.feed_id, put=put, remove=remove, cursor=cursor)
            except Exception as e:
                self.status = f"could not write the cache: {e}"
        if self._jump_to is not None and any(p["sid"] == self._jump_to for p in put):
            keep, self._jump_to = self._jump_to, None
        self._select(keep)
        if self.mode in ("detail", "confirm") and keep in remove:
            self.mode = "list"
            self.status = "that post was deleted on another device"
        if self.editing is not None and self.editing["sid"] in remove:
            self.status = "the post you are editing was deleted on another device"

    def _start_sync(self) -> None:  # pragma: no cover - starts a thread
        self._stop = threading.Event()
        self.link = "connecting"
        self._thread = threading.Thread(
            target=self._sync_worker,
            args=(dict(self.posts), self.cursor),
            daemon=True,
        )
        self._thread.start()

    def _take(self, kind: str, payload) -> None:
        """Apply one message from a background thread."""
        if kind == "changes":
            put, remove, cursor, had_rows = payload
            self.apply_changes(put, remove, cursor)
            self.error = ""
            self.link = "live"
            if self.status.startswith(("syncing", "offline")) or had_rows:
                self.status = "up to date"
        elif kind == "meta":
            self.meta = payload
        else:
            self.error = payload
            self.link = {"error": "offline", "throttled": "throttled"}.get(kind, "stopped")

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        self._tick += 1
        self.jobs.drain()
        if self.feed is None:
            return ScreenAction.CONTINUE
        if self._thread is None and not self._stop.is_set():
            self._start_sync()
        while True:
            try:
                kind, payload = self._queue.get_nowait()
            except queue.Empty:
                break
            self._take(kind, payload)
        return ScreenAction.CONTINUE

    # ----- actions -----

    def _run(self, doing: str, done: str, fn, then=None) -> None:
        """Do something that talks to the relay, off the curses thread.
        `then(result)` runs after success; failure becomes the error line."""

        def ok(result) -> None:
            self.status = done
            if then is not None:
                then(result)

        def failed(message: str) -> None:
            self.error = message

        self.error = ""
        if not self.jobs.run(doing, fn, ok, failed):
            self.status = f"still {self.jobs.busy}"

    def _close(self) -> None:
        self._stop.set()
        if self.db is not None:
            try:
                self.db.close()
            except Exception:
                pass
            self.db = None

    def _leave(self, stdscr) -> ScreenAction:
        self._close()
        if stdscr is not None:
            try:
                stdscr.timeout(-1)
            except curses.error:
                pass
        return ScreenAction.BACK

    def on_resume(self) -> None:
        """Back from the channel screen: the device may have joined or left."""
        now = _the_channel()
        if (now.feed_id if now else None) != (self.feed.feed_id if self.feed else None):
            self._close()
            self._open()
        elif now is not None:
            self.feed.members_cache = now.members_cache

    def _to_list(self) -> None:
        self.mode, self.editing = "list", None
        self.editor.set("")

    def _publish(self) -> None:
        text = self.buf.strip()
        if self.mode == "edit":
            post = self.editing
            if text == post["text"]:
                self._to_list()
                self.status = "no changes"
                return
            self._run(
                "saving",
                "saved",
                lambda: _feed_edit(self.feed, post, text),
                lambda _r: self._to_list(),
            )
            return
        files: list[tuple[str, bytes]] = []
        try:
            for p in self.attach:
                files.append((Path(p).name, Path(p).read_bytes()))
        except OSError as e:
            self.error = f"cannot read {p}: {e}"
            return
        if not text and not files:
            self.error = "nothing to post yet."
            return

        def posted(result) -> None:
            self._to_list()
            self.draft, self.attach = "", []
            self._jump_to = result[0]

        self._run("posting", "posted", lambda: _feed_post(self.feed, text, files), posted)

    def _open_editor(self, stdscr) -> None:  # pragma: no cover - leaves curses
        if stdscr is None:
            return
        curses.endwin()
        try:
            text = _edit_in_editor(self.buf)
        finally:
            stdscr.refresh()
        if text is None:
            self.error = "set $EDITOR (or $VISUAL) to write in your own editor."
        else:
            self.editor.set(text.rstrip("\n"))

    def _key_writing(self, ch: int, stdscr=None) -> ScreenAction:
        if self.busy:
            return ScreenAction.CONTINUE  # publishing; the text stays until it lands
        if self.mode == "attach":
            if ch == 27:
                self.mode, self.path_buf = "compose", ""
            elif ch in (10, 13):
                p = Path(self.path_buf.strip()).expanduser()
                if not self.path_buf.strip():
                    self.mode = "compose"
                elif not p.is_file():
                    self.error = f"not a file: {p}"
                elif len(self.attach) >= _POST_MAX_ATTACHMENTS:
                    self.error = f"a post holds at most {_POST_MAX_ATTACHMENTS} files."
                else:
                    self.attach.append(str(p))
                    self.mode, self.path_buf, self.error = "compose", "", ""
            else:
                self.path.key(ch)
            return ScreenAction.CONTINUE
        if ch == 27:
            if self.mode == "edit" and self.buf.strip() != self.editing["text"]:
                self.mode = "discard"  # ask before throwing an edit away
                return ScreenAction.CONTINUE
            if self.mode == "compose":
                self.draft = self.buf  # offered back by the next `n`
                self.status = "draft kept; n to continue it" if self.buf.strip() else ""
            self._to_list()
            self.error = ""
        elif ch == 4:  # ctrl-d
            self._publish()
        elif ch == 5:  # ctrl-e
            self._open_editor(stdscr)
        elif ch == 20 and self.mode == "compose":  # ctrl-t
            self.mode, self.path_buf = "attach", ""
        else:
            self.editor.key(ch)
        return ScreenAction.CONTINUE

    def _key_no_channel(self, ch: int, stdscr):
        if self.home and ch == ord("c"):
            return ChannelScreen()
        if self.home and ch == ord("b"):
            self.want = "bundle"
            return self._leave(stdscr)
        return self._leave(stdscr) if ch in (ord("q"), 3, 27) else ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.feed is None:
            return self._key_no_channel(ch, stdscr)
        if self.mode in ("compose", "edit", "attach"):
            return self._key_writing(ch, stdscr)
        if self.mode == "discard":
            if ch in (ord("y"), ord("Y")):
                self._to_list()
                self.status = "changes discarded"
            else:
                self.mode = "edit"
            return ScreenAction.CONTINUE
        if self.searching:
            if ch in (10, 13):
                self.searching = False
            elif ch == 27:
                self.searching, self.query = False, ""
            else:
                self.search.key(ch)
            self.sel = 0
            return ScreenAction.CONTINUE
        post = self.current()
        if self.mode == "confirm":
            self.mode = "list"
            if ch in (ord("y"), ord("Y")) and post is not None:

                def gone(_result) -> None:
                    # Do not wait for the relay to say so: it accepted, it is gone.
                    self.apply_changes([], [post["sid"]], self.cursor)
                    self.status = "deleted"

                self._run("deleting", "deleted", lambda: _feed_delete(self.feed, post), gone)
            return ScreenAction.CONTINUE
        if ch in (3, ord("q")):
            return self._leave(stdscr)
        if ch == 27:
            if self.mode == "detail":
                self.mode, self.scroll = "list", 0
            elif self.query:
                self.query, self.sel = "", 0
            elif not self.home:
                return self._leave(stdscr)
            return ScreenAction.CONTINUE
        self.error = ""
        if ch == ord("n"):
            self.mode, self.buf, self.editing = "compose", self.draft, None
        elif ch == ord("/"):
            self.mode, self.searching, self.scroll = "list", True, 0
        elif ch == ord("c"):
            return ChannelScreen()
        elif ch == ord("b") and self.home:
            self.want = "bundle"
            return self._leave(stdscr)
        elif ch == ord("r"):
            if self.link in ("live", "connecting"):
                self.status = "already connected"
            else:
                self._stop.set()
                self._thread = None
                self._stop = threading.Event()  # on_idle starts a fresh worker
                self.link, self.status = "connecting", "reconnecting..."
        elif ch in (curses.KEY_DOWN, ord("j")):
            if self.mode == "detail":
                self.scroll += 1
            else:
                self.sel += 1
        elif ch in (curses.KEY_UP, ord("k")):
            if self.mode == "detail":
                self.scroll = max(0, self.scroll - 1)
            else:
                self.sel = max(0, self.sel - 1)
        elif ch in (ord("g"), curses.KEY_HOME) and self.mode == "list":
            self.sel = 0
        elif ch in (ord("G"), curses.KEY_END) and self.mode == "list":
            self.sel = max(0, len(self.visible()) - 1)
        elif post is None:
            pass
        elif ch in (10, 13) and self.mode == "list":
            self.mode, self.scroll = "detail", 0
        elif ch == ord("e"):
            self.mode, self.editing, self.buf = "edit", post, post["text"]
        elif ch == ord("p"):
            want = not post["pinned"]
            self._run(
                "pinning" if want else "unpinning",
                "pinned" if want else "unpinned",
                lambda: _feed_set_pinned(self.feed, post, want),
            )
        elif ch == ord("d"):
            self.mode = "confirm"
        elif ch == ord("s"):
            if not post["att"]:
                self.status = "this post has no files"
            else:

                def saved(paths) -> None:
                    self.status = "saved " + ", ".join(p.name for p in paths)

                self._run(
                    "downloading",
                    "",
                    lambda: _feed_save_attachments(self.feed, post, Path.cwd()),
                    saved,
                )
        self.current()  # clamp the selection
        return ScreenAction.CONTINUE


# ========== nomnom/bundler/emit.py ==========
# Send a finished bundle to a file, stdout, the clipboard or the channel.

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


# ========== nomnom/tui/app.py ==========
# TUI shell: the screen loop, the more-menu and the picker loop.

def show_help_modal(stdscr, lines: list[str]) -> None:  # pragma: no cover
    """Centered modal listing keybindings. Closes on any key.

    Forces stdscr.timeout(-1) (blocking) for the duration of its getch — the
    caller may have set a non-blocking timeout for a progress poll, which
    would otherwise close the modal in ~100ms before the user can read it.
    """
    body = [" nomnom keys ".center(40, "─"), *lines, "─" * 40, " press any key to close "]
    _draw_overlay(stdscr, body, min_w=40)
    _modal_wait_key(stdscr)


def _place_cursor(stdscr, at: tuple[int, int] | None) -> None:  # pragma: no cover
    """Show the terminal cursor at `at`, or hide it."""
    try:
        if at is None:
            curses.curs_set(0)
            return
        h, w = stdscr.getmaxyx()
        curses.curs_set(1)
        stdscr.move(min(at[0], h - 1), min(at[1], w - 1))
    except curses.error:
        pass


def _drive_screens(stdscr, initial: Screen) -> None:  # pragma: no cover - curses I/O
    """Drive a stack of Screen instances on an existing `stdscr` until the
    stack empties (BACK past the root) or a screen returns QUIT.

    Runs without its own `curses.wrapper`, so `_run_picker_loop` can call it
    from inside its own wrapper for a "more" excursion (curses.wrapper cannot
    nest)."""
    stdscr.keypad(True)
    stack: list[Screen] = [initial]
    while stack:
        current = stack[-1]
        stdscr.erase()
        current.render(stdscr)
        _place_cursor(stdscr, current.cursor_at)
        stdscr.refresh()
        ch = stdscr.getch()
        if ch == curses.KEY_RESIZE:
            continue
        if ch == -1:
            # Non-blocking getch timed out; the active screen set its own
            # poll interval and gets an idle tick to do work (e.g. the
            # receiver long-polls; a progress bar just redraws).
            result = current.on_idle(stdscr)
        elif ch == ord("?") and not current.typing:
            show_help_modal(stdscr, current.help_lines)
            continue
        else:
            result = current.handle_key(ch, stdscr)
        if isinstance(result, Screen):
            stack.append(result)
        elif result == ScreenAction.BACK:
            stack.pop()
            try:
                stdscr.timeout(-1)  # the screen below sets its own on render
            except curses.error:
                pass
            if stack:
                stack[-1].on_resume()
        elif result == ScreenAction.QUIT:
            return


# Verbs the file picker can't reach on its own (Bundle/Send are the picker's
# `d` destinations; Commit/PR/Item are its `v` verb cycle). These live behind
# the picker's `m` "more" overlay.
_MORE_VERBS: tuple[str, ...] = ("Feed", "Channel", "Rebuild", "Extensions")

_MORE_DESCS: dict[str, str] = {
    "Feed": "Read and write your channel's notes and files",
    "Channel": "Show the channel relay + devices; add this device",
    "Rebuild": "Reconstruct a file tree from a bundle .txt",
    "Extensions": "Edit the text/binary/name/secret lists",
}


def _open_more_verb(name: str) -> Screen:
    """Map a `_MORE_VERBS` label to the Screen to drive."""
    if name == "Feed":
        return FeedScreen()
    if name == "Channel":
        return ChannelScreen()
    if name == "Rebuild":
        return RebuildScreen()
    if name == "Extensions":
        return ExtensionsScreen()
    raise AssertionError(
        f"unmapped more-menu verb: {name!r}",
    )  # every label in _MORE_VERBS is handled above


def _more_menu(stdscr) -> str | None:  # pragma: no cover - curses I/O
    """Centered overlay listing `_MORE_VERBS`. Returns the chosen label on
    Enter, or None on Esc/q. Modeled on `_prompt_item_id`."""
    cursor = 0
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        body = [" more ".center(50, "─"), ""]
        for i, verb in enumerate(_MORE_VERBS):
            marker = ">" if i == cursor else " "
            body.append(f" {marker} {verb:<12} {_MORE_DESCS[verb]}")
        body.extend(["", "─" * 50, "  j/k: move   enter: open   esc: back"])
        _draw_overlay(stdscr, body)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3, ord("q")):
            return None
        if ch in (curses.KEY_DOWN, ord("j")):
            cursor = (cursor + 1) % len(_MORE_VERBS)
        elif ch in (curses.KEY_UP, ord("k")):
            cursor = (cursor - 1) % len(_MORE_VERBS)
        elif ch in (10, 13):
            return _MORE_VERBS[cursor]


def _scan_to_nodes(root: Path) -> tuple[list[Node], list[ScanItem]]:
    """Scan `root` into picker nodes with the bundle defaults (gitignore
    honored, secrets skipped). Returns (nodes, file_items); callers treat an
    empty `file_items` as "nothing to pick". Shared by the bare-picker entry
    and the post-excursion rescan so their scan behavior can't drift."""
    gi = load_gitignore(root)
    items = scan_repo(root, gi, skip_secrets=True)
    file_items = [it for it in items if not it.is_dir]
    if not file_items:
        return [], []
    stats = collect_stats(root, items)
    return build_tree(items, stats=stats), file_items


def _emit_picker_result(stdscr, result: PickResult, root: Path):
    """Run the picker's chosen action (bundle emit or git verb) with stdout/
    stderr captured so curses keeps the screen. Returns (messages, error,
    banner): `messages` = captured status lines, `error` = non-empty on
    failure, `banner` = a one-line notice for the next picker render.

    stdout/stderr are redirected so the handlers' progress prints don't
    corrupt the display."""
    repo_name = root.name
    if result.verb == Verb.BUNDLE and not result.selected:
        return [], "", "no files selected."

    messages: list[str] = []
    error = ""
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = 0
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            if result.verb == Verb.BUNDLE:
                rc, lines = _emit_bundle(
                    repo_name,
                    root,
                    sorted(result.selected),
                    result.include_tree,
                    result.destination,
                )
                messages = list(lines)
            else:
                rc = _run_picker_verb(result, root, include_diff=False)
    except NomnomError as e:
        error = str(e)
    captured = (err_buf.getvalue() + out_buf.getvalue()).rstrip("\n")
    if captured:
        messages += captured.splitlines()
    if rc != 0 and not error and messages:
        error = messages[-1]
    banner = error or (messages[-1] if messages else "done.")
    return messages, error, banner


def _result_modal(stdscr, messages: list[str], error: str) -> None:  # pragma: no cover - curses I/O
    """Blocking modal showing an action's full (possibly multi-line) output.

    The picker's status row only fits one line, so failures and multi-line
    notices get the whole message here rather than a truncated one-liner."""
    title = " error " if error else " result "
    body = [title.center(50, "─"), *messages, "─" * 50, " press any key to continue "]
    _draw_overlay(stdscr, body)
    _modal_wait_key(stdscr)


def _run_picker_loop(
    stdscr, root: Path, nodes: list[Node]
) -> None:  # pragma: no cover - curses I/O
    """Interactive home: run the file picker, emit on Enter, and loop back
    into the picker with the selection intact. `q` exits; `m` opens the "more"
    overlay and drives the chosen Screen, then returns to the picker."""
    destination = Destination.FILE
    include_tree = True
    verb = Verb.BUNDLE
    banner: str | None = None
    allow_git = _is_inside_git_repo(root)
    while True:
        result = _picker_ui(
            stdscr,
            nodes,
            root=root,
            initial_destination=destination,
            initial_include_tree=include_tree,
            allow_stdout=False,
            allow_git_verbs=allow_git,
            allow_more=True,
            banner=banner,
            initial_verb=verb,
        )
        if result is None:  # q → quit the app
            return
        if result is PICKER_MORE:
            choice = _more_menu(stdscr)
            if choice is not None:
                _drive_screens(stdscr, _open_more_verb(choice))
                # Rescan so the picker reflects filesystem/exclude changes the
                # excursion made: Rebuild writes files into cwd;
                # Extensions can add secret/binary patterns that must drop
                # files from the next bundle. Keep the old nodes if the rescan
                # comes back empty (would otherwise busy-loop on an empty list).
                if choice in ("Rebuild", "Extensions"):
                    fresh, files = _scan_to_nodes(root)
                    if files:
                        nodes = fresh
            banner = None
            # The next _picker_ui call re-asserts timeout/keypad/curs_set on
            # entry, so no terminal-state fixups are needed here.
            continue
        messages, error, banner = _emit_picker_result(stdscr, result, root)
        # Surface multi-line output / failures in full; the one-line banner
        # alone would truncate them to the last line.
        if error or len(messages) > 1:
            _result_modal(stdscr, messages or [banner], error)
        # Destination/tree/verb reset inside _picker_ui each call; carry them
        # forward so a second action doesn't silently revert to file/bundle.
        destination = result.destination
        include_tree = result.include_tree
        verb = result.verb


def _scan_for_picker(root: Path) -> tuple[list[Node], str]:
    """Scan `root` for the picker, outside curses so progress can print.
    Returns (nodes, "") or ([], why there is nothing to pick)."""
    if not root.name:
        return [], f"cannot derive a repo name from {root}"
    try:
        print(f"scanning {root} ...", file=sys.stderr)
        nodes, files = _scan_to_nodes(root)
    except NomnomError as e:
        return [], str(e)
    if not files:
        # A picker with no file nodes returns at once and would busy-loop.
        hint = " (for git context: nomnom commit / pr / item)" if _is_inside_git_repo(root) else ""
        return [], f"no files to bundle in {root.name}{hint}"
    return nodes, ""


def _run_home(root: Path) -> int:  # pragma: no cover - curses I/O
    """The interactive home, what bare `nomnom` opens: the feed. `b` there
    goes to the bundler's file picker on `root`; quitting the picker comes
    back to the feed."""
    os.environ.setdefault("ESCDELAY", "25")  # esc should not wait a second
    note = ""
    try:
        while True:
            home = FeedScreen(home=True)
            if note:
                home.status = note
            _set_tui_active(True)
            try:
                curses.wrapper(_drive_screens, home)
            finally:
                _set_tui_active(False)
            if home.want != "bundle":
                return 0
            nodes, note = _scan_for_picker(root)
            if not nodes:
                continue
            _set_tui_active(True)
            try:
                curses.wrapper(_run_picker_loop, root, nodes)
            finally:
                _set_tui_active(False)
    except KeyboardInterrupt:
        return 130
    except NomnomError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


# ========== nomnom/cli.py ==========
# Argument parsing and the `nomnom` entry point.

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

with no arguments in a terminal, nomnom opens the feed (b there goes to the
bundler's file picker; `nomnom .` opens it directly).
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
        return _run_home(Path.cwd())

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


if __name__ == "__main__":
    run()
