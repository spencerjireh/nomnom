"""Small shared types for the bundler."""

from __future__ import annotations

import enum


class Destination(enum.IntEnum):
    FILE = 0
    CLIPBOARD = 1
    STDOUT = 2
    SEND = 3
