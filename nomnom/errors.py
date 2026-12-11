"""Exception types shared across nomnom.

Each carries the process exit code the CLI uses for it, so a script can tell
"not joined" from "offline" without parsing the message.
"""

from __future__ import annotations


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
