"""Exception types shared across nomnom."""

from __future__ import annotations


class NomnomError(Exception):
    """Raised when a precondition fails. Carries a user-readable message.

    Catch at the CLI dispatcher to print + exit non-zero; catch at TUI
    entry points to render the message in a modal."""


class NomnomTransportError(NomnomError):
    """A transient relay/network failure fetching a resource — the operation
    might succeed on retry. The receive loops use this to distinguish "couldn't
    fetch this slot right now" (leave the cursor put and retry) from a permanent
    rejection like tamper or a 404 (advance past it). Being a NomnomError, it is
    still caught by the CLI dispatcher's generic handler."""


class NomnomAuthError(NomnomError):
    """The relay does not recognise this channel (wrong password, or the
    channel no longer exists). Retrying cannot help, and every retry counts
    against this network's address in the relay's guess throttle, so loops
    must stop on it rather than back off and try again."""


class NomnomRateLimited(NomnomError):
    """The relay is throttling this network's address after too many failed
    channel lookups. Loops must wait a good while before the next request."""
