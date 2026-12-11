"""The relay HTTP client: config, request signing and every relay call."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import json
import secrets
import socket
import time
import urllib.parse
from pathlib import Path
from typing import Any, NoReturn

from .crypto import (
    _relay_split_url,
    _request_mac,
)
from .errors import (
    NomnomAuthError,
    NomnomError,
    NomnomQuotaError,
    NomnomRateLimited,
    NomnomTransportError,
)
from .store import (
    Feed,
    _atomic_write_text,
    _load_feeds_config,
    _nomnom_config_dir,
)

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
