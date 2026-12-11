"""Channel keys, post sealing and signatures."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import unicodedata
import urllib.parse
from pathlib import Path

from .bundler.output import (
    _unique_path,
)
from .ed25519 import (
    _hkdf,
    ed25519_pub_from_seed,
    ed25519_sign,
    ed25519_verify,
)
from .errors import (
    NomnomError,
)

# ---------- encryption ----------
#
# Self-contained passphrase-based encryption for nomnom bundle .txt files
# (or any file). Stdlib-only by design: scrypt for key derivation, an
# HMAC-SHA256 keystream for the stream cipher (HMAC-SHA256 is a PRF under
# its key, so HMAC(key, nonce || counter) is a sound stream construction),
# and encrypt-then-HMAC for authentication. Wrong-passphrase / tamper /
# truncation all surface as a single `ValueError("authentication failed")`
# raised before any output file is written.

_NMNM_MAGIC = b"NMNM\x01"  # 4-byte tag + 1-byte format version
_NMNM_SALT_LEN = 16
_NMNM_NONCE_LEN = 12
_NMNM_MAC_LEN = 32
_NMNM_HEADER_LEN = len(_NMNM_MAGIC) + _NMNM_SALT_LEN + _NMNM_NONCE_LEN + _NMNM_MAC_LEN

# scrypt parameters: ~100ms on a modern laptop; fine for interactive use.
_NMNM_SCRYPT_N = 2**16
_NMNM_SCRYPT_R = 8
_NMNM_SCRYPT_P = 1
_NMNM_KEY_LEN = 64  # 32 bytes enc_key + 32 bytes mac_key


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=_NMNM_SCRYPT_N,
        r=_NMNM_SCRYPT_R,
        p=_NMNM_SCRYPT_P,
        maxmem=128 * 1024 * 1024,
        dklen=_NMNM_KEY_LEN,
    )
    return dk[:32], dk[32:]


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


def _pack_payload(name: str, body: bytes) -> bytes:
    header = json.dumps({"name": name, "v": 1}, ensure_ascii=False).encode("utf-8")
    if len(header) > 0xFFFF:
        raise ValueError("payload header too large")
    return len(header).to_bytes(2, "big") + header + body


def _unpack_payload(payload: bytes) -> tuple[str, bytes]:
    if len(payload) < 2:
        raise ValueError("payload truncated")
    header_len = int.from_bytes(payload[:2], "big")
    if len(payload) < 2 + header_len:
        raise ValueError("payload truncated")
    try:
        header = json.loads(payload[2 : 2 + header_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"payload header is not valid JSON: {e}") from e
    name = header.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("payload header missing 'name'")
    # Defense in depth: the embedded name is supposed to be a basename.
    if "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"refusing unsafe name in payload: {name!r}")
    return name, payload[2 + header_len :]


def seal_bytes(
    data: bytes,
    name: str,
    passphrase: str,
    *,
    _salt: bytes | None = None,
    _nonce: bytes | None = None,
) -> bytes:
    """Encrypt `data` under `passphrase`, embedding `name` in the payload.

    `_salt` and `_nonce` are test hooks; production callers leave them None
    so they're freshly random per call.
    """
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    salt = _salt if _salt is not None else secrets.token_bytes(_NMNM_SALT_LEN)
    nonce = _nonce if _nonce is not None else secrets.token_bytes(_NMNM_NONCE_LEN)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    payload = _pack_payload(name, data)
    ciphertext = _stream_xor(enc_key, nonce, payload)
    mac_input = _NMNM_MAGIC + salt + nonce + ciphertext
    mac = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    return _NMNM_MAGIC + salt + nonce + mac + ciphertext


def open_bytes(blob: bytes, passphrase: str) -> tuple[str, bytes]:
    """Verify and decrypt `blob` produced by `seal_bytes`.

    Returns (original_name, original_bytes). Raises ValueError on any
    structural problem, wrong passphrase, or tampering.
    """
    if len(blob) < _NMNM_HEADER_LEN:
        raise ValueError("ciphertext too short")
    if blob[: len(_NMNM_MAGIC)] != _NMNM_MAGIC:
        raise ValueError("not a nomnom-encrypted file (bad magic)")
    off = len(_NMNM_MAGIC)
    salt = blob[off : off + _NMNM_SALT_LEN]
    off += _NMNM_SALT_LEN
    nonce = blob[off : off + _NMNM_NONCE_LEN]
    off += _NMNM_NONCE_LEN
    mac = blob[off : off + _NMNM_MAC_LEN]
    off += _NMNM_MAC_LEN
    ciphertext = blob[off:]
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected = hmac.new(
        mac_key,
        _NMNM_MAGIC + salt + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("authentication failed")
    payload = _stream_xor(enc_key, nonce, ciphertext)
    name, body = _unpack_payload(payload)
    return name, body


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


def _urlsafe_b64decode_loose(s: str) -> bytes:
    """Decode URL-safe base64, tolerating missing padding."""
    s = s.strip()
    pad = (-len(s)) % 4
    return base64.urlsafe_b64decode(s + "=" * pad)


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


def _feed_request_mac(auth_key: bytes, method: str, path: str, ts: int) -> str:
    """Compute the per-request signature for /feeds/:id/* endpoints."""
    msg = f"{method}\n{path}\n{ts}".encode("ascii")
    return hmac.new(auth_key, msg, hashlib.sha256).hexdigest()


# A tag is `#` + a letter + letters/digits/`_`/`-`/`/`, not glued to the end of
# a word, URL fragment or HTML entity. ASCII only and case-folded, so both
# clients agree without sharing Unicode tables (the web client's copy of this
# pattern is pinned by the fixtures).
_POST_TAG_RE = re.compile(
    r"(?<![A-Za-z0-9_#&/])#([A-Za-z][A-Za-z0-9_/-]{0,63})(?![A-Za-z0-9_/-]|[^\x00-\x7f])"
)


def _post_tags(text: str) -> list[str]:
    """The tags in a post's text, lower-cased, in order of first appearance."""
    out: list[str] = []
    for m in _POST_TAG_RE.finditer(text):
        tag = m.group(1).rstrip("-/").lower()
        if tag and tag not in out:
            out.append(tag)
    return out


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
    slot_id: str,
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
        slot_id.encode("ascii"),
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
    slot_id: str,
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
    if not _POST_ID_RE.match(slot_id):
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
        slot_id=slot_id,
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
        "sid": slot_id,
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
    expect_slot_id: str | None = None,
    expect_rev: int | None = None,
) -> dict:
    """Verify and decrypt a single feed post.

    Returns the post as a dict: `sid`, `rev`, `smid`, `sik`, `pa`, `ea`,
    `text` (str) and `att` (validated attachment entries). Raises ValueError
    on tamper, signature mismatch, a malformed header, or a post that is not
    the slot/revision the caller asked the relay for (`expect_slot_id`,
    `expect_rev`): without that check a relay could answer a request for one
    post with another validly signed one.
    """
    nonce, plaintext = _feed_aead_open(_FEED_MAGIC, feed_key, blob, "feed post")
    header, body = _feed_unpack_header(plaintext)
    if header.get("v") != _POST_VERSION:
        raise ValueError(f"unsupported feed post version: {header.get('v')!r}")
    try:
        fid = header["fid"]
        slot_id = header["sid"]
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
        or not isinstance(slot_id, str)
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
    if not _POST_ID_RE.match(slot_id):
        raise ValueError("feed post has a bad slot id")
    if expect_slot_id is not None and slot_id != expect_slot_id:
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
            slot_id=slot_id,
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
        "sid": slot_id,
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
