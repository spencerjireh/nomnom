"""HKDF (RFC 5869) and Ed25519 (RFC 8032) in pure Python."""

from __future__ import annotations

import hashlib
import hmac
import secrets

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
# adversarial verify vectors (tests/test_nomnom.py::TestEd25519AdversarialVectors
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
