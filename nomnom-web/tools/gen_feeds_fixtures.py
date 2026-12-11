#!/usr/bin/env python3
"""Generate cross-language feed crypto fixtures from nomnom.py.

Run via `npm run gen:fixtures` (or directly with uv). Emits
test/fixtures/feeds-vectors.json — the byte-for-byte expectations the vitest
suite asserts the TypeScript port reproduces. Re-run whenever nomnom.py's feed
crypto changes; the test then re-validates the port against the new bytes.

Every value here is deterministic: fixed seeds, nonce, and posted_at, so the
output is stable across runs and meaningful in a diff.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parents[1] / "test" / "fixtures" / "feeds-vectors.json"


def load_nomnom():
    spec = importlib.util.spec_from_file_location("nomnom", REPO_ROOT / "nomnom.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["nomnom"] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    m = load_nomnom()

    # --- channel password -> keys ---
    # Real scrypt parameters: these pin the KDF, the salt, the relay-host
    # canonicalisation and the password normalisation across both clients.
    # Covers plain ASCII on the default relay; NFKC folding (fullwidth letters)
    # with an upper-case host and a non-default port; and a password that is
    # exactly the minimum length in code points but twice that in UTF-16 units,
    # on an IPv6 literal.
    channel_vectors = []
    for password, relay_url in [
        ("correct horse battery", "https://relay.spencerjireh.com"),
        ("pässwörd-ｆｕｌｌ", "http://LocalHost:8787/"),
        ("\U0001f511" * 8, "http://[::1]:8787"),
    ]:
        fid, auth, key = m._derive_channel(password, relay_url)
        channel_vectors.append({
            "password": password,
            "relayUrl": relay_url,
            "relayHost": m._canonical_relay_host(relay_url),
            "feedId": fid,
            "authKeyHex": auth.hex(),
            "feedKeyHex": key.hex(),
        })

    # --- fixed inputs ---
    feed_id = channel_vectors[0]["feedId"]
    auth_key = bytes.fromhex(channel_vectors[0]["authKeyHex"])
    feed_key = bytes.fromhex(channel_vectors[0]["feedKeyHex"])
    member_id = "0123456789abcdef0123456789abcdef"
    seed = bytes(range(32))  # sender Ed25519 seed
    sig_priv_hex = seed.hex()
    sig_pub_hex = m.ed25519_pub_from_seed(seed).hex()
    nonce = bytes(range(0x64, 0x70))  # 12 bytes
    posted_at = 1_717_459_200
    enc_key, mac_key = m._feed_subkeys(feed_key)

    # --- HKDF (incl. empty-salt expand path) ---
    hkdf_vectors = []
    for salt, ikm, info, length in [
        (b"nomnom-feed-v1", bytes(range(8)), b"testfeedtoken00", 32),
        (b"", feed_key, b"nomnom-feed-enc", 32),
        (b"", feed_key, b"nomnom-feed-mac", 48),  # >1 block
    ]:
        hkdf_vectors.append({
            "saltHex": salt.hex(),
            "ikmHex": ikm.hex(),
            "infoUtf8": info.decode("utf-8"),
            "length": length,
            "outHex": m._hkdf(salt=salt, ikm=ikm, info=info, length=length).hex(),
        })

    # --- Ed25519 ---
    ed_vectors = []
    for msg in [b"", b"hi", b"the quick brown fox \x00\x01\x02"]:
        sig = m.ed25519_sign(msg, seed)
        assert m.ed25519_verify(msg, sig, m.ed25519_pub_from_seed(seed))
        ed_vectors.append({
            "seedHex": seed.hex(),
            "pubHex": sig_pub_hex,
            "msgHex": msg.hex(),
            "sigHex": sig.hex(),
        })

    # --- Ed25519 adversarial verify vectors ---
    # Each records what the (unaudited) pure-Python verify returns for a crafted
    # input; the TS test asserts @noble/curves returns the SAME verdict, so any
    # malleability/canonicality divergence between the two fails CI.
    verify_vectors = []

    def add_verify(label: str, msg: bytes, sig: bytes, pub: bytes) -> None:
        verify_vectors.append({
            "label": label,
            "msgHex": msg.hex(),
            "sigHex": sig.hex(),
            "pubHex": pub.hex(),
            "valid": m.ed25519_verify(msg, sig, pub),
        })

    adv_msg = b"adversarial vectors"
    pub = bytes.fromhex(sig_pub_hex)
    base_sig = m.ed25519_sign(adv_msg, seed)
    other_pub = m.ed25519_pub_from_seed(bytes(range(32, 64)))
    flip_r = bytearray(base_sig); flip_r[0] ^= 0x01    # corrupt R
    flip_s = bytearray(base_sig); flip_s[32] ^= 0x01   # corrupt S (stays < L)
    s_val = int.from_bytes(base_sig[32:], "little")
    non_canon_s = base_sig[:32] + (s_val + m._ED_L).to_bytes(32, "little")  # S >= L
    add_verify("valid", adv_msg, base_sig, pub)
    add_verify("flipped-r", adv_msg, bytes(flip_r), pub)
    add_verify("flipped-s", adv_msg, bytes(flip_s), pub)
    add_verify("wrong-msg", b"a different message", base_sig, pub)
    add_verify("wrong-pub", adv_msg, base_sig, other_pub)
    add_verify("non-canonical-s", adv_msg, non_canon_s, pub)
    add_verify("zero-sig", adv_msg, bytes(64), pub)
    # The baseline must verify; every tampered case must be rejected by the CLI.
    assert verify_vectors[0]["valid"] is True
    assert all(not vv["valid"] for vv in verify_vectors[1:])

    # --- attachment blobs ---
    blob_vectors = []
    for name, data in [
        ("empty", b""),
        ("short", b"hello from the CLI \x00\x01\x02 end"),
        # crosses several 32-byte keystream blocks, non-aligned tail
        ("blocks", bytes((i * 7 + 3) & 0xFF for i in range(200))),
    ]:
        sealed = m.blob_seal(feed_key=feed_key, data=data, _nonce=nonce)
        att = {
            "bid": f"blob-{name}",
            "fn": f"{name}.bin",
            "fs": len(data),
            "ch": m.hashlib.sha256(data).hexdigest(),
            "mime": "application/octet-stream",
        }
        assert m.blob_open(feed_key=feed_key, blob=sealed, attachment=att) == data
        blob_vectors.append({"dataHex": data.hex(), "blobHex": sealed.hex(), "attachment": att})

    # --- posts: feed_seal / feed_open ---
    # The header is JSON whose bytes both clients must emit identically, so
    # the cases lean on what JSON encoders disagree about: non-ASCII text and
    # filenames, quotes/backslashes/control characters, and an empty list.
    def att(bid: str, fn: str, data: bytes, mime: str) -> dict:
        return {"bid": bid, "fn": fn, "fs": len(data),
                "ch": m.hashlib.sha256(data).hexdigest(), "mime": mime}

    post_vectors = []
    for name, kw in [
        ("text only", dict(text="# hello\n\nplain *markdown* note #todo")),
        ("empty text, one file", dict(
            text="", attachments=[att("b1", "bundle.txt", b"abc", "text/plain")],
        )),
        ("unicode text and filenames", dict(
            text="naïve — café ☕ 日本語 \U0001f511",
            attachments=[
                att("b_1", "résumé.txt", b"x" * 5, "text/plain"),
                att("b-2", "写真 1.png", b"", "image/png"),
                att("b3", "we\"ird\ttab 'q'.bin", bytes(range(9)), ""),
            ],
        )),
        ("json escapes in text", dict(text='quote " backslash \\ tab\t nul-ish \x01 del \x7f \u2028 end')),
        ("an edit", dict(
            text="second thoughts", rev=3, edited_at=posted_at + 3600,
            attachments=[att("b1", "bundle.txt", b"abc", "text/plain")],
        )),
    ]:
        post_id = "slot-" + str(len(post_vectors))
        sealed = m.feed_seal(
            feed_key=feed_key,
            feed_id=feed_id,
            post_id=post_id,
            sender_member_id=member_id,
            sender_sig_priv_hex=sig_priv_hex,
            sender_sig_pub_hex=sig_pub_hex,
            posted_at=posted_at,
            _nonce=nonce,
            **kw,
        )
        post = m.feed_open(
            feed_key=feed_key, feed_id=feed_id, blob=sealed,
            expect_post_id=post_id, expect_rev=kw.get("rev", 1),
        )
        post_vectors.append({"name": name, "blobHex": sealed.hex(), "post": post})

    # --- tags ---
    tag_vectors = [
        {"text": t, "tags": m._post_tags(t)}
        for t in [
            "",
            "no tags here",
            "#todo buy #Milk and #todo again",
            "start #a/b-c_d, end#notatag mid #x.",
            "issue #123 and colour #fff and #9lives",
            "url https://example.com/page#frag &#amp; ##double #ok",
            "(#paren) [#bracket] #trailing- #slash/ #-lead",
            "#" + "a" * 70,
            "unicode #日本 #café #ok2",
            "line one #one\nline two\t#two",
        ]
    ]

    # --- request signing ---
    ts = 1_717_459_200
    request_vectors = []
    for method, path, body in [
        ("GET", f"/feeds/{feed_id}/meta", None),
        ("GET", f"/feeds/{feed_id}/posts?since=12", None),
        ("GET", f"/feeds/{feed_id}/members?wait=30000&since=4", None),
        ("GET", f"/feeds/{feed_id}/ws?since=7&auth=ignored", None),
        ("PUT", f"/feeds/{feed_id}/posts/abc123def456", b"sealed bytes"),
        ("PUT", f"/feeds/{feed_id}/posts/abc123def456/pin", None),
        ("PUT", f"/feeds/{feed_id}/members/{member_id}", b'{"name":"d"}'),
        ("PUT", f"/feeds/{feed_id}/posts/empty", b""),
    ]:
        request_vectors.append(
            {
                "method": method,
                "path": path,
                "ts": ts,
                "bodyHex": None if body is None else body.hex(),
                "mac": m._request_mac(auth_key, method, path, ts, body),
            }
        )

    fixtures = {
        "_comment": "Generated by tools/gen_feeds_fixtures.py from nomnom.py. Do not edit by hand.",
        "channel": channel_vectors,
        "feedId": feed_id,
        "authKeyHex": auth_key.hex(),
        "feedKeyHex": feed_key.hex(),
        "subkeys": {"encKeyHex": enc_key.hex(), "macKeyHex": mac_key.hex()},
        "senderMemberId": member_id,
        "senderSigPrivHex": sig_priv_hex,
        "senderSigPubHex": sig_pub_hex,
        "nonceHex": nonce.hex(),
        "postedAt": posted_at,
        "hkdf": hkdf_vectors,
        "ed25519": ed_vectors,
        "verify": verify_vectors,
        "blobs": blob_vectors,
        "posts": post_vectors,
        "tags": tag_vectors,
        "requests": request_vectors,
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(fixtures, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
