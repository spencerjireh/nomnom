"""Key derivation, signatures, sealing posts and attachments, and the vectors shared with the web client."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ._target import nomnom
from .support import (
    _TEST_FEED_KEY,
)


class TestSharedFixtures:
    """The web client's tests pin its crypto to nomnom-web/test/fixtures/
    feeds-vectors.json. These pin the same file to this implementation, so a
    format change that forgets `npm run gen:fixtures` fails here, not later
    as two clients that cannot read each other."""

    @pytest.fixture(scope="class")
    def vectors(self):
        path = Path(__file__).resolve().parents[1] / "nomnom-web/test/fixtures/feeds-vectors.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_posts_open_and_reseal_to_the_same_bytes(self, vectors):
        key = bytes.fromhex(vectors["feedKeyHex"])
        assert vectors["posts"]
        for v in vectors["posts"]:
            post = v["post"]
            blob = bytes.fromhex(v["blobHex"])
            assert (
                nomnom.feed_open(
                    feed_key=key,
                    feed_id=vectors["feedId"],
                    blob=blob,
                    expect_post_id=post["sid"],
                    expect_rev=post["rev"],
                )
                == post
            ), v["name"]
            assert (
                nomnom.feed_seal(
                    feed_key=key,
                    feed_id=vectors["feedId"],
                    post_id=post["sid"],
                    sender_member_id=post["smid"],
                    sender_sig_priv_hex=vectors["senderSigPrivHex"],
                    sender_sig_pub_hex=post["sik"],
                    text=post["text"],
                    attachments=post["att"],
                    rev=post["rev"],
                    posted_at=post["pa"],
                    edited_at=post["ea"],
                    _nonce=bytes.fromhex(vectors["nonceHex"]),
                )
                == blob
            ), v["name"]

    def test_blobs_open(self, vectors):
        key = bytes.fromhex(vectors["feedKeyHex"])
        assert vectors["blobs"]
        for v in vectors["blobs"]:
            assert (
                nomnom.blob_open(
                    feed_key=key,
                    blob=bytes.fromhex(v["blobHex"]),
                    attachment=v["attachment"],
                ).hex()
                == v["dataHex"]
            )

    def test_channel_keys(self, vectors):
        v = vectors["channel"][0]
        fid, auth, key = nomnom._derive_channel(v["password"], v["relayUrl"])
        assert (fid, auth.hex(), key.hex()) == (v["feedId"], v["authKeyHex"], v["feedKeyHex"])


# ---------- feed crypto (v2) ----------


class TestHkdf:
    def test_known_answer_rfc5869_test_case_1(self):
        # RFC 5869 §A.1 test case 1 for HKDF-SHA256.
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        out = nomnom._hkdf(salt=salt, ikm=ikm, info=info, length=42)
        assert out.hex() == (
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )

    def test_deterministic(self):
        a = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"i", length=32)
        b = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"i", length=32)
        assert a == b

    def test_length_varies(self):
        full = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"i", length=64)
        half = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"i", length=32)
        assert full[:32] == half

    def test_info_changes_output(self):
        a = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"x", length=32)
        b = nomnom._hkdf(salt=b"s", ikm=b"k", info=b"y", length=32)
        assert a != b


class TestEd25519:
    def test_rfc8032_test_vector_1(self):
        # RFC 8032 §7.1 test 1: empty message.
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a"
            "84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46b"
            "d25bf5f0595bbe24655141438e7a100b"
        )
        pub = nomnom.ed25519_pub_from_seed(seed)
        assert pub == expected_pub
        sig = nomnom.ed25519_sign(b"", seed)
        assert sig == expected_sig
        assert nomnom.ed25519_verify(b"", sig, pub)

    def test_sign_verify_roundtrip(self):
        seed, pub = nomnom.ed25519_keypair()
        msg = b"hello feeds"
        sig = nomnom.ed25519_sign(msg, seed)
        assert nomnom.ed25519_verify(msg, sig, pub)

    def test_verify_rejects_tampered_message(self):
        seed, pub = nomnom.ed25519_keypair()
        sig = nomnom.ed25519_sign(b"original", seed)
        assert not nomnom.ed25519_verify(b"tampered", sig, pub)

    def test_verify_rejects_wrong_key(self):
        seed1, _ = nomnom.ed25519_keypair()
        _, pub2 = nomnom.ed25519_keypair()
        sig = nomnom.ed25519_sign(b"msg", seed1)
        assert not nomnom.ed25519_verify(b"msg", sig, pub2)

    def test_verify_rejects_bad_sizes(self):
        seed, pub = nomnom.ed25519_keypair()
        sig = nomnom.ed25519_sign(b"msg", seed)
        assert not nomnom.ed25519_verify(b"msg", sig[:63], pub)
        assert not nomnom.ed25519_verify(b"msg", sig, pub[:31])

    def test_keygen_yields_distinct_keys(self):
        a, _ = nomnom.ed25519_keypair()
        b, _ = nomnom.ed25519_keypair()
        assert a != b


class TestEd25519AdversarialVectors:
    """Re-verify the shared adversarial fixture so the CLI's verdicts stay pinned.

    The same vectors are asserted against @noble/curves in nomnom-web's
    feeds.vectors.test.ts; together they guarantee the unaudited pure-Python
    verify and the audited library can't diverge on malleable/non-canonical input.
    """

    _FIXTURE = (
        Path(__file__).resolve().parents[1]
        / "nomnom-web"
        / "test"
        / "fixtures"
        / "feeds-vectors.json"
    )

    def test_verify_matches_recorded_verdicts(self):
        vectors = json.loads(self._FIXTURE.read_text(encoding="utf-8"))["verify"]
        assert vectors, "expected adversarial verify vectors in the fixture"
        for vec in vectors:
            got = nomnom.ed25519_verify(
                bytes.fromhex(vec["msgHex"]),
                bytes.fromhex(vec["sigHex"]),
                bytes.fromhex(vec["pubHex"]),
            )
            assert got is vec["valid"], f"verdict drift on {vec['label']!r}"

    def test_rejects_non_canonical_s(self):
        # A signature whose scalar S >= L (here S + L) must be rejected, matching
        # @noble/curves — proves the canonical-S check is in force.
        seed = bytes(range(32))
        pub = nomnom.ed25519_pub_from_seed(seed)
        sig = nomnom.ed25519_sign(b"canon", seed)
        s = int.from_bytes(sig[32:], "little")
        non_canonical = sig[:32] + (s + nomnom._ED_L).to_bytes(32, "little")
        assert not nomnom.ed25519_verify(b"canon", non_canonical, pub)


class TestChannelKdf:
    """Password -> (feed_id, auth_key, feed_key). The vectors here are also
    pinned for the web client by nomnom-web/tools/gen_feeds_fixtures.py."""

    def test_known_vector(self):
        fid, auth, key = nomnom._derive_channel(
            "correct horse battery",
            "https://relay.spencerjireh.com",
        )
        assert fid == "HKHv7m8WL3aTxrqfmcE4dg"
        assert auth.hex() == ("fece99141b1fcdd63119014548f33a21822b8e346d280e0084d650a80217f516")
        assert key.hex() == ("afc721ebb64bb03d545fcbe8c22fa4cce5df9b66a71080975aeaf4a7a3d2a895")

    def test_known_vector_non_ascii_and_dev_relay(self):
        # Fullwidth letters fold under NFKC; host is lowercased, port kept.
        fid, auth, key = nomnom._derive_channel(
            "pässwörd-ｆｕｌｌ",
            "http://LocalHost:8787/",
        )
        assert fid == "56QnY6fAJcbQJa2XSgW31A"
        assert auth.hex() == ("150d9490e980d7ae5fc85bd320b3266b4cc7a0f0005a753e51077275b46101f9")
        assert key.hex() == ("3243f6f4d1c60091fe350a41c651f9f0b030c9ad9306b25cc993d0e3f9b2836a")

    def test_nfkc_equivalent_passwords_agree(self, fast_kdf):
        a = nomnom._derive_channel("pässwörd-ｆｕｌｌ", "https://r.example")
        b = nomnom._derive_channel("pa\u0308sswo\u0308rd-full", "https://r.example")
        assert a == b

    def test_three_outputs_are_distinct_and_sized(self, fast_kdf):
        fid, auth, key = nomnom._derive_channel("hunter2hunter2", "https://r.example")
        assert len(fid) == 22 and len(auth) == 32 and len(key) == 32
        assert auth != key

    def test_password_and_relay_both_matter(self, fast_kdf):
        base = nomnom._derive_channel("hunter2hunter2", "https://r.example")
        assert nomnom._derive_channel("hunter2hunter3", "https://r.example") != base
        assert nomnom._derive_channel("hunter2hunter2", "https://s.example") != base
        assert nomnom._derive_channel("hunter2hunter2", "https://r.example:8443") != base

    def test_relay_spelling_does_not_matter(self, fast_kdf):
        base = nomnom._derive_channel("hunter2hunter2", "https://r.example")
        for url in ("https://R.Example/", "https://r.example:443", "https://r.example/x"):
            assert nomnom._derive_channel("hunter2hunter2", url) == base

    def test_whitespace_is_significant(self, fast_kdf):
        a = nomnom._derive_channel("hunter2hunter2", "https://r.example")
        b = nomnom._derive_channel("hunter2hunter2 ", "https://r.example")
        assert a != b

    def test_short_password_rejected(self):
        with pytest.raises(nomnom.NomnomError, match="at least 8"):
            nomnom._derive_channel("seven77", "https://r.example")

    def test_canonical_relay_host(self):
        c = nomnom._canonical_relay_host
        assert c("https://Relay.Example.com:443/x") == "relay.example.com"
        assert c("http://localhost:8787") == "localhost:8787"
        assert c("http://relay.example.com:80") == "relay.example.com"
        assert c("https://relay.example.com:80") == "relay.example.com:80"
        assert c("http://[::1]:8787") == "[::1]:8787"

    def test_missing_scrypt_is_a_clear_error(self, monkeypatch):
        monkeypatch.delattr(nomnom.hashlib, "scrypt")
        with pytest.raises(nomnom.NomnomError, match="hashlib.scrypt"):
            nomnom._derive_channel("hunter2hunter2", "https://r.example")

    def test_request_mac_covers_method_path_query_time_and_body(self):
        key = b"\x01" * 32
        base = nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=1", 100, b"body")
        assert base == nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=1", 100, b"body")
        for other in (
            nomnom._request_mac(key, "GET", "/feeds/abc/posts/p?x=1", 100, b"body"),
            nomnom._request_mac(key, "PUT", "/feeds/abc/posts/q?x=1", 100, b"body"),
            nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=2", 100, b"body"),
            nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=1", 101, b"body"),
            nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=1", 100, b"other"),
            nomnom._request_mac(key, "PUT", "/feeds/abc/posts/p?x=1", 100, None),
        ):
            assert other != base
        # Parameter order does not matter, and `auth` is never signed.
        assert nomnom._request_mac(key, "GET", "/p?b=2&a=1", 1) == nomnom._request_mac(
            key, "GET", "/p?a=1&b=2&auth=zzz", 1
        )

    def test_auth_and_rate_limit_errors_are_typed(self):
        with pytest.raises(nomnom.NomnomAuthError):
            nomnom._raise_feed_error(401, b'{"error":"unauthorized"}')
        with pytest.raises(nomnom.NomnomRateLimited):
            nomnom._raise_feed_error(429, b'{"error":"rate-limited"}')
        # Clock skew is the device's problem, not a wrong password.
        with pytest.raises(nomnom.NomnomError) as exc:
            nomnom._raise_feed_error(401, b'{"error":"clock-skew"}')
        assert not isinstance(exc.value, nomnom.NomnomAuthError)

    def test_slot_fetch_does_not_retry_auth_failure(self, monkeypatch):
        monkeypatch.setattr(
            nomnom,
            "_feed_request",
            lambda *a, **k: (401, b'{"error":"unauthorized"}'),
        )
        with pytest.raises(nomnom.NomnomAuthError):
            nomnom._relay_get_post({"url": "https://h"}, "fid", b"k" * 32, "s")


class TestFeedSeal:
    FID = "k4n2pX9qLm3T"

    def _keys(self) -> dict:
        seed, pub = nomnom.ed25519_keypair()
        return {"sender_sig_priv_hex": seed.hex(), "sender_sig_pub_hex": pub.hex()}

    def _seal(self, keys=None, **over) -> bytes:
        kw = dict(
            feed_key=_TEST_FEED_KEY,
            feed_id=self.FID,
            post_id="slot-1",
            sender_member_id="m" * 32,
            text="hello *world*",
            **(keys or self._keys()),
        )
        kw.update(over)
        return nomnom.feed_seal(**kw)

    def _att(self, **over) -> dict:
        att = {"bid": "b1", "fn": "a.txt", "fs": 3, "ch": "ab" * 32, "mime": "text/plain"}
        att.update(over)
        return att

    def test_seal_open_roundtrip(self):
        keys = self._keys()
        blob = self._seal(keys, attachments=[self._att()], posted_at=1_700_000_000)
        post = nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=blob)
        assert post == {
            "sid": "slot-1",
            "rev": 1,
            "smid": "m" * 32,
            "sik": keys["sender_sig_pub_hex"],
            "pa": 1_700_000_000,
            "ea": 0,
            "text": "hello *world*",
            "att": [self._att()],
        }

    def test_text_may_be_empty_and_unicode_survives(self):
        assert (
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=self._seal(text=""),
            )["text"]
            == ""
        )
        text = "naïve — café ☕ #日本"
        assert (
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=self._seal(text=text),
            )["text"]
            == text
        )

    def test_an_edit_keeps_posted_at_and_carries_its_revision(self):
        blob = self._seal(rev=3, posted_at=100, edited_at=250)
        post = nomnom.feed_open(
            feed_key=_TEST_FEED_KEY,
            feed_id=self.FID,
            blob=blob,
            expect_rev=3,
        )
        assert (post["rev"], post["pa"], post["ea"]) == (3, 100, 250)

    def test_seal_rejects_mismatched_sig_pub(self):
        # feed_seal holds both key halves; a pub that doesn't match the priv
        # would produce a post every receiver rejects, so it fails locally.
        keys = self._keys()
        keys["sender_sig_pub_hex"] = self._keys()["sender_sig_pub_hex"]
        with pytest.raises(ValueError, match="sig_pub does not match"):
            self._seal(keys)

    def test_open_rejects_wrong_feed_key(self):
        with pytest.raises(ValueError, match="authentication failed"):
            nomnom.feed_open(feed_key=b"\x09" * 32, feed_id=self.FID, blob=self._seal())

    def test_open_rejects_wrong_feed_id(self):
        with pytest.raises(ValueError, match="different feed"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id="other-feed", blob=self._seal())

    def test_open_rejects_body_tamper(self):
        blob = bytearray(self._seal())
        blob[-1] ^= 0x01
        with pytest.raises(ValueError, match="authentication failed"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=bytes(blob))

    def test_open_rejects_a_post_served_under_another_slot_or_revision(self):
        # The relay picks which bytes answer a request. A validly signed post
        # must still be the one that was asked for.
        blob = self._seal(rev=2)
        with pytest.raises(ValueError, match="slot mismatch"):
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=blob,
                expect_post_id="slot-2",
            )
        with pytest.raises(ValueError, match="revision"):
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=blob,
                expect_rev=3,
            )

    def _reseal(self, blob: bytes, mutate) -> bytes:
        """Re-encrypt `blob` with its header changed by `mutate` and a valid
        MAC, as someone holding the feed key but not the sender's signing key
        could."""
        nonce, plain = nomnom._feed_aead_open(
            nomnom._FEED_MAGIC,
            _TEST_FEED_KEY,
            blob,
            "feed post",
        )
        header, body = nomnom._feed_unpack_header(plain)
        out = mutate(header, body)
        if isinstance(out, bytes):
            body = out
        return nomnom._feed_aead_seal(
            nomnom._FEED_MAGIC,
            _TEST_FEED_KEY,
            nomnom._feed_pack_header(header) + body,
            nonce,
        )

    @pytest.mark.parametrize(
        "field,value",
        [
            ("sid", "slot-9"),
            ("rev", 2),
            ("pa", 5),
            ("ea", 5),
            ("smid", "x" * 32),
        ],
    )
    def test_signature_covers_every_header_field(self, field, value):
        forged = self._reseal(self._seal(), lambda h, b: h.__setitem__(field, value))
        with pytest.raises(ValueError, match="signature failed"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=forged)

    @pytest.mark.parametrize(
        "field,value",
        [
            ("fn", "evil.sh"),
            ("fs", 4),
            ("ch", "cd" * 32),
            ("mime", "text/html"),
            ("bid", "b2"),
        ],
    )
    def test_signature_covers_every_attachment_field(self, field, value):
        blob = self._seal(attachments=[self._att()])
        forged = self._reseal(
            blob,
            lambda h, b: h["att"][0].__setitem__(field, value),
        )
        with pytest.raises(ValueError, match="signature failed"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=forged)

    def test_signature_covers_the_attachment_list_itself(self):
        blob = self._seal(attachments=[self._att(), self._att(bid="b2", fn="b.txt")])
        for mutate in (
            lambda h, b: h["att"].pop(),
            lambda h, b: h["att"].reverse(),
            lambda h, b: h["att"].append(self._att(bid="b3")),
        ):
            with pytest.raises(ValueError, match="signature failed"):
                nomnom.feed_open(
                    feed_key=_TEST_FEED_KEY,
                    feed_id=self.FID,
                    blob=self._reseal(blob, mutate),
                )

    def test_signature_covers_the_text(self):
        def swap(h, b):
            new = b"goodbye"
            h["fs"] = len(new)
            h["ch"] = nomnom.hashlib.sha256(new).hexdigest()
            return new

        with pytest.raises(ValueError, match="signature failed"):
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=self._reseal(self._seal(), swap),
            )

    @pytest.mark.parametrize(
        "bad",
        [
            {"fn": "../escape.txt"},
            {"fn": "a/b.txt"},
            {"fn": "a\\b.txt"},
            {"fn": ".."},
            {"fn": ""},
            {"fn": "x" * 256},
            {"fn": "nul\x00.txt"},
            {"bid": "has space"},
            {"bid": "a/b"},
            {"bid": ""},
            {"fs": -1},
            {"fs": "3"},
            {"fs": True},
            {"ch": "zz" * 32},
            {"ch": "ab"},
            {"mime": 7},
        ],
    )
    def test_unsafe_attachment_entries_are_refused_on_both_ends(self, bad):
        with pytest.raises(ValueError):
            self._seal(attachments=[self._att(**bad)])
        forged = self._reseal(
            self._seal(attachments=[self._att()]),
            lambda h, b: h["att"][0].update(bad),
        )
        with pytest.raises(ValueError):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=forged)

    def test_attachment_limits(self):
        many = [self._att(bid=f"b{i}") for i in range(nomnom._POST_MAX_ATTACHMENTS + 1)]
        with pytest.raises(ValueError, match="too many"):
            self._seal(attachments=many)
        with pytest.raises(ValueError, match="duplicate"):
            self._seal(attachments=[self._att(), self._att()])
        ok = self._seal(attachments=many[:-1])
        assert (
            len(
                nomnom.feed_open(
                    feed_key=_TEST_FEED_KEY,
                    feed_id=self.FID,
                    blob=ok,
                )["att"]
            )
            == nomnom._POST_MAX_ATTACHMENTS
        )

    def test_an_older_format_post_is_refused_cleanly(self):
        forged = self._reseal(self._seal(), lambda h, b: h.__setitem__("v", 1))
        with pytest.raises(ValueError, match="unsupported feed post version"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id=self.FID, blob=forged)

    def test_non_utf8_text_is_refused(self):
        def swap(h, b):
            new = b"\xff\xfe"
            h["fs"] = len(new)
            h["ch"] = nomnom.hashlib.sha256(new).hexdigest()
            return new

        with pytest.raises(ValueError):
            nomnom.feed_open(
                feed_key=_TEST_FEED_KEY,
                feed_id=self.FID,
                blob=self._reseal(self._seal(), swap),
            )


class TestBlobSeal:
    def _att(self, data: bytes) -> dict:
        return {
            "bid": "b1",
            "fn": "f.bin",
            "fs": len(data),
            "ch": nomnom.hashlib.sha256(data).hexdigest(),
            "mime": "",
        }

    def test_roundtrip_including_empty(self):
        for data in (b"", b"x", bytes(range(256)) * 9):
            blob = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=data)
            assert blob[:5] == b"NMNB\x01"
            assert (
                nomnom.blob_open(
                    feed_key=_TEST_FEED_KEY,
                    blob=blob,
                    attachment=self._att(data),
                )
                == data
            )

    def test_wrong_key_and_tamper_fail(self):
        data = b"secret file"
        blob = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=data)
        with pytest.raises(ValueError, match="authentication failed"):
            nomnom.blob_open(feed_key=b"\x01" * 32, blob=blob, attachment=self._att(data))
        bad = bytearray(blob)
        bad[-1] ^= 1
        with pytest.raises(ValueError, match="authentication failed"):
            nomnom.blob_open(feed_key=_TEST_FEED_KEY, blob=bytes(bad), attachment=self._att(data))

    def test_a_valid_blob_that_is_not_the_promised_file_is_refused(self):
        # The relay could answer with a different attachment of the same
        # channel. The post's signed size + hash is what pins the content.
        other = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=b"another file")
        with pytest.raises(ValueError, match="size mismatch"):
            nomnom.blob_open(
                feed_key=_TEST_FEED_KEY,
                blob=other,
                attachment=self._att(b"mine"),
            )
        same_len = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=b"mind")
        with pytest.raises(ValueError, match="hash mismatch"):
            nomnom.blob_open(
                feed_key=_TEST_FEED_KEY,
                blob=same_len,
                attachment=self._att(b"mine"),
            )

    def test_a_post_is_not_a_blob_and_vice_versa(self):
        blob = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=b"x")
        with pytest.raises(ValueError, match="bad magic"):
            nomnom.feed_open(feed_key=_TEST_FEED_KEY, feed_id="f", blob=blob)
