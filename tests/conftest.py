"""Suite-wide fixtures."""

from __future__ import annotations

import pytest

from ._target import nomnom
from .support import (
    _BLOB_STORE,
    _TEST_FEED_KEY,
    _MockRelay,
)


@pytest.fixture(autouse=True)
def _isolated_config_dir(tmp_path, monkeypatch):
    """Point nomnom's config dir at a temp dir so no test reads or writes the
    real ~/.config/nomnom."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture(autouse=True)
def _no_retry_waits(monkeypatch):
    """Keep the relay client's retries but drop the waits between them."""
    monkeypatch.setattr(nomnom, "_RELAY_RETRY_DELAYS", (0.0, 0.0))


# ----- fixtures shared across modules -----


@pytest.fixture(autouse=True)
def _blob_store(monkeypatch):
    _BLOB_STORE.clear()
    real_get = nomnom._relay_get_blob

    def fake_get(relay, feed_id, auth_key, post_id, blob_id):
        if (post_id, blob_id) in _BLOB_STORE:
            return _BLOB_STORE[(post_id, blob_id)]
        return real_get(relay, feed_id, auth_key, post_id, blob_id)

    monkeypatch.setattr(nomnom, "_relay_get_blob", fake_get)
    yield
    _BLOB_STORE.clear()


@pytest.fixture
def mock_relay():
    relay = _MockRelay()
    yield relay
    relay.stop()


@pytest.fixture
def fast_kdf(monkeypatch):
    """Cheap scrypt for tests that derive keys but don't pin their values."""
    monkeypatch.setattr(nomnom, "_CHANNEL_SCRYPT_N", 2**4)


@pytest.fixture
def feed_pair(mock_relay, tmp_path, monkeypatch):
    """A channel on the mock relay with two devices. `alice` is this device
    (its channel is the one stored in feeds.json, and it holds the identity
    that signs); `bob` is a second device that only reads."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    cfg = mock_relay.cfg()
    ident = nomnom._load_identity()
    fid = nomnom.secrets.token_urlsafe(16)
    key = nomnom.secrets.token_bytes(32)
    alice_id, bob_id = "a" * 32, "b" * 32
    nomnom._relay_mint_feed(
        cfg,
        feed_id=fid,
        auth_key=key,
        member_card={"member_id": alice_id, "identity_pubkey": ident["sig_pub"], "name": "alice"},
    )
    nomnom._relay_put_member(
        cfg,
        fid,
        key,
        bob_id,
        {"member_id": bob_id, "identity_pubkey": "11" * 32, "name": "bob"},
    )

    def device(member_id: str, name: str) -> nomnom.Feed:
        return nomnom.Feed(
            name=name,
            feed_id=fid,
            relay_url=cfg["url"],
            auth_key=key.hex(),
            feed_key=_TEST_FEED_KEY.hex(),
            joined_at=1,
            member_id=member_id,
            allow_private=True,
        )

    alice = device(alice_id, nomnom._CHANNEL_NAME)
    bob = device(bob_id, "bobs-copy")  # a name feeds.json does not hold
    store = nomnom._empty_feeds_config()
    nomnom._add_or_replace_feed(store, alice)
    nomnom._save_feeds_config(store)
    return cfg, key, alice, bob
