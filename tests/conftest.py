"""Suite-wide fixtures."""

from __future__ import annotations

import pytest

from ._target import nomnom


@pytest.fixture(autouse=True)
def _isolated_config_dir(tmp_path, monkeypatch):
    """Point nomnom's config dir at a temp dir so no test reads or writes the
    real ~/.config/nomnom."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture(autouse=True)
def _no_retry_waits(monkeypatch):
    """Keep the relay client's retries but drop the waits between them."""
    monkeypatch.setattr(nomnom, "_RELAY_RETRY_DELAYS", (0.0, 0.0))
