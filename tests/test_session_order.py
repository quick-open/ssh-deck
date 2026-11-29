r"""Profile order: reorder/move/duplicate persist, in plaintext and vault mode.

The order is the order of the stored list, so it must survive a reload of
the plaintext ``sessions.json`` *and* a lock/unlock of the encrypted vault --
and a file written before ordering existed must load unchanged.
"""

from __future__ import annotations

import json
import os

import pytest

from sshdeck import masterkey, sessions, vault
from sshdeck.errors import SSHDeckError


def _mk(store, *names):
    for n in names:
        sessions.add(sessions.Session(n, f"{n}.example.com"), path=store)


@pytest.fixture
def store(tmp_path):
    return str(tmp_path / "sessions.json")


# --------------------------------------------------------------------------- #
# Plaintext store
# --------------------------------------------------------------------------- #
def test_new_profiles_append_in_creation_order(store):
    _mk(store, "a", "b", "c")
    assert sessions.names(store) == ["a", "b", "c"]


def test_move_up_and_down_persist(store):
    _mk(store, "a", "b", "c")
    assert sessions.move("c", -1, path=store) == 1
    assert sessions.names(store) == ["a", "c", "b"]
    sessions.move("a", 1, path=store)
    assert sessions.names(store) == ["c", "a", "b"]
    # survives a fresh read straight from disk
    with open(store, encoding="utf-8") as fh:
        assert [d["name"] for d in json.load(fh)] == ["c", "a", "b"]


def test_move_is_clamped_at_the_ends(store):
    _mk(store, "a", "b")
    assert sessions.move("a", -5, path=store) == 0
    assert sessions.move("b", 9, path=store) == 1
    assert sessions.names(store) == ["a", "b"]


def test_move_to_an_index(store):
    _mk(store, "a", "b", "c", "d")
    sessions.move_to("d", 0, path=store)
    assert sessions.names(store) == ["d", "a", "b", "c"]
    sessions.move_to("d", 99, path=store)
    assert sessions.names(store) == ["a", "b", "c", "d"]


def test_moving_an_unknown_profile_is_a_clean_error(store):
    _mk(store, "a")
    with pytest.raises(SSHDeckError):
        sessions.move("nope", 1, path=store)


def test_reorder_never_drops_a_profile(store):
    """A stale or filtered order list keeps the profiles it does not name."""
    _mk(store, "a", "b", "c", "d")
    assert sessions.reorder(["c", "a", "ghost"], path=store) == \
        ["c", "a", "b", "d"]
    assert len(sessions.load_all(store)) == 4


def test_reorder_keeps_every_field(store):
    sessions.add(sessions.Session("a", "h1", port=2200, user="u",
                                  auth="password", jump="b@j:22"), path=store)
    _mk(store, "b")
    sessions.reorder(["b", "a"], path=store)
    a = sessions.get("a", path=store)
    assert (a.port, a.user, a.auth, a.jump) == (2200, "u", "password", "b@j:22")


def test_update_keeps_the_position(store):
    _mk(store, "a", "b", "c")
    sessions.upsert(sessions.Session("b", "changed.example.com"), path=store)
    assert sessions.names(store) == ["a", "b", "c"]


def test_duplicate_lands_right_after_the_original(store):
    _mk(store, "a", "b")
    copy = sessions.duplicate("a", path=store)
    assert copy.name == "a (copy)"
    assert copy.host == "a.example.com"
    assert sessions.names(store) == ["a", "a (copy)", "b"]
    assert sessions.duplicate("a", path=store).name == "a (copy 2)"


def test_legacy_file_without_any_order_field_still_loads(store):
    """Files from 1.4.4 and earlier are a bare list -- no migration needed."""
    with open(store, "w", encoding="utf-8") as fh:
        json.dump([{"name": "z", "host": "z.example.com"},
                   {"name": "m", "host": "m.example.com", "port": 22}], fh)
    assert sessions.names(store) == ["z", "m"]
    sessions.move("m", -1, path=store)
    assert sessions.names(store) == ["m", "z"]


# --------------------------------------------------------------------------- #
# Vault (master password) mode
# --------------------------------------------------------------------------- #
needs_crypto = pytest.mark.skipif(not vault.crypto_available(),
                                  reason="cryptography not installed")
PW = "order test passphrase"


@pytest.fixture
def vaulted(tmp_path, monkeypatch):
    monkeypatch.setattr(masterkey, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(sessions, "config_dir", lambda: str(tmp_path))
    masterkey.lock()
    items = [sessions.Session(n, f"{n}.example.com").to_dict()
             for n in ("alpha", "bravo", "charlie")]
    masterkey.enable(PW, items)
    yield tmp_path
    masterkey.lock()


@needs_crypto
def test_vault_reorder_persists_across_lock_and_unlock(vaulted):
    assert sessions.names() == ["alpha", "bravo", "charlie"]
    sessions.move("charlie", -2)
    sessions.duplicate("bravo")
    expected = ["charlie", "alpha", "bravo", "bravo (copy)"]
    assert sessions.names() == expected
    masterkey.lock()
    masterkey.unlock(PW)
    assert sessions.names() == expected


@needs_crypto
def test_vault_order_is_inside_the_ciphertext(vaulted):
    """Reordering re-seals the vault; no plaintext store reappears."""
    sessions.reorder(["bravo", "charlie", "alpha"])
    assert not os.path.exists(os.path.join(str(vaulted), "sessions.json"))
    with open(os.path.join(str(vaulted), "sessions.vault"),
              encoding="utf-8") as fh:
        raw = fh.read()
    assert "charlie" not in raw
    data = vault.read_vault(os.path.join(str(vaulted), "sessions.vault"), PW)
    assert [d["name"] for d in data] == ["bravo", "charlie", "alpha"]


@needs_crypto
def test_vault_reorder_needs_an_unlock(vaulted):
    masterkey.lock()
    with pytest.raises(SSHDeckError):
        sessions.move("alpha", 1)
