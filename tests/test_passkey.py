r"""Security-key unlock + per-connect secret release, against a SOFTWARE key.

The soft authenticator (tests/softfido.py) speaks real CTAP2 through
python-fido2's Fido2Client, so these run the production code path under
python-fido2 1.x and 2.x alike. Without python-fido2 only the "library
missing" fallback tests run.

    python3 -m pytest -q tests/test_passkey.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

from sshdeck import masterkey, passkey, sessions, vault

HAVE_FIDO2 = passkey._fido2_api() != 0
needs_fido2 = pytest.mark.skipif(not HAVE_FIDO2, reason="python-fido2 not installed")

PW = "a master password"
ITEMS = [{"name": "web", "host": "a.example.com", "port": 22, "user": "deploy",
          "auth": "password", "key_path": None, "jump": None},
         {"name": "db", "host": "b.example.com", "port": 22, "user": "root",
          "auth": "key", "key_path": "/k", "jump": None}]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(masterkey, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(sessions, "config_dir", lambda: str(tmp_path))
    masterkey.lock()
    yield tmp_path
    masterkey.lock()


class UI(passkey.Interaction):
    def __init__(self, pin="1234"):
        self.pin = pin
        self.touch_prompts = 0

    def request_pin(self):
        return self.pin

    def prompt_touch(self):
        self.touch_prompts += 1


def soft(pin="1234", **kw):
    from softfido import SoftFido2Device
    return SoftFido2Device(pin=pin, **kw)


def auth(dev, pin="1234"):
    return passkey.Fido2Authenticator(UI(pin), device=dev)


def envelope(home):
    return json.load(open(os.path.join(str(home), "sessions.vault")))


# --------------------------------------------------------------------------- #
# Library missing / no key: everything falls back to the passphrase
# --------------------------------------------------------------------------- #
def test_fido2_missing_greys_out_and_passphrase_works(home, monkeypatch):
    monkeypatch.setattr(passkey, "_fido2_api", lambda: 0)
    ok, why = passkey.status()
    assert not ok and "python3-fido2" in why
    with pytest.raises(passkey.Unavailable):
        passkey.Fido2Authenticator()
    masterkey.enable(PW, ITEMS)
    masterkey.lock()
    assert masterkey.unlock(PW) == ITEMS
    assert masterkey.passkeys() == [] and not masterkey.prefers_key()
    assert "MISSING" in "\n".join(passkey.diagnose())


@needs_fido2
def test_no_device_status_says_plug_it_in(monkeypatch):
    monkeypatch.setattr(passkey, "_hid_devices", lambda: [])
    ok, why = passkey.status()
    assert not ok and "plug it in" in why
    with pytest.raises(passkey.Unavailable):
        passkey.Fido2Authenticator(UI()).prf("sshdeck.quickopen.ai", [b"x"], b"0" * 32)


# --------------------------------------------------------------------------- #
# Slot crypto
# --------------------------------------------------------------------------- #
def test_wrap_unwrap_and_binding():
    out, inp, cid = os.urandom(32), os.urandom(32), os.urandom(64)
    blob = passkey.wrap(out, inp, "unlock", cid, b"S" * 32)
    assert passkey.unwrap(out, inp, "unlock", cid, blob) == b"S" * 32
    for args in ((os.urandom(32), inp, "unlock", cid), (out, os.urandom(32), "unlock", cid),
                 (out, inp, "release", cid), (out, inp, "unlock", os.urandom(64))):
        with pytest.raises(passkey.WrongKey):
            passkey.unwrap(*args, blob)


def test_section_mac_detects_edits():
    dek = os.urandom(32)
    sec = passkey.seal_section(passkey.new_section("r", True), dek)
    assert passkey.section_ok(sec, dek)
    for k, v in (("uv", False), ("prefer", False), ("keys", [{"id": "AA"}])):
        bad = dict(sec); bad[k] = v
        assert not passkey.section_ok(bad, dek)
    assert not passkey.section_ok(sec, os.urandom(32))


def test_prf_salt_is_the_webauthn_mapping():
    import hashlib
    assert passkey.prf_salt(b"x" * 32) == hashlib.sha256(b"WebAuthn PRF\x00" + b"x" * 32).digest()


# --------------------------------------------------------------------------- #
# Profile unlock
# --------------------------------------------------------------------------- #
@needs_fido2
def test_first_key_converts_to_format_2_and_unlocks(home):
    masterkey.enable(PW, ITEMS)
    assert envelope(home)["version"] == 1
    k1 = soft()
    with pytest.raises(vault.WrongPassphrase):
        masterkey.add_passkey("wrong", auth(k1))
    assert k1.touches == 0 and envelope(home)["version"] == 1
    masterkey.add_passkey(PW, auth(k1), "Primary")
    env = envelope(home)
    assert env["version"] == 2 and len(env["passkeys"]["keys"]) == 1
    assert env["passkeys"]["rp"] == "sshdeck.quickopen.ai"
    assert k1.touches == 2
    masterkey.lock()
    assert masterkey.unlock_with_passkey(auth(k1)) == ITEMS
    assert masterkey.unlocked_with() == "key"
    masterkey.lock()
    assert masterkey.unlock(PW) == ITEMS          # fallback always works
    assert masterkey.passkeys_intact()


@needs_fido2
def test_two_keys_third_refused_wrong_key_wrong_pin(home):
    masterkey.enable(PW, ITEMS)
    k1, k2 = soft(), soft(pin="5678", cred_id_len=128)
    masterkey.add_passkey(PW, auth(k1), "Primary")
    masterkey.add_passkey(PW, auth(k2, "5678"), "Backup", existing_auth=auth(k1))
    assert [k["label"] for k in masterkey.passkeys()] == ["Primary", "Backup"]
    with pytest.raises(passkey.PasskeyError):
        masterkey.add_passkey(PW, auth(soft()), "Third")
    for k, pin in ((k1, "1234"), (k2, "5678")):
        masterkey.lock()
        assert masterkey.unlock_with_passkey(auth(k, pin)) == ITEMS
    masterkey.lock()
    with pytest.raises(passkey.WrongKey):
        masterkey.unlock_with_passkey(auth(soft()))
    with pytest.raises(passkey.PinError):
        masterkey.unlock_with_passkey(auth(k1, "0000"))
    with pytest.raises(passkey.Cancelled):
        masterkey.unlock_with_passkey(auth(k1, None))
    k1.touch = lambda: False
    with pytest.raises(passkey.Cancelled):
        masterkey.unlock_with_passkey(auth(k1))
    blocked = soft(); blocked.creds = k1.creds; blocked.pin_retries = 0
    with pytest.raises(passkey.PinError):
        masterkey.unlock_with_passkey(auth(blocked))
    assert not masterkey.is_unlocked()
    assert masterkey.unlock(PW) == ITEMS


@needs_fido2
def test_unplugged_mid_prompt_maps_to_unavailable(home):
    from softfido import SoftFido2Device

    class Gone(SoftFido2Device):
        def call(self, cmd, data=b"", event=None, on_keepalive=None):
            if data[:1] == b"\x02":
                raise OSError(19, "No such device")
            return super().call(cmd, data, event, on_keepalive)

    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    masterkey.lock()
    gone = Gone(pin="1234"); gone.creds = k1.creds
    with pytest.raises(passkey.Unavailable):
        masterkey.unlock_with_passkey(auth(gone))
    assert masterkey.unlock(PW) == ITEMS


@needs_fido2
def test_passphrase_change_keeps_slots(home):
    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    masterkey.change(PW, "new master", None)
    masterkey.lock()
    with pytest.raises(vault.WrongPassphrase):
        masterkey.unlock(PW)
    assert masterkey.unlock("new master") == ITEMS
    masterkey.lock()
    assert masterkey.unlock_with_passkey(auth(k1)) == ITEMS


@needs_fido2
def test_writes_while_key_unlocked_and_removal(home):
    masterkey.enable(PW, ITEMS)
    k1, k2 = soft(), soft()
    masterkey.add_passkey(PW, auth(k1), "Primary")
    masterkey.add_passkey(PW, auth(k2), "Backup")
    masterkey.lock()
    masterkey.unlock_with_passkey(auth(k1))
    masterkey.write(ITEMS[:1])
    masterkey.lock()
    assert masterkey.unlock(PW) == ITEMS[:1]
    first = masterkey.passkeys()[0]["id"]
    with pytest.raises(vault.WrongPassphrase):
        masterkey.remove_passkey("nope", first)
    masterkey.remove_passkey(PW, first)
    masterkey.lock()
    with pytest.raises(passkey.WrongKey):
        masterkey.unlock_with_passkey(auth(k1))
    assert masterkey.unlock_with_passkey(auth(k2)) == ITEMS[:1]
    masterkey.remove_passkey(PW, masterkey.passkeys()[0]["id"])
    assert envelope(home)["version"] == 1           # back to the 1.4.4 format
    masterkey.lock()
    assert masterkey.unlock(PW) == ITEMS[:1]


@needs_fido2
def test_old_sshdeck_refuses_format_2_cleanly_and_reads_format_1(home):
    old = subprocess.run(["git", "-C", os.path.dirname(__file__), "show",
                          "3b19f0c:sshdeck/vault.py"], capture_output=True, text=True)
    if old.returncode != 0:
        pytest.skip("git history not available")
    ns = {"__name__": "oldvault"}
    src = old.stdout.replace("from .errors import SSHDeckError",
                             "class SSHDeckError(Exception): pass")
    exec(compile(src, "oldvault.py", "exec"), ns)
    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    with pytest.raises(ns["VaultError"]) as exc:
        ns["read_vault"](os.path.join(str(home), "sessions.vault"), PW)
    assert "newer" in str(exc.value)                # refuses, does not corrupt
    masterkey.remove_passkey(PW, masterkey.passkeys()[0]["id"])
    assert ns["read_vault"](os.path.join(str(home), "sessions.vault"), PW) == ITEMS


@needs_fido2
def test_tampered_key_list_is_refused(home):
    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    path = os.path.join(str(home), "sessions.vault")
    env = envelope(home)
    env["passkeys"]["prefer"] = False
    json.dump(env, open(path, "w"))
    masterkey.lock()
    with pytest.raises(vault.VaultError):
        masterkey.unlock_with_passkey(auth(k1))
    assert masterkey.unlock(PW) == ITEMS
    assert not masterkey.passkeys_intact()


@needs_fido2
def test_pin_requirement_is_cryptographic(home):
    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1), require_pin=True)
    sec = dict(masterkey.passkey_section()); sec["uv"] = False
    with pytest.raises(passkey.WrongKey):
        passkey.open_secret(sec, auth(k1, None), "unlock")


@needs_fido2
def test_prefer_setting_travels_in_the_file(home):
    masterkey.enable(PW, ITEMS)
    masterkey.add_passkey(PW, auth(soft()), prefer=True)
    assert masterkey.prefers_key()
    masterkey.set_prefer(False)
    assert not masterkey.prefers_key()
    masterkey.lock(); masterkey.unlock(PW)
    assert masterkey.passkeys_intact()


@needs_fido2
def test_copy_only_the_vault_file_to_a_fresh_profile(home, tmp_path_factory):
    masterkey.enable(PW, ITEMS)
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    fresh = tmp_path_factory.mktemp("fresh-home")
    cfg = fresh / ".sshdeck"
    cfg.mkdir()
    shutil.copy2(os.path.join(str(home), "sessions.vault"), cfg / "sessions.vault")
    state = fresh / "key.json"
    state.write_text(json.dumps(k1.export_state()))
    probe = fresh / "probe.py"
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    probe.write_text(f"""
import json, sys
sys.path[:0] = [{root!r}, {os.path.join(root, 'tests')!r}]
from sshdeck import masterkey, passkey, guiconfig
from softfido import SoftFido2Device
import os
assert not os.path.exists(guiconfig.config_path())
class UI(passkey.Interaction):
    def request_pin(self): return "1234"
dev = SoftFido2Device.from_state(json.load(open({str(state)!r})))
print("PREFER", masterkey.prefers_key())
print("KEY", [s["name"] for s in masterkey.unlock_with_passkey(passkey.Fido2Authenticator(UI(), device=dev))])
masterkey.lock()
print("PW", [s["name"] for s in masterkey.unlock({PW!r})])
""")
    env = {k: v for k, v in os.environ.items() if k not in ("SSHDECK_CONFIG_DIR", "LOCALAPPDATA")}
    env["HOME"] = str(fresh)
    env["USERPROFILE"] = str(fresh)    # Windows resolves ~ from USERPROFILE, not HOME
    pys = [sys.executable] + ([os.environ["SSHDECK_TEST_OTHER_PYTHON"]]
                              if os.environ.get("SSHDECK_TEST_OTHER_PYTHON") else [])
    for py in pys:                     # optionally: unlock with the OTHER fido2 major
        r = subprocess.run([py, str(probe)], capture_output=True, text=True, env=env)
        assert r.returncode == 0, r.stderr[-800:]
        assert "PREFER True" in r.stdout
        assert "KEY ['web', 'db']" in r.stdout and "PW ['web', 'db']" in r.stdout


# --------------------------------------------------------------------------- #
# Stored SSH secrets: released per connect
# --------------------------------------------------------------------------- #
@needs_fido2
def test_secret_release_needs_a_touch_every_time(home):
    masterkey.enable(PW, ITEMS)
    assert not masterkey.can_store_secrets()
    k1 = soft()
    masterkey.add_passkey(PW, auth(k1))
    assert masterkey.can_store_secrets()
    t = k1.touches
    masterkey.store_secret("web", "password", "s3cret-ssh-pw")
    assert k1.touches == t                          # storing needs no touch
    raw = open(os.path.join(str(home), "sessions.vault")).read()
    assert "s3cret-ssh-pw" not in raw
    assert masterkey.has_secret("web", "password")
    assert masterkey.release_secret(auth(k1), "web", "password") == "s3cret-ssh-pw"
    assert masterkey.release_secret(auth(k1), "web", "password") == "s3cret-ssh-pw"
    assert k1.touches == t + 2                      # one touch per release
    masterkey.lock()
    masterkey.unlock(PW)                            # passphrase alone ...
    assert masterkey.has_secret("web", "password")
    with pytest.raises(passkey.WrongKey):           # ... cannot release it
        masterkey.release_secret(auth(soft()), "web", "password")
    k1.touch = lambda: False
    with pytest.raises(passkey.Cancelled):          # caller then asks to type it
        masterkey.release_secret(auth(k1), "web", "password")


@needs_fido2
def test_backup_key_release_and_pruning(home):
    masterkey.enable(PW, ITEMS)
    k1, k2, k3 = soft(), soft(), soft()
    masterkey.add_passkey(PW, auth(k1), "Primary")
    masterkey.store_secret("db", "passphrase", "key-pass")
    masterkey.add_passkey(PW, auth(k2), "Backup")          # no hand-over
    with pytest.raises(passkey.WrongKey):
        masterkey.release_secret(auth(k2), "db", "passphrase")
    assert masterkey.unlock_with_passkey(auth(k2)) == ITEMS  # but it unlocks
    masterkey.remove_passkey(PW, masterkey.passkeys()[1]["id"])
    masterkey.add_passkey(PW, auth(k3), "Backup", existing_auth=auth(k1))
    assert masterkey.release_secret(auth(k3), "db", "passphrase") == "key-pass"
    masterkey.write(ITEMS[:1])                            # 'db' deleted
    assert not masterkey.has_secret("db", "passphrase")
    masterkey.store_secret("web", "password", "pw")
    masterkey.forget_secret("web", "password")
    assert not masterkey.has_secret("web", "password")
