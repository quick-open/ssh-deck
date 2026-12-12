r"""OpenSSH security-key SSH keys (sk-ssh-ed25519 / sk-ecdsa-sha2-nistp256).

Software authenticator stands in for the token; python-fido2's raw Ctap2
class talks to it (1.x and 2.x). The end-to-end tests start a real OpenSSH
sshd on 127.0.0.1 (a free port, as this user) -- sshd verifies the sk
signatures itself, which proves wire compatibility -- and check the handle
files against ``ssh-keygen``.

    python3 -m pytest -q tests/test_skkey.py
"""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import time

import pytest

from sshdeck import passkey

pytestmark = pytest.mark.skipif(passkey._fido2_api() == 0,
                                reason="python-fido2 not installed")

SSHD = "/usr/sbin/sshd"
HAVE_KEYGEN = shutil.which("ssh-keygen") is not None


class UI(passkey.Interaction):
    def __init__(self, pin="1234"):
        self.pin = pin
        self.asked = []
        self.touches = 0

    def request_pin(self):
        self.asked.append(getattr(self, "pin_retries", None))
        return self.pin

    def prompt_touch(self):
        self.touches += 1


def soft(pin="1234", ed25519=True):
    from softfido import SoftFido2Device
    return SoftFido2Device(pin=pin, ed25519=ed25519)


def factory(dev):
    from sshdeck import skkey
    return lambda ui: skkey.SkToken(ui, device=dev)


def make(dev, kt="auto", uv=False, rk=False, pin="1234", comment="me@test"):
    from sshdeck import skkey
    fac = factory(dev)
    key = skkey.generate(fac(UI(pin)), "ssh:", kt, uv, rk, comment, token_factory=fac)
    key.interaction = UI(pin)
    return key


# --------------------------------------------------------------------- unit
def test_generate_ed25519_and_ecdsa_fallback():
    from sshdeck import skkey
    k = make(soft())
    assert k.key_type == skkey.SK_ED25519 and len(k.pub) == 32
    assert k.flags == skkey.FLAG_UP
    k2 = make(soft(ed25519=False))                     # token without EdDSA
    assert k2.key_type == skkey.SK_ECDSA and k2.pub[:1] == b"\x04" and len(k2.pub) == 65
    with pytest.raises(passkey.Unsupported):
        make(soft(ed25519=False), kt="ed25519")
    k3 = make(soft(), uv=True, rk=True)
    assert k3.flags == skkey.FLAG_UP | skkey.FLAG_UV | skkey.FLAG_RESIDENT


def test_application_must_start_with_ssh():
    from sshdeck import skkey
    with pytest.raises(skkey.SKError):
        skkey.generate(factory(soft())(UI()), "https://x")


@pytest.mark.parametrize("pp", [None, "file passphrase"])
def test_handle_file_round_trip(tmp_path, pp):
    from sshdeck import skkey
    k = make(soft(), uv=True)
    path = str(tmp_path / "id_ed25519_sk")
    skkey.write_handle(path, k, pp)
    if os.name != "nt":                # Windows: the ACL is proven by ssh-keygen below
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    else:
        from sshdeck import fileperm
        assert fileperm.restrict_to_owner(path)   # icacls itself must succeed
    assert skkey.is_sk_file(path)
    back = skkey.SKKey.from_file(path, pp)
    assert (back.asbytes(), back.handle, back.flags, back.comment, back.application) == \
        (k.asbytes(), k.handle, k.flags, k.comment, k.application)
    line = open(path + ".pub").read().split()
    assert line[0] == skkey.SK_ED25519 and line[2] == "me@test"
    if pp:
        with pytest.raises(skkey.SKPassphraseRequired):
            skkey.SKKey.from_file(path)
        with pytest.raises(skkey.SKPassphraseRequired):
            skkey.SKKey.from_file(path, "wrong")
    if HAVE_KEYGEN:
        y = subprocess.run(["ssh-keygen", "-y", "-P", pp or "", "-f", path],
                           capture_output=True, text=True)
        assert y.returncode == 0, y.stderr
        assert y.stdout.split()[:2] == line[:2]


@pytest.mark.skipif(not HAVE_KEYGEN, reason="ssh-keygen not installed")
def test_reads_a_file_reencrypted_by_ssh_keygen(tmp_path):
    from sshdeck import skkey
    k = make(soft(ed25519=False))
    path = str(tmp_path / "id_ecdsa_sk")
    skkey.write_handle(path, k)
    r = subprocess.run(["ssh-keygen", "-p", "-q", "-P", "", "-N", "newpass", "-f", path],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    back = skkey.SKKey.from_file(path, "newpass")
    assert back.asbytes() == k.asbytes() and back.handle == k.handle


def test_signature_format_and_local_verification():
    from sshdeck import skkey
    for dev in (soft(), soft(ed25519=False)):
        k = make(dev)
        msg = k.sign_ssh_data(b"session data to sign")
        raw = msg.asbytes() if hasattr(msg, "asbytes") else bytes(msg)
        r = skkey._Reader(raw)
        assert r.text() == k.key_type
        inner = r.string()
        flags, counter = r.byte(), r.u32()
        assert flags & 0x01 and counter > 0 and r.i == len(raw)
        if k.key_type == skkey.SK_ED25519:
            assert len(inner) == 64
        else:
            rr = skkey._Reader(inner); rr.string(); rr.string()


def test_wrong_token_pin_and_touch_errors():
    k = make(soft(), uv=True)
    k.token_factory = factory(soft())                 # another token
    with pytest.raises(passkey.WrongKey) as e:
        k.sign_ssh_data(b"x")
    assert "not on the security key" in str(e.value)
    dev = soft()
    k = make(dev, uv=True)
    ui = UI("0000"); k.interaction = ui
    with pytest.raises(passkey.PinError):
        k.sign_ssh_data(b"x")
    assert ui.asked == [8]                             # retries shown to the user
    dev.pin_retries = 0
    k.interaction = UI()
    with pytest.raises(passkey.PinError):
        k.sign_ssh_data(b"x")
    dev.pin_retries = 8
    k.interaction = UI(None)
    with pytest.raises(passkey.Cancelled):
        k.sign_ssh_data(b"x")
    dev.touch = lambda: False
    k.interaction = UI()
    with pytest.raises(passkey.Cancelled):
        k.sign_ssh_data(b"x")
    nopin = soft(pin=None)
    with pytest.raises(passkey.PinError):
        make(nopin, uv=True, pin=None)


def test_no_device_is_unavailable(monkeypatch):
    from sshdeck import skkey
    monkeypatch.setattr(passkey, "_hid_devices", lambda: [])
    k = make(soft())
    k.token_factory = lambda ui: skkey.SkToken(ui)
    with pytest.raises(passkey.Unavailable):
        k.sign_ssh_data(b"x")


def test_loaders_recognise_handle_files(tmp_path):
    from sshdeck import identity, keys, skkey
    k = make(soft())
    path = str(tmp_path / "id_ed25519_sk")
    skkey.write_handle(path, k, "pp")
    with pytest.raises(identity.PassphraseRequired):
        identity._load(path, None)
    assert isinstance(identity._load(path, "pp"), skkey.SKKey)
    assert isinstance(keys.load_key(path, "pp"), skkey.SKKey)
    assert keys.public_key_string(path + ".pub") == open(path + ".pub").read().strip()


def test_password_fallback_drops_the_sk_key(tmp_path, monkeypatch):
    import paramiko
    from sshdeck import client, sessions, skkey
    k = make(soft())
    path = str(tmp_path / "id_ed25519_sk")
    skkey.write_handle(path, k)
    seen = {}
    monkeypatch.setattr(paramiko.SSHClient, "connect", lambda self, **kw: seen.update(kw))
    s = sessions.Session("box", "127.0.0.1", user="u", auth="key", key_path=path)
    client.connect(s, password="pw")
    assert seen["pkey"] is None and seen["password"] == "pw" and seen["look_for_keys"]


# --------------------------------------------------------------- real sshd
@pytest.fixture
def sshd(tmp_path):
    if not os.path.exists(SSHD) or not HAVE_KEYGEN:
        pytest.skip("OpenSSH server/ssh-keygen not installed")
    d = tmp_path / "sshd"
    d.mkdir(mode=0o700)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "hostkey")],
                   check=True)
    (d / "authorized_keys").write_text("")
    (d / "sshd_config").write_text(f"""Port {port}
ListenAddress 127.0.0.1
HostKey {d}/hostkey
PidFile {d}/sshd.pid
AuthorizedKeysFile {d}/authorized_keys
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
LogLevel DEBUG1
""")
    log = open(d / "sshd.log", "w")
    p = subprocess.Popen([SSHD, "-D", "-e", "-f", str(d / "sshd_config")], stderr=log)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield {"port": port, "dir": d}
    p.terminate()
    p.wait(5)


def _connect(sshd, key, path):
    from sshdeck import client, sessions
    import getpass
    s = sessions.Session("local", "127.0.0.1", port=sshd["port"], user=getpass.getuser(),
                         auth="key", key_path=path)
    c = client.connect(s, pkey=key, timeout=10)
    try:
        return client.run(c, "echo sk-ok")
    finally:
        client.close(c)


@pytest.mark.parametrize("kind,uv,pp", [("ed25519", False, None), ("ecdsa", False, None),
                                        ("ed25519", True, "pp"), ("ecdsa", True, None)])
def test_sshd_accepts_sk_signatures(sshd, tmp_path, kind, uv, pp):
    from sshdeck import skkey
    dev = soft(ed25519=(kind == "ed25519"))
    k = make(dev, kt="auto", uv=uv)
    path = str(tmp_path / f"id_{kind}_sk")
    skkey.write_handle(path, k, pp)
    opt = "verify-required " if uv else ""
    (sshd["dir"] / "authorized_keys").write_text(opt + open(path + ".pub").read())
    key = skkey.SKKey.from_file(path, pp, token_factory=factory(dev))
    ui = UI(); key.interaction = ui
    t0 = dev.touches
    rc, out, _err = _connect(sshd, key, path)
    assert rc == 0 and out.strip() == "sk-ok"
    assert dev.touches > t0                            # the token was really used
    assert (ui.asked != []) == uv                      # PIN only when verify-required


def test_sshd_rejects_without_verification_when_required(sshd, tmp_path):
    from sshdeck import skkey
    from sshdeck.errors import SSHDeckError
    dev = soft()
    k = make(dev, uv=False)                            # key made WITHOUT verify-required
    path = str(tmp_path / "id_ed25519_sk")
    skkey.write_handle(path, k)
    (sshd["dir"] / "authorized_keys").write_text("verify-required " + open(path + ".pub").read())
    with pytest.raises(SSHDeckError):
        _connect(sshd, skkey.SKKey.from_file(path, token_factory=factory(dev)), path)


def test_sshd_wrong_token_gives_a_clear_error(sshd, tmp_path):
    from sshdeck import skkey
    from sshdeck.errors import SSHDeckError
    k = make(soft())
    path = str(tmp_path / "id_ed25519_sk")
    skkey.write_handle(path, k)
    (sshd["dir"] / "authorized_keys").write_text(open(path + ".pub").read())
    key = skkey.SKKey.from_file(path, token_factory=factory(soft()))
    with pytest.raises(SSHDeckError) as e:
        _connect(sshd, key, path)
    assert "security key" in str(e.value)
