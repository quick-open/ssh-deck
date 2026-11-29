r"""Security-key dialogs under a real Tk (run with ``xvfb-run -a``), soft key.

Covers profile unlock, per-connect secret release, the fallback state for
every absence case, the watchdog (a key that never answers does not freeze
the Tk thread) and the key-management dialog. ``SSHDECK_SHOTS=<dir>`` saves
screenshots.
"""

from __future__ import annotations

import os
import threading
import time

import pytest

from sshdeck import masterkey, passkey, sessions

pytestmark = [
    pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="needs a display (xvfb-run)"),
    pytest.mark.skipif(passkey._fido2_api() == 0, reason="python-fido2 not installed"),
]

PW = "a master password"
ITEMS = [{"name": "web", "host": "a.example.com", "port": 22, "user": "deploy",
          "auth": "password", "key_path": None, "jump": None}]
OK = lambda **k: (True, "Soft FIDO2 key")
SHOTS = os.environ.get("SSHDECK_SHOTS")


@pytest.fixture
def root(tmp_path, monkeypatch):
    import tkinter as tk
    monkeypatch.setattr(masterkey, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(sessions, "config_dir", lambda: str(tmp_path))
    monkeypatch.setenv("SSHDECK_CONFIG_DIR", str(tmp_path))
    masterkey.lock()
    r = tk.Tk()
    r.withdraw()
    try:
        from sshdeck import aura
        aura.style_ttk(r, "dark")
    except Exception:
        pass
    yield r
    masterkey.lock()
    r.destroy()


def pump(root, cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        root.update()
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def alive(w):
    try:
        return bool(w.winfo_exists())
    except Exception:
        return False


def shot(root, win, name):
    if not SHOTS:
        return
    from PIL import ImageGrab
    os.makedirs(SHOTS, exist_ok=True)
    for _ in range(30):
        root.update()
        time.sleep(0.02)
    x, y, w, h = win.winfo_rootx(), win.winfo_rooty(), win.winfo_width(), win.winfo_height()
    ImageGrab.grab(bbox=(x, y, x + w, y + h),
                   xdisplay=os.environ.get("DISPLAY")).save(os.path.join(SHOTS, name))


def soft(pin="1234"):
    from softfido import SoftFido2Device
    return SoftFido2Device(pin=pin)


def fac(dev):
    return lambda ui: passkey.Fido2Authenticator(ui, device=dev)


def setup_profile():
    k = soft()
    masterkey.enable(PW, ITEMS)
    masterkey.add_passkey(PW, passkey.Fido2Authenticator(_PinUI(), device=k), "Primary")
    masterkey.store_secret("web", "password", "s3cret")
    masterkey.lock()
    return k


class _PinUI(passkey.Interaction):
    def request_pin(self):
        return "1234"


def unlock_dialog(root, **kw):
    from sshdeck import passkey_gui
    kw.setdefault("status_fn", OK)
    return passkey_gui.KeyDialog(
        root, "SSHDeck - unlock", "Open your saved sessions with a security key (Primary).",
        lambda a: masterkey.unlock_with_passkey(a), "Use master password",
        "Security key not found — unlock with your master password.", **kw)


def answer_pin(d, pin="1234"):
    if d._pin_req is not None:
        d.pin_var.set(pin)
        d._pin_submit()


def test_unlock_with_key_pin_prompt(root):
    k = setup_profile()
    d = unlock_dialog(root, auth_factory=fac(k))
    assert pump(root, lambda: d._pin_req is not None, 5)
    shot(root, d, "sshdeck-unlock-pin.png")
    answer_pin(d)
    assert pump(root, lambda: not alive(d), 10)
    assert d.result not in (None, "fallback") and masterkey.unlocked_with() == "key"
    assert masterkey.read() == ITEMS


@pytest.mark.parametrize("case", ["no-key", "wrong-key", "pin-blocked", "unplugged",
                                  "no-fido2", "no-hidraw"])
def test_every_absence_case_falls_back(root, case):
    from softfido import SoftFido2Device
    k = setup_profile()
    kw = {}
    expect = None
    if case == "no-key":
        kw["status_fn"] = lambda **a: (False, "No security key detected - plug it in.")
        expect = "plug it in"
    elif case == "no-hidraw":
        kw["status_fn"] = lambda **a: (False, "No security key detected - plug it in. If it "
                                              "is plugged in, this account may not be allowed")
        expect = "not be allowed"
    elif case == "wrong-key":
        kw["auth_factory"] = fac(soft())
        expect = "not registered"
    elif case == "pin-blocked":
        b = SoftFido2Device.from_state(k.export_state()); b.pin_retries = 0
        kw["auth_factory"] = fac(b)
        expect = "blocked"
    elif case == "unplugged":
        class Gone(SoftFido2Device):
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                if data[:1] == b"\x02":
                    raise OSError(19, "No such device (key removed)")
                return super().call(cmd, data, event, on_keepalive)
        kw["auth_factory"] = fac(Gone.from_state(k.export_state()))
        expect = "removed"
    elif case == "no-fido2":
        def nolib(ui):
            raise passkey.Unavailable("Security keys need the python3-fido2 package, "
                                      "which is not installed.")
        kw["auth_factory"] = nolib
        expect = "python3-fido2"
    d = unlock_dialog(root, **kw)
    fb = ("Security key not found — unlock with your master password.",
          "The security key did not work — unlock with your master password.")

    def done():
        answer_pin(d)
        return not d._busy() and d.status.get() in fb
    assert pump(root, done, 10), d.status.get()
    assert expect.lower() in d.detail.get().lower(), d.detail.get()
    if case == "no-key":
        shot(root, d, "sshdeck-unlock-fallback-no-key.png")
    d.fb_btn.invoke()
    assert pump(root, lambda: not alive(d), 3)
    assert d.result == "fallback"
    assert not masterkey.is_unlocked()
    assert masterkey.unlock(PW) == ITEMS              # the fallback really works


def test_timeout_does_not_freeze_the_tk_thread(root, monkeypatch):
    from sshdeck import passkey_gui
    setup_profile()

    class Hang(passkey.Authenticator):
        def __init__(self):
            self.ev = threading.Event()

        def prf(self, *a, **k):
            self.ev.wait(30)
            raise passkey.Cancelled("cancelled")

        def cancel(self):
            self.ev.set()

    hang = Hang()
    monkeypatch.setattr(passkey_gui.KeyDialog, "timeout_s", 1.5)
    ticks = {"n": 0}

    def tick():
        ticks["n"] += 1
        root.after(50, tick)
    root.after(50, tick)
    t0 = time.monotonic()
    d = unlock_dialog(root, auth_factory=lambda ui: hang)
    assert pump(root, lambda: "in time" in d.detail.get(), 6)
    assert time.monotonic() - t0 < 5
    assert ticks["n"] >= 15 and hang.ev.is_set()
    d.fb_btn.invoke()


def test_release_stored_password_and_fallback(root):
    from sshdeck import passkey_gui
    k = setup_profile()
    masterkey.unlock(PW)
    d = passkey_gui.KeyDialog(
        root, "SSHDeck - security key",
        "Touch your security key to use the stored password for deploy@a.example.com.",
        lambda a: masterkey.release_secret(a, "web", "password"), "Type the password",
        "Security key not available — type the password instead.",
        auth_factory=fac(k), status_fn=OK)
    assert pump(root, lambda: d._pin_req is not None, 5)
    shot(root, d, "sshdeck-release-pin.png")
    answer_pin(d)
    assert pump(root, lambda: not alive(d), 10)
    assert d.result == "s3cret"
    d2 = passkey_gui.KeyDialog(
        root, "SSHDeck - security key", "Touch your security key ...",
        lambda a: masterkey.release_secret(a, "web", "password"), "Type the password",
        "Security key not available — type the password instead.",
        status_fn=lambda **a: (False, "No security key detected - plug it in."))
    assert pump(root, lambda: "type the password" in d2.status.get(), 3)
    shot(root, d2, "sshdeck-release-fallback.png")
    d2.fb_btn.invoke()
    assert d2.result == "fallback"


def test_manage_dialog(root):
    from sshdeck import passkey_gui
    setup_profile()
    masterkey.unlock(PW)
    m = passkey_gui.ManageKeysDialog(root, status_fn=OK)
    pump(root, lambda: False, 0.3)
    assert len(m.tree.get_children()) == 1
    assert str(m.add_btn.cget("state")) == "normal"
    shot(root, m, "sshdeck-manage-keys.png")
    m.destroy()
