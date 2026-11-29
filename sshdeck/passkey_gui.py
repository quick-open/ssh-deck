r"""SSHDeck's security-key dialogs (tkinter/ttk on the Aura palette).

* :class:`KeyDialog` -- one key ceremony (profile unlock, secret release or
  registration) with the inline key-PIN field, a "touch now" status, and the
  fallback (master password / typing the secret) one click away at all
  times. Absence is detected up front; any failure lands on the fallback
  state with a specific, screenshot-diagnosable reason. Never a dead end.
* :class:`ManageKeysDialog` -- list / register / remove keys; every change
  asks for the master password first.

FIDO2 work runs on a worker thread; the Tk thread only polls a queue, and a
watchdog cancels a key that never answers, so the window cannot freeze.
"""

from __future__ import annotations

import gc
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from . import passkey

TIMEOUT_S = 75


def default_auth_factory(interaction):
    return passkey.Fido2Authenticator(interaction)


def _palette(key, default):
    try:
        from . import aura
        return aura.P(key)
    except Exception:
        return default


def last_error_path():
    from .guiconfig import config_dir
    return os.path.join(config_dir(), "last-key-error.txt")


def friendly(exc) -> str:
    return f"{exc}  [{type(exc).__name__}]"


class _TkInteraction(passkey.Interaction):
    def __init__(self, q, cancelled):
        self.q, self.cancelled = q, cancelled

    def request_pin(self):
        box, ev = {"pin": None}, threading.Event()
        self.q.put(("pin", box, ev))
        while not ev.wait(0.2):
            if self.cancelled.is_set():
                return None
        return box["pin"]

    def prompt_touch(self):
        self.q.put(("touch",))


class KeyDialog(tk.Toplevel):
    r"""Run ``fn(authenticator)``. ``.result`` = fn's return value, or
    ``"fallback"`` (user chose the typed path / key unusable and user
    clicked it), or None (cancelled)."""

    timeout_s = TIMEOUT_S

    def __init__(self, master, title, intro, fn, fallback_label,
                 fallback_msg, auth_factory=None, status_fn=None,
                 autostart=True, cancel_label="Cancel"):
        super().__init__(master)
        self.title(title)
        bg = _palette("bg", "#1e1f24")
        self.configure(bg=bg)
        self.resizable(False, False)
        self.result = None
        self.error = None
        self.fn = fn
        self.fallback_msg = fallback_msg
        self.auth_factory = auth_factory or default_auth_factory
        body = ttk.Frame(self, padding=(18, 14, 18, 8))
        body.pack(fill="both")
        heading = title.split(" - ", 1)[-1]
        ttk.Label(body, text=heading[:1].upper() + heading[1:],
                  font=("TkDefaultFont", 13, "bold")).pack(anchor="w")
        ttk.Label(body, text=intro, wraplength=430, justify="left").pack(anchor="w", pady=(6, 0))
        self.status = tk.StringVar()
        self.detail = tk.StringVar()
        ttk.Label(body, textvariable=self.status, wraplength=430, justify="left",
                  font=("TkDefaultFont", 10, "bold")).pack(anchor="w", pady=(8, 0))
        ttk.Label(body, textvariable=self.detail, wraplength=430,
                  justify="left").pack(anchor="w")
        self.pin_row = ttk.Frame(body)
        ttk.Label(self.pin_row, text="Security-key PIN:").pack(side="left")
        self.pin_var = tk.StringVar()
        self.pin_entry = ttk.Entry(self.pin_row, textvariable=self.pin_var, show="*", width=18)
        self.pin_entry.pack(side="left", padx=6)
        ttk.Button(self.pin_row, text="OK", command=self._pin_submit).pack(side="left")
        self.pin_entry.bind("<Return>", lambda _e: self._pin_submit())
        bar = ttk.Frame(self, padding=(18, 6, 18, 14))
        bar.pack(fill="x")
        self.key_btn = ttk.Button(bar, text="Use security key", style="Accent.TButton",
                                  command=self._try)
        self.key_btn.pack(side="left")
        self.fb_btn = ttk.Button(bar, text=fallback_label, command=self._fallback_chosen)
        self.fb_btn.pack(side="left", padx=8)
        ttk.Button(bar, text=cancel_label, command=self._cancel).pack(side="right")
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda _e: self._cancel())
        self._worker = None
        self._pin_req = None
        self._auth = None
        self._iface = None
        self._cancelled = threading.Event()
        try:
            self.grab_set()
        except tk.TclError:
            pass
        ok, why = (status_fn or passkey.status)()
        if not ok:
            self._record(passkey.Unavailable(why))
            self._fallback(why)
        else:
            self.status.set(f"Ready: {why}.")
            if autostart:
                self.after(150, self._try)

    # -- state
    def _record(self, exc):
        try:
            passkey.remember_error(last_error_path(), exc)
        except Exception:
            pass

    def _fallback(self, reason, absent=True):
        msg = self.fallback_msg
        if not absent:                     # key answered but could not open it
            msg = msg.replace("Security key not found", "The security key did not "
                              "work").replace("Security key not available",
                                              "The security key did not work")
        self.status.set(msg)
        self.detail.set(reason or "")
        self.key_btn.configure(text="Try the security key again", state="normal",
                               style="TButton")
        self.fb_btn.configure(style="Accent.TButton")   # the way forward
        self.fb_btn.focus_set()

    def _busy(self):
        return self._worker is not None and self._worker.is_alive()

    # -- ceremony
    def _try(self):
        if self._busy():
            return
        self.key_btn.configure(state="disabled")
        self._q = queue.Queue()
        self._cancelled = threading.Event()
        try:
            self._iface = _TkInteraction(self._q, self._cancelled)
            self._auth = self.auth_factory(self._iface)
        except Exception as exc:
            self._err(exc)
            return
        self.status.set("Touch your security key now.")
        self.detail.set("The key's own PIN is asked for here when needed.")
        q, auth, fn = self._q, self._auth, self.fn
        gc.collect()                   # keep Tk finalizers on the Tk thread

        def work():
            try:
                q.put(("ok", fn(auth)))
            except BaseException as exc:      # noqa: BLE001
                q.put(("err", exc))

        self._deadline = time.monotonic() + self.timeout_s
        self._worker = threading.Thread(target=work, daemon=True)
        self._worker.start()
        self.after(50, self._poll)

    def _poll(self):
        if self._worker is None:
            return
        try:
            while True:
                msg = self._q.get_nowait()
                if msg[0] == "touch":
                    self.status.set("Touch your security key now.")
                elif msg[0] == "pin":
                    self._pin_req = msg
                    self.status.set("Enter the security key's PIN.")
                    left = getattr(self._iface, "pin_retries", None)
                    self.detail.set("The key's own PIN (set in its maker's app), "
                                    "not your SSHDeck master password."
                                    + (f" {left} tries left." if left is not None else ""))
                    self.pin_var.set("")
                    self.pin_row.pack(anchor="w", pady=6)
                    self.pin_entry.focus_set()
                else:
                    self._worker = None
                    self.pin_row.pack_forget()
                    (self._ok if msg[0] == "ok" else self._err)(msg[1])
                    return
        except queue.Empty:
            pass
        if time.monotonic() > self._deadline:
            self._abort()
            self._worker = None
            self.pin_row.pack_forget()
            self._err(passkey.Cancelled("The security key did not respond in time."))
            return
        self.after(50, self._poll)

    def _pin_submit(self):
        if self._pin_req is None:
            return
        _k, box, ev = self._pin_req
        box["pin"] = self.pin_var.get() or None
        self.pin_var.set("")
        self._pin_req = None
        self.pin_row.pack_forget()
        self.status.set("Touch your security key now.")
        ev.set()

    def _abort(self):
        self._cancelled.set()
        if self._pin_req is not None:
            self._pin_req[2].set()
            self._pin_req = None
        try:
            if self._auth is not None:
                self._auth.cancel()
        except Exception:
            pass

    def _ok(self, res):
        self.result = res if res is not None else True
        self.destroy()

    def _err(self, exc):
        self.error = exc
        self._record(exc)
        absent = isinstance(exc, (passkey.Unavailable, passkey.Cancelled))
        self._fallback(friendly(exc) + "  (details: quickopen-ssh-deck --key-check)",
                       absent=absent)

    def _fallback_chosen(self):
        self._abort()
        self.result = "fallback"
        self.destroy()

    def _cancel(self):
        self._abort()
        self.result = None
        self.destroy()


def unlock_profile(master, auth_factory=None, status_fn=None):
    """Startup: "key" when the key opened the profile, "fallback" to ask
    for the master password, None if the user cancelled."""
    from . import masterkey
    names = ", ".join(k.get("label", "key") for k in masterkey.passkeys())
    dlg = KeyDialog(
        master, "SSHDeck - unlock",
        f"Open your saved sessions with a security key ({names}).",
        lambda auth: masterkey.unlock_with_passkey(auth),
        "Use master password",
        "Security key not found — unlock with your master password.",
        auth_factory=auth_factory, status_fn=status_fn)
    master.wait_window(dlg)
    if dlg.result in (None, "fallback"):
        return dlg.result
    return "key"


def release_secret(master, session_name, kind, target, auth_factory=None,
                   status_fn=None):
    """Per-connect release of a stored password/passphrase. Returns the
    secret, "fallback" (type it instead) or None (cancel the connect)."""
    from . import masterkey
    what = "password" if kind == "password" else "key passphrase"
    dlg = KeyDialog(
        master, "SSHDeck - security key",
        f"Touch your security key to use the stored {what} for {target}.",
        lambda auth: masterkey.release_secret(auth, session_name, kind),
        f"Type the {what}",
        f"Security key not available — type the {what} instead.",
        auth_factory=auth_factory, status_fn=status_fn)
    master.wait_window(dlg)
    return dlg.result


class ManageKeysDialog(tk.Toplevel):
    """List / register / remove security keys for the SSHDeck profile."""

    def __init__(self, master, auth_factory=None, status_fn=None):
        super().__init__(master)
        from . import masterkey
        self.mk = masterkey
        self.auth_factory = auth_factory or default_auth_factory
        self.status_fn = status_fn or passkey.status
        self.title("SSHDeck - security keys")
        self.configure(bg=_palette("bg", "#1e1f24"))
        self.resizable(False, False)
        body = ttk.Frame(self, padding=(18, 14, 18, 6))
        body.pack(fill="both")
        ttk.Label(body, text="Security keys", font=("TkDefaultFont", 13, "bold")).pack(anchor="w")
        ttk.Label(body, wraplength=470, justify="left",
                  text="A registered FIDO2 key (YubiKey or similar) opens your saved "
                       "sessions with one touch plus the key's PIN, and can guard "
                       "stored SSH passwords and key passphrases: each connect that "
                       "uses one needs the key again. The master password always "
                       "keeps working. Everything is stored in the encrypted "
                       "profile file, so it travels with it.").pack(anchor="w", pady=(2, 8))
        self.tree = ttk.Treeview(body, columns=("added", "secrets"), height=3,
                                 selectmode="browse")
        self.tree.heading("#0", text="Key")
        self.tree.heading("added", text="Registered")
        self.tree.heading("secrets", text="Releases stored secrets")
        self.tree.column("#0", width=170)
        self.tree.column("added", width=110)
        self.tree.column("secrets", width=170)
        self.tree.pack(fill="x")
        self.info = tk.StringVar()
        ttk.Label(body, textvariable=self.info, wraplength=470,
                  justify="left").pack(anchor="w", pady=(6, 0))
        self.prefer = tk.BooleanVar(value=True)
        self.prefer_cb = ttk.Checkbutton(body, text="Offer the security key first when SSHDeck starts",
                                         variable=self.prefer, command=self._prefer_changed)
        self.prefer_cb.pack(anchor="w", pady=(8, 0))
        self.uv = tk.BooleanVar(value=True)
        self.uv_cb = ttk.Checkbutton(body, text="Require the key's own PIN (recommended) - fixed "
                                                "when the first key is registered", variable=self.uv)
        self.uv_cb.pack(anchor="w")
        bar = ttk.Frame(self, padding=(18, 8, 18, 14))
        bar.pack(fill="x")
        self.add_btn = ttk.Button(bar, text="Register a key...", command=self._add)
        self.add_btn.pack(side="left")
        self.rm_btn = ttk.Button(bar, text="Remove selected...", command=self._remove)
        self.rm_btn.pack(side="left", padx=8)
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")
        self.bind("<Escape>", lambda _e: self.destroy())
        try:
            self.grab_set()
        except tk.TclError:
            pass
        self._fill()

    def _fill(self):
        self.tree.delete(*self.tree.get_children())
        keys = self.mk.passkeys()
        sec = self.mk.passkey_section() or {}
        for k in keys:
            rel = "yes" if (k.get("wraps") or {}).get("release") else "no (unlock only)"
            self.tree.insert("", "end", iid=k["id"], text=k.get("label", "key"),
                             values=(k.get("added", ""), rel))
        self.uv.set(bool(sec.get("uv", self.uv.get())))
        self.uv_cb.configure(state="disabled" if keys else "normal")
        self.prefer.set(bool(sec.get("prefer", True)))
        self.prefer_cb.configure(state="normal" if keys else "disabled")
        lib_ok, why = self.status_fn(require_device=False)
        configured = self.mk.is_configured()
        if not configured:
            self.add_btn.configure(state="disabled")
            self.info.set("Set a master password first (it stays the fallback).")
        elif not lib_ok:
            self.add_btn.configure(state="disabled")
            self.info.set(why)
        elif len(keys) >= passkey.MAX_KEYS:
            self.add_btn.configure(state="disabled")
            self.info.set("Primary and backup key registered (the maximum).")
        else:
            self.add_btn.configure(state="normal")
            self.info.set("No key registered yet." if not keys
                          else "Tip: register a second (backup) key.")
        self.rm_btn.configure(state="normal" if keys else "disabled")
        if keys and self.mk.is_unlocked() and not self.mk.passkeys_intact():
            self.info.set("WARNING: the key list was changed outside SSHDeck and is "
                          "not trusted. Remove the keys and register them again.")

    def _ask_master(self, what):
        return simpledialog.askstring("SSHDeck", f"Master password (to {what}):",
                                      show="*", parent=self)

    def _prefer_changed(self):
        try:
            self.mk.set_prefer(self.prefer.get())
        except Exception as exc:
            messagebox.showerror("SSHDeck", str(exc), parent=self)
        self._fill()

    def _add(self):
        n = len(self.mk.passkeys())
        label = simpledialog.askstring("SSHDeck - register a key", "Name for this key:",
                                       initialvalue="Primary" if n == 0 else "Backup",
                                       parent=self)
        if label is None:
            return
        pw = self._ask_master("register a key")
        if not pw:
            return
        try:
            from . import vault
            vault.read_vault(self.mk.vault_path(), pw)   # fail fast, before any touch
        except Exception as exc:
            messagebox.showerror("SSHDeck", str(exc), parent=self)
            return
        existing = None
        if n and messagebox.askyesno(
                "SSHDeck", "Let the new key release stored passwords too?\n\n"
                "You will touch your EXISTING key once first, then the new key "
                "twice.", parent=self):
            existing = "ask"
        uv, prefer = bool(self.uv.get()), bool(self.prefer.get())
        factory = self.auth_factory
        release = {"key": None}
        if existing:
            # first ceremony: the EXISTING key hands over the release key
            d1 = KeyDialog(self, "SSHDeck - existing key",
                           "Touch your EXISTING key so the new one can release "
                           "stored passwords too.",
                           lambda a: passkey.open_secret(self.mk.passkey_section(),
                                                         a, "release")[1],
                           "Skip",
                           "Existing key not available \u2014 the new key will "
                           "unlock the profile only.", auth_factory=factory,
                           status_fn=self.status_fn)
            self.wait_window(d1)
            if isinstance(d1.result, (bytes, bytearray)):
                release["key"] = bytes(d1.result)

        def run(auth_new):
            return self.mk.add_passkey(pw, auth_new, label.strip() or "Key",
                                       require_pin=uv, prefer=prefer,
                                       release_key=release["key"])

        d2 = KeyDialog(self, "SSHDeck - register a key",
                       "Touch the NEW key when it blinks - twice: once to create the "
                       "credential, once to derive its secret.", run, "Cancel",
                       "Security key not found — plug in the new key and try again.",
                       auth_factory=factory, status_fn=self.status_fn,
                       cancel_label="Close")
        self.wait_window(d2)
        release["key"] = None
        if isinstance(d2.result, dict):
            messagebox.showinfo("SSHDeck", f"Key “{label}” registered.", parent=self)
        self._fill()

    def _remove(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("SSHDeck", "Select a key first.", parent=self)
            return
        name = self.tree.item(sel[0], "text")
        last = len(self.mk.passkeys()) == 1
        msg = f"Remove the key “{name}”?"
        if last:
            msg += ("\n\nIt is the last key: stored passwords and passphrases "
                    "are deleted too (nothing could release them any more).")
        if not messagebox.askokcancel("SSHDeck", msg, parent=self):
            return
        pw = self._ask_master("remove a key")
        if not pw:
            return
        try:
            self.mk.remove_passkey(pw, sel[0])
        except Exception as exc:
            messagebox.showerror("SSHDeck", str(exc), parent=self)
        self._fill()


# --------------------------------------------------------------------------- #
# Security-key SSH keys (sk-ssh-ed25519 / sk-ecdsa): prompts during connect
# --------------------------------------------------------------------------- #
class SKPrompter(passkey.Interaction):
    """PIN / touch prompts for a security-key SSH key while paramiko signs
    on a worker thread. The worker calls request_pin / prompt_touch /
    finished; the Tk thread polls and shows a small window with Cancel. A
    watchdog cancels a touch nobody gives within ``timeout_s``."""

    timeout_s = TIMEOUT_S

    def __init__(self, master, key, title="SSHDeck - security key"):
        self.master, self.key, self.title = master, key, title
        self.q = queue.Queue()
        self.win = None
        self.pin_retries = None
        self._pin_req = None
        self._deadline = None
        self._stopped = False
        self.cancelled = threading.Event()
        master.after(50, self._poll)

    # worker side
    def request_pin(self):
        box, ev = {"pin": None}, threading.Event()
        self.q.put(("pin", self.pin_retries, box, ev))
        while not ev.wait(0.2):
            if self.cancelled.is_set():
                return None
        return box["pin"]

    def prompt_touch(self):
        self.q.put(("touch",))

    def finished(self):
        self.q.put(("done",))

    # Tk side
    def _ensure(self):
        if self.win is not None:
            return
        w = self.win = tk.Toplevel(self.master)
        w.title(self.title)
        w.configure(bg=_palette("bg", "#1e1f24"))
        w.resizable(False, False)
        body = ttk.Frame(w, padding=(18, 14, 18, 8)); body.pack(fill="both")
        ttk.Label(body, text="Security key", font=("TkDefaultFont", 13, "bold")).pack(anchor="w")
        ttk.Label(body, text=f"SSH key {self.key.key_type.split('@')[0]} "
                             f"({self.key.comment or self.key.application})",
                  wraplength=420).pack(anchor="w")
        self.status = tk.StringVar(value="Touch your security key now.")
        self.detail = tk.StringVar(value="")
        ttk.Label(body, textvariable=self.status, font=("TkDefaultFont", 10, "bold"),
                  wraplength=420).pack(anchor="w", pady=(8, 0))
        ttk.Label(body, textvariable=self.detail, wraplength=420).pack(anchor="w")
        self.pin_row = ttk.Frame(body)
        ttk.Label(self.pin_row, text="Security-key PIN:").pack(side="left")
        self.pin_var = tk.StringVar()
        self.pin_entry = ttk.Entry(self.pin_row, textvariable=self.pin_var, show="*", width=18)
        self.pin_entry.pack(side="left", padx=6)
        ttk.Button(self.pin_row, text="OK", command=self._pin_submit).pack(side="left")
        self.pin_entry.bind("<Return>", lambda _e: self._pin_submit())
        bar = ttk.Frame(w, padding=(18, 6, 18, 14)); bar.pack(fill="x")
        ttk.Button(bar, text="Cancel", command=self.cancel).pack(side="right")
        w.protocol("WM_DELETE_WINDOW", self.cancel)

    def _poll(self):
        if self._stopped:
            return
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "done":
                    self.stop()
                    return
                self._ensure()
                if msg[0] == "touch":
                    self.status.set("Touch your security key now.")
                    if self._deadline is None:
                        self._deadline = time.monotonic() + self.timeout_s
                elif msg[0] == "pin":
                    _k, retries, box, ev = msg
                    self._pin_req = (box, ev)
                    self.status.set("Enter the security key's PIN.")
                    self.detail.set("" if retries is None else f"{retries} tries left "
                                    "before the key locks its PIN.")
                    self.pin_var.set("")
                    self.pin_row.pack(anchor="w", pady=6)
                    self.pin_entry.focus_set()
        except queue.Empty:
            pass
        if self._deadline is not None and time.monotonic() > self._deadline:
            self.detail.set("The security key did not respond in time.")
            self.cancel()
            return
        self.master.after(50, self._poll)

    def _pin_submit(self):
        if self._pin_req is None:
            return
        box, ev = self._pin_req
        box["pin"] = self.pin_var.get() or None
        self.pin_var.set("")
        self._pin_req = None
        self.pin_row.pack_forget()
        self.status.set("Touch your security key now.")
        self.detail.set("")
        self._deadline = time.monotonic() + self.timeout_s
        ev.set()

    def cancel(self):
        self.cancelled.set()
        if self._pin_req is not None:
            self._pin_req[1].set()
            self._pin_req = None
        tok = getattr(self.key, "last_token", None)
        try:
            if tok is not None:
                tok.cancel()
        except Exception:
            pass
        self.stop()

    def stop(self):
        self._stopped = True
        if self.win is not None:
            try:
                self.win.destroy()
            except Exception:
                pass
            self.win = None


def sk_absent_fallback(master, key_path, reason):
    """Key not usable before connecting: offer the profile's other ways in.
    Returns the typed server password, or None (do not connect). With the
    password SSHDeck also tries the other keys in ~/.ssh first."""
    if not messagebox.askokcancel(
            "SSHDeck - security key",
            f"Security key not found \u2014 {reason}\n\n"
            f"The SSH key {os.path.basename(key_path)} needs it. Connect with "
            "the server password instead? (Your other keys in ~/.ssh are "
            "tried first.)", parent=master):
        return None
    pw = simpledialog.askstring("SSHDeck", "Server password:", show="*", parent=master)
    return pw if pw else None


class SKGenerateDialog(tk.Toplevel):
    """'New security-key SSH key': ed25519-sk (ecdsa-sk fallback), options,
    writes the handle file + .pub exactly like ssh-keygen."""

    def __init__(self, master, on_created=None, token_factory=None, status_fn=None):
        super().__init__(master)
        self.title("SSHDeck - new security-key SSH key")
        self.configure(bg=_palette("bg", "#1e1f24"))
        self.resizable(False, False)
        self.on_created = on_created
        self.token_factory = token_factory
        self.status_fn = status_fn
        self.result = None
        body = ttk.Frame(self, padding=(18, 14, 18, 6)); body.pack(fill="both")
        ttk.Label(body, text="New security-key SSH key",
                  font=("TkDefaultFont", 13, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(body, wraplength=460, justify="left",
                  text="The private key is created inside your FIDO2 key and never "
                       "leaves it; the file saved here is only a handle. Same format "
                       "as 'ssh-keygen -t ed25519-sk', so OpenSSH can use it too."
                  ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(2, 8))
        self.kt = tk.StringVar(value="auto")
        self.app = tk.StringVar(value="ssh:")
        import getpass, socket
        try:
            who = f"{getpass.getuser()}@{socket.gethostname()}"
        except Exception:
            who = "sshdeck"
        self.comment = tk.StringVar(value=who)
        self.out = tk.StringVar(value=os.path.join(os.path.expanduser("~"), ".ssh", "id_ed25519_sk"))
        self.pp = tk.StringVar()
        self.uv = tk.BooleanVar(value=True)
        self.rk = tk.BooleanVar(value=False)
        rows = [("Type", ttk.Combobox(body, textvariable=self.kt, state="readonly", width=34,
                                      values=["auto", "ed25519", "ecdsa"])),
                ("Application", ttk.Entry(body, textvariable=self.app, width=36)),
                ("Comment", ttk.Entry(body, textvariable=self.comment, width=36)),
                ("Save to", ttk.Entry(body, textvariable=self.out, width=36)),
                ("File passphrase", ttk.Entry(body, textvariable=self.pp, show="*", width=36))]
        for i, (lab, w) in enumerate(rows, start=2):
            ttk.Label(body, text=lab).grid(row=i, column=0, sticky="w", pady=2, padx=(0, 8))
            w.grid(row=i, column=1, sticky="we", pady=2)
        ttk.Label(body, text="auto = Ed25519, ECDSA P-256 if the key lacks Ed25519",
                  ).grid(row=2, column=2, sticky="w", padx=6)
        ttk.Checkbutton(body, text="Require the key's PIN for every login (verify-required)",
                        variable=self.uv).grid(row=7, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Checkbutton(body, text="Store on the key (resident / discoverable)",
                        variable=self.rk).grid(row=8, column=0, columnspan=3, sticky="w")
        bar = ttk.Frame(self, padding=(18, 10, 18, 14)); bar.pack(fill="x")
        ttk.Button(bar, text="Create", style="Accent.TButton", command=self._create).pack(side="left")
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="right")
        try:
            self.grab_set()
        except tk.TclError:
            pass

    def _create(self):
        from . import skkey
        out = os.path.expanduser(self.out.get().strip())
        if not out:
            return
        if os.path.exists(out) and not messagebox.askyesno(
                "SSHDeck", f"{out} exists. Overwrite it?", parent=self):
            return
        kt = {"auto": "auto", "ed25519": "ed25519", "ecdsa": "ecdsa"}[self.kt.get()]
        app, comment, uv, rk = self.app.get().strip() or "ssh:", self.comment.get(), \
            bool(self.uv.get()), bool(self.rk.get())
        factory = self.token_factory or (lambda ui: skkey.default_token(ui))
        dlg = KeyDialog(self, "SSHDeck - new security-key SSH key",
                        "Touch your security key to create the SSH key.",
                        lambda tok: skkey.generate(tok, app, kt, uv, rk, comment),
                        "Cancel", "Security key not found — plug it in and try again.",
                        auth_factory=factory, status_fn=self.status_fn,
                        cancel_label="Close")
        self.wait_window(dlg)
        key = dlg.result if isinstance(dlg.result, skkey.SKKey) else None
        if key is None:
            return
        if kt == "auto" and key.key_type == skkey.SK_ECDSA and out.endswith("id_ed25519_sk"):
            out = out[:-len("id_ed25519_sk")] + "id_ecdsa_sk"
        try:
            priv, pub = skkey.write_handle(out, key, self.pp.get() or None)
        except Exception as exc:
            messagebox.showerror("SSHDeck", f"Could not save the key: {exc}", parent=self)
            return
        self.result = (priv, pub, key.public_line())
        if self.on_created:
            self.on_created(priv, pub, key.public_line())
        messagebox.showinfo(
            "SSHDeck", f"Created {os.path.basename(priv)} ({key.key_type}).\n\n"
            f"Public key saved as {pub} and shown in the Public key box: add "
            "it to the server's ~/.ssh/authorized_keys"
            + (" with the 'verify-required' option" if uv else "") + ".", parent=self)
        self.destroy()
