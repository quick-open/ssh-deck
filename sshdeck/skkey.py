r"""OpenSSH FIDO2 security-key SSH keys, signed by the token itself.

Supports the two OpenSSH "sk" key types::

    sk-ssh-ed25519@openssh.com
    sk-ecdsa-sha2-nistp256@openssh.com

paramiko has no support for them, so this module provides:

* the **key handle file** format (``id_ed25519_sk`` / ``id_ecdsa_sk``):
  ``openssh-key-v1`` container, unencrypted or ``aes256-ctr`` + ``bcrypt``
  (what ``ssh-keygen`` writes). It holds the public key, the application
  ("ssh:"), flags, and the credential id. The private key never leaves the
  token. Files written here are what ``ssh-keygen -t ed25519-sk`` writes, so
  OpenSSH can use them too.
* :class:`SKKey` -- a ``paramiko.PKey`` whose ``sign_ssh_data`` performs a
  CTAP2 ``authenticatorGetAssertion`` with ``rpId = application`` and
  ``clientDataHash = SHA-256(data)``, then serialises the signature the way
  sshd verifies it (PROTOCOL.u2f: signature, flags byte, counter).
* :func:`generate` -- ``authenticatorMakeCredential`` for a new key (EdDSA,
  falling back to ES256 when the token lacks Ed25519), with the
  verify-required / resident options and the application string.

Why raw CTAP2 and not the WebAuthn client: OpenSSH's application "ssh:" is
not a valid WebAuthn RP id, and sshd expects the clientDataHash to be the
SHA-256 of the SSH data itself, not of a WebAuthn clientDataJSON. python-fido2's
``Ctap2`` class talks CTAP directly (1.x and 2.x). An ssh-agent holding the
key is the other route; paramiko's agent client only forwards a sign
request, so it works with any agent that can sign sk keys (OpenSSH >= 8.2's
ssh-agent with ssh-sk-helper). SSHDeck's "agent" auth mode already uses
that, untouched. The direct path is the primary one because it needs no
agent, works on Quick OS without OpenSSH's sk middleware, and lets SSHDeck
show its own PIN and touch prompts.

Windows: raw HID needs admin since Windows 10 1903. Without it the request
goes through the Windows WebAuthn API (python-fido2 2.x ``WindowsClient``).
The SSH data is handed over as the "client data" bytes, which Windows hashes
with SHA-256, so the clientDataHash is the same and the rpId "ssh:" passes
through. That is how Win32-OpenSSH does it. This path is untested on real
hardware.
"""

from __future__ import annotations

import hashlib
import os
import struct
import threading
from typing import Optional, Tuple

from . import fileperm, passkey

SK_ED25519 = "sk-ssh-ed25519@openssh.com"
SK_ECDSA = "sk-ecdsa-sha2-nistp256@openssh.com"
SK_TYPES = (SK_ED25519, SK_ECDSA)
FLAG_UP = 0x01          # user presence (touch) required
FLAG_UV = 0x04          # user verification (PIN) required - "verify-required"
FLAG_RESIDENT = 0x20    # discoverable credential on the token
AUTH_MAGIC = b"openssh-key-v1\x00"
DEFAULT_APPLICATION = "ssh:"


class SKError(Exception):
    """Base error; ``str()`` is one friendly sentence."""


class SKPassphraseRequired(SKError):
    pass


# ----------------------------------------------------------------- SSH wire
def _string(b) -> bytes:
    if isinstance(b, str):
        b = b.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def _mpint(n: int) -> bytes:
    if n == 0:
        return _string(b"")
    raw = n.to_bytes((n.bit_length() + 8) // 8, "big")   # keeps a leading 0 if needed
    return _string(raw)


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n):
        if self.i + n > len(self.d):
            raise SKError("The key file is truncated or damaged.")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def byte(self):
        return self.take(1)[0]

    def string(self):
        return self.take(self.u32())

    def text(self):
        return self.string().decode("utf-8", "replace")


# ------------------------------------------------------------ public blobs
def public_blob(key_type: str, pub: bytes, application: str) -> bytes:
    if key_type == SK_ED25519:
        return _string(SK_ED25519) + _string(pub) + _string(application)
    return _string(SK_ECDSA) + _string("nistp256") + _string(pub) + _string(application)


def parse_public_blob(blob: bytes):
    r = _Reader(blob)
    kt = r.text()
    if kt == SK_ED25519:
        pub = r.string()
    elif kt == SK_ECDSA:
        if r.text() != "nistp256":
            raise SKError("Unsupported curve in the key.")
        pub = r.string()
    else:
        raise SKError(f"Not a security-key SSH key ({kt}).")
    return kt, pub, r.text()


# --------------------------------------------------------- handle files
def _decrypt_private(cipher, kdf, kdfopts, blob, passphrase):
    if cipher == "none":
        return blob
    if not passphrase:
        raise SKPassphraseRequired("The key file is protected by a passphrase.")
    if kdf != "bcrypt" or cipher not in ("aes256-ctr", "aes256-cbc"):
        raise SKError(f"Unsupported key-file encryption ({cipher}/{kdf}).")
    try:
        import bcrypt
    except Exception:
        raise SKError("Reading a passphrase-protected key needs python3-bcrypt.")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    o = _Reader(kdfopts)
    salt, rounds = o.string(), o.u32()
    km = bcrypt.kdf(passphrase.encode("utf-8"), salt, 32 + 16, rounds,
                    ignore_few_rounds=True)
    mode = modes.CTR(km[32:]) if cipher == "aes256-ctr" else modes.CBC(km[32:])
    dec = Cipher(algorithms.AES(km[:32]), mode).decryptor()
    return dec.update(blob) + dec.finalize()


def read_handle(data: bytes, passphrase: Optional[str] = None) -> dict:
    """Parse an OpenSSH private-key file holding an sk key."""
    text = data.decode("ascii", "replace")
    if "BEGIN OPENSSH PRIVATE KEY" not in text:
        raise SKError("Not an OpenSSH private-key file.")
    import base64
    b64 = "".join(l for l in text.splitlines() if l and "-----" not in l)
    raw = base64.b64decode(b64)
    if not raw.startswith(AUTH_MAGIC):
        raise SKError("Not an OpenSSH private-key file.")
    r = _Reader(raw[len(AUTH_MAGIC):])
    cipher, kdf, kdfopts = r.text(), r.text(), r.string()
    if r.u32() != 1:
        raise SKError("Key files with several keys are not supported.")
    pubblob = r.string()
    kt, pub, app = parse_public_blob(pubblob)
    priv = _decrypt_private(cipher, kdf, kdfopts, r.string(), passphrase)
    p = _Reader(priv)
    if p.u32() != p.u32():
        if cipher != "none":
            raise SKPassphraseRequired("That passphrase did not unlock the key file.")
        raise SKError("The key file is damaged (check bytes differ).")
    if p.text() != kt:
        raise SKError("The key file is damaged (type mismatch).")
    if kt == SK_ECDSA:
        p.text()
    if p.string() != pub or p.text() != app:
        raise SKError("The key file is damaged (public key mismatch).")
    flags = p.byte()
    handle = p.string()
    p.string()                      # reserved
    comment = p.text()
    return {"type": kt, "pub": pub, "application": app, "flags": flags,
            "handle": handle, "comment": comment}


def is_sk_file(path: str) -> bool:
    """Cheap check: an OpenSSH key file whose public key is an sk type."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(64 * 1024)
        text = data.decode("ascii", "replace")
        if "BEGIN OPENSSH PRIVATE KEY" not in text:
            return False
        import base64
        raw = base64.b64decode("".join(l for l in text.splitlines()
                                       if l and "-----" not in l))
        r = _Reader(raw[len(AUTH_MAGIC):])
        r.text(); r.text(); r.string(); r.u32()
        return _Reader(r.string()).text() in SK_TYPES
    except Exception:
        return False


def write_handle(path: str, key: "SKKey", passphrase: Optional[str] = None,
                 rounds: int = 16) -> Tuple[str, str]:
    """Write ``path`` (0600) and ``path.pub`` like ``ssh-keygen`` does."""
    import base64
    check = os.urandom(4)
    priv = check + check + _string(key.key_type)
    if key.key_type == SK_ECDSA:
        priv += _string("nistp256")
    priv += (_string(key.pub) + _string(key.application) + bytes([key.flags])
             + _string(key.handle) + _string(b"") + _string(key.comment or ""))
    if passphrase:
        try:
            import bcrypt
        except Exception:
            raise SKError("Protecting the key file needs python3-bcrypt.")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        salt = os.urandom(16)
        kdfopts = _string(salt) + struct.pack(">I", rounds)
        km = bcrypt.kdf(passphrase.encode("utf-8"), salt, 48, rounds,
                        ignore_few_rounds=True)   # ssh-keygen default: 16
        block = 16
        cipher, kdf = "aes256-ctr", "bcrypt"
    else:
        kdfopts, block, cipher, kdf = b"", 8, "none", "none"
    pad = 1
    while len(priv) % block:
        priv += bytes([pad]); pad += 1
    if passphrase:
        enc = Cipher(algorithms.AES(km[:32]), modes.CTR(km[32:])).encryptor()
        priv = enc.update(priv) + enc.finalize()
    body = (AUTH_MAGIC + _string(cipher) + _string(kdf) + _string(kdfopts)
            + struct.pack(">I", 1) + _string(key.asbytes()) + _string(priv))
    b64 = base64.b64encode(body).decode("ascii")
    pem = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
           + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
           + "\n-----END OPENSSH PRIVATE KEY-----\n")
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(pem)
    # Windows: the mode above means nothing; OpenSSH refuses an inherited ACL
    fileperm.restrict_to_owner(path)
    with open(path + ".pub", "w") as fh:
        fh.write(key.public_line() + "\n")
    return path, path + ".pub"


# ------------------------------------------------------------ the token
def _ka(interaction):
    def on_keepalive(status):
        try:
            from fido2.hid import STATUS
            if status == STATUS.UPNEEDED:
                interaction.prompt_touch()
        except Exception:
            pass
    return on_keepalive


class SkToken:
    """Raw CTAP2 access to the first security key (any RP id)."""

    def __init__(self, interaction: Optional[passkey.Interaction] = None,
                 device=None):
        if passkey._fido2_api() == 0:
            raise passkey.Unavailable(passkey.status()[1])
        self.interaction = interaction or passkey.Interaction()
        self._device = device
        self._event = threading.Event()

    def cancel(self):
        self._event.set()

    def _ctap(self):
        dev = self._device
        if dev is None:
            devs = passkey._hid_devices()
            if not devs:
                raise passkey.Unavailable("No security key detected - plug it in."
                                          + passkey._hidraw_hint())
            dev = devs[0]
        from fido2.ctap2 import Ctap2
        try:
            return Ctap2(dev)
        except Exception as exc:
            raise passkey._map_ctap(exc)

    def _pin_param(self, ctap, rp_id, cdh, permission):
        """(pin_uv_param, protocol) after asking for the token's PIN."""
        from fido2.ctap2.pin import ClientPin
        cp = ClientPin(ctap)
        try:
            retries = cp.get_pin_retries()[0]
        except Exception:
            retries = None
        self.interaction.pin_retries = retries
        if retries == 0:
            raise passkey.PinError("The security key's PIN is blocked - reset the key.")
        pin = self.interaction.request_pin()
        if not pin:
            raise passkey.Cancelled("No PIN entered for the security key.")
        try:
            perm = getattr(ClientPin.PERMISSION, permission)
            token = cp.get_pin_token(pin, perm, rp_id)
        except Exception as exc:
            raise passkey._map_ctap(exc)
        return cp.protocol.authenticate(token, cdh), cp.protocol.VERSION

    def make(self, application, algs, resident, verify, user_id, user_name):
        self._event.clear()
        ctap = self._ctap()
        opts = dict(ctap.info.options or {})
        cdh = hashlib.sha256(os.urandom(32)).digest()
        param = proto = None
        if opts.get("clientPin"):
            param, proto = self._pin_param(ctap, application, cdh, "MAKE_CREDENTIAL")
        elif verify and not opts.get("uv"):
            raise passkey.PinError("This security key has no PIN set, so it "
                                   "cannot require verification. Set a PIN first.")
        last = None
        for alg in algs:
            try:
                att = ctap.make_credential(
                    cdh, {"id": application, "name": application},
                    {"id": user_id, "name": user_name, "displayName": user_name},
                    [{"type": "public-key", "alg": alg}],
                    options={"rk": bool(resident)} if resident else None,
                    pin_uv_param=param, pin_uv_protocol=proto,
                    event=self._event, on_keepalive=_ka(self.interaction))
                cd = att.auth_data.credential_data
                return alg, bytes(cd.credential_id), dict(cd.public_key)
            except Exception as exc:
                code = getattr(exc, "code", None)
                if code == 0x26:            # UNSUPPORTED_ALGORITHM -> next
                    last = exc
                    continue
                raise passkey._map_ctap(exc)
        raise passkey.Unsupported("The security key supports neither Ed25519 nor "
                                  "ECDSA P-256 credentials." if last else
                                  "No usable algorithm.")

    def sign(self, application, handle, data, flags):
        self._event.clear()
        ctap = self._ctap()
        cdh = hashlib.sha256(data).digest()
        param = proto = None
        if flags & FLAG_UV:
            if not dict(ctap.info.options or {}).get("clientPin"):
                raise passkey.PinError("This SSH key requires the security key's PIN, "
                                       "but no PIN is set on the key.")
            param, proto = self._pin_param(ctap, application, cdh, "GET_ASSERTION")
        try:
            resp = ctap.get_assertion(
                application, cdh, [{"type": "public-key", "id": handle}],
                options={"up": bool(flags & FLAG_UP)},
                pin_uv_param=param, pin_uv_protocol=proto,
                event=self._event, on_keepalive=_ka(self.interaction))
        except Exception as exc:
            err = passkey._map_ctap(exc)
            if isinstance(err, passkey.WrongKey):
                err = passkey.WrongKey("This SSH key's credential is not on the "
                                       "security key that is plugged in.")
            raise err
        ad = resp.auth_data
        return bytes(ad), int(ad.flags), int(ad.counter), bytes(resp.signature)


class _RawClientData(bytes):
    """Windows hashes whatever bytes it gets as client data."""


def windows_token(interaction=None):
    """WebAuthn-API stand-in for :class:`SkToken` (Windows, non-admin)."""
    from fido2.client import ClientDataCollector
    from fido2.client.windows import WindowsClient
    from fido2 import webauthn as w

    class _Collector(ClientDataCollector):
        def __init__(self):
            self.data = b""

        def collect_client_data(self, options):
            rp = getattr(options, "rp_id", None) or options.rp.id
            return _RawClientData(self.data), rp

    class _WinToken:
        def __init__(self):
            self.col = _Collector()
            self.client = WindowsClient(self.col)
            self.interaction = interaction or passkey.Interaction()
            self._event = threading.Event()

        def cancel(self):
            self._event.set()

        def make(self, application, algs, resident, verify, user_id, user_name):
            self.col.data = os.urandom(32)
            opts = w.PublicKeyCredentialCreationOptions(
                rp=w.PublicKeyCredentialRpEntity(name=application, id=application),
                user=w.PublicKeyCredentialUserEntity(name=user_name, id=user_id,
                                                     display_name=user_name),
                challenge=os.urandom(32),
                pub_key_cred_params=[w.PublicKeyCredentialParameters(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, alg=a) for a in algs],
                authenticator_selection=w.AuthenticatorSelectionCriteria(
                    resident_key=(w.ResidentKeyRequirement.REQUIRED if resident
                                  else w.ResidentKeyRequirement.DISCOURAGED),
                    user_verification=(w.UserVerificationRequirement.REQUIRED if verify
                                       else w.UserVerificationRequirement.DISCOURAGED)),
                attestation=w.AttestationConveyancePreference.NONE,
                hints=["security-key"])
            try:
                res = self.client.make_credential(opts, event=self._event)
            except Exception as exc:
                raise passkey._map_ctap(exc)
            cd = res.response.attestation_object.auth_data.credential_data
            return cd.public_key[3], bytes(cd.credential_id), dict(cd.public_key)

        def sign(self, application, handle, data, flags):
            self.col.data = data
            opts = w.PublicKeyCredentialRequestOptions(
                challenge=os.urandom(32), rp_id=application,
                allow_credentials=[w.PublicKeyCredentialDescriptor(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, id=handle)],
                user_verification=(w.UserVerificationRequirement.REQUIRED
                                   if flags & FLAG_UV else
                                   w.UserVerificationRequirement.DISCOURAGED),
                hints=["security-key"])
            try:
                a = self.client.get_assertion(opts, event=self._event).get_assertions()[0]
            except Exception as exc:
                raise passkey._map_ctap(exc)
            ad = a.auth_data
            return bytes(ad), int(ad.flags), int(ad.counter), bytes(a.signature)

    return _WinToken()


def default_token(interaction=None):
    """HID where allowed, the Windows WebAuthn API on non-admin Windows."""
    if passkey._is_windows() and not passkey._windows_admin():
        if passkey._fido2_api() < 2:
            raise passkey.Unavailable("Security-key SSH keys on Windows need "
                                      "python-fido2 2.0 or newer.")
        return windows_token(interaction)
    return SkToken(interaction)


# ------------------------------------------------------------ paramiko key
def _pkey_base():
    try:
        import paramiko
        return paramiko.PKey
    except Exception:            # pragma: no cover - paramiko is a hard dep
        return object


class SKKey(_pkey_base()):
    """A security-key SSH key for paramiko. ``token_factory(interaction)``
    returns the object that talks to the token (tests pass a soft one)."""

    def __init__(self, key_type, pub, application, flags, handle, comment="",
                 token_factory=None):
        self.key_type = key_type
        self.pub = bytes(pub)
        self.application = application
        self.flags = int(flags)
        self.handle = bytes(handle)
        self.comment = comment
        self.public_blob = None                  # paramiko: not a certificate
        self.token_factory = token_factory or default_token
        self.interaction = passkey.Interaction()
        self.last_token = None

    # ---- paramiko.PKey surface
    def get_name(self):
        return self.key_type

    @property
    def algorithm_name(self):
        return "ED25519-SK" if self.key_type == SK_ED25519 else "ECDSA-SK"

    def get_bits(self):
        return 256

    def can_sign(self):
        return True

    def asbytes(self):
        return public_blob(self.key_type, self.pub, self.application)

    def __bytes__(self):
        return self.asbytes()

    def __str__(self):                     # paramiko 2.x uses str() in places
        return self.asbytes().decode("latin-1")

    def __eq__(self, other):
        return isinstance(other, SKKey) and other.asbytes() == self.asbytes()

    def __hash__(self):
        return hash(self.asbytes())

    def get_base64(self):
        import base64
        return base64.b64encode(self.asbytes()).decode("ascii")

    def public_line(self):
        line = f"{self.key_type} {self.get_base64()}"
        return line + (f" {self.comment}" if self.comment else "")

    def sign_ssh_data(self, data, algorithm=None):
        try:
            token = self.token_factory(self.interaction)
            self.last_token = token
            auth_data, flags, counter, sig = token.sign(
                self.application, self.handle, bytes(data), self.flags)
        finally:
            done = getattr(self.interaction, "finished", None)
            if done is not None:
                try:
                    done()
                except Exception:
                    pass
        if (self.flags & FLAG_UP) and not (flags & 0x01):
            raise passkey.Cancelled("The security key did not confirm a touch.")
        self._verify(auth_data, bytes(data), sig)
        if self.key_type == SK_ECDSA:
            from cryptography.hazmat.primitives.asymmetric.utils import (
                decode_dss_signature)
            r, s = decode_dss_signature(sig)
            inner = _mpint(r) + _mpint(s)
        else:
            inner = sig
        blob = (_string(self.key_type) + _string(inner) + bytes([flags & 0xFF])
                + struct.pack(">I", counter & 0xFFFFFFFF))
        try:
            import paramiko
            return paramiko.Message(blob)
        except Exception:
            return blob

    def _verify(self, auth_data, data, sig):
        """Check the token's answer before sending it: a wrong token or a
        tampered handle fails here with a clear message instead of a bare
        'authentication failed' from the server."""
        from cryptography.exceptions import InvalidSignature
        msg = auth_data[:37] + hashlib.sha256(data).digest()
        if auth_data[:32] != hashlib.sha256(self.application.encode()).digest():
            raise passkey.WrongKey("The security key answered for another application.")
        try:
            if self.key_type == SK_ED25519:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                    Ed25519PublicKey)
                Ed25519PublicKey.from_public_bytes(self.pub).verify(sig, msg)
            else:
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import ec
                ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256R1(), self.pub).verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise passkey.WrongKey("The security key's signature does not match this "
                                   "SSH key (a different token?).")

    def verify_ssh_sig(self, data, msg):     # not used client-side
        return False

    # ---- construction
    @classmethod
    def from_file(cls, path, passphrase=None, token_factory=None):
        with open(path, "rb") as fh:
            f = read_handle(fh.read(), passphrase)
        return cls(f["type"], f["pub"], f["application"], f["flags"], f["handle"],
                   f["comment"], token_factory=token_factory)


def generate(token, application=DEFAULT_APPLICATION, key_type="auto",
             verify_required=False, resident=False, comment="",
             user: Optional[str] = None, token_factory=None) -> SKKey:
    """Create a new sk key on the token (one touch, plus PIN when set).

    ``key_type``: "ed25519", "ecdsa" or "auto" (Ed25519, ES256 fallback)."""
    if not application.startswith("ssh:"):
        raise SKError('The application string must start with "ssh:".')
    algs = {"ed25519": [-8], "ecdsa": [-7], "auto": [-8, -7]}[key_type]
    user_id = (user or "openssh").encode("utf-8")[:64] if resident else bytes(32)
    alg, cred_id, cose = token.make(application, algs, resident, verify_required,
                                    user_id, user or "openssh")
    if alg == -8:
        kt, pub = SK_ED25519, bytes(cose[-2])
    else:
        kt = SK_ECDSA
        pub = b"\x04" + bytes(cose[-2]).rjust(32, b"\0") + bytes(cose[-3]).rjust(32, b"\0")
    flags = FLAG_UP | (FLAG_UV if verify_required else 0) | (FLAG_RESIDENT if resident else 0)
    return SKKey(kt, pub, application, flags, cred_id, comment,
                 token_factory=token_factory)
