r"""Security-key unlock: FIDO2 **hmac-secret** (WebAuthn **PRF**) key slots.

One module, shared verbatim by SecureVault (``svpasskey.py``) and SSHDeck
(``sshdeck/passkey.py``). It knows nothing about either app's file format: it
turns a touch of a registered security key into 32 bytes of real key
material and uses that to wrap/unwrap a secret the app hands it (the app's
existing data key).

Why hmac-secret and not "did the key say yes": a yes/no check is a boolean
the app could be patched to skip; a wrapped key cannot be opened without the
authenticator computing ``HMAC-SHA-256(CredRandom, salt)`` with a secret
that never leaves the chip.

Design
------
* Registration creates a **non-discoverable** credential (nothing is stored
  on the key) with the hmac-secret / PRF extension enabled.
* Every assertion evaluates the PRF over a per-vault random 32-byte input.
  The authenticator sees ``salt = SHA-256("WebAuthn PRF" || 0x00 || input)``
  -- the WebAuthn PRF mapping -- on every backend: python-fido2 2.x does
  that itself for ``prf``; on 1.x (no ``prf`` there) we send the already
  mapped salt through ``hmacGetSecret``. A key registered on Ubuntu 24.04
  therefore unlocks on 26.04 and on Windows, and vice versa.
* ``KEK = HKDF-SHA-256(ikm=prf_output, salt=input,
  info="quickopen-passkey/v1|<purpose>|<credential id>")`` and the app secret
  is sealed with AES-256-GCM under the KEK, AAD bound to purpose + credential
  id. One wrap per registered key and purpose ("unlock", optionally
  "release").
* "Require the key's PIN" is a property of the key ring (``uv``). On CTAP 2.1
  keys it is enforced *cryptographically*: the authenticator keeps separate
  CredRandom values for assertions with and without user verification, so a
  slot made with the PIN cannot be opened by a touch alone. On CTAP 2.0 keys
  it is enforced by this client asking for UV.

Everything stored here (credential ids, inputs, labels, wraps) is
non-secret; the security comes from the key's CredRandom and its PIN
retry counter.

Backends: python-fido2 ``Fido2Client`` over HID (Linux ``/dev/hidraw*``, no
libfido2 needed) for 1.x and 2.x, and ``WindowsClient`` (the Windows WebAuthn
API -- the only route for a non-admin process on Windows 10 1903+) which needs
python-fido2 2.x for hmac-secret/PRF. The import is optional: without fido2
:func:`status` says why and the app keeps its password path.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac as _hmac
import json
import os
import sys
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECTION_VERSION = 1
MAX_KEYS = 2               # primary + backup
INPUT_LEN = 32
_DOMAIN = b"quickopen-passkey/v1"
TIMEOUT_MS = 60_000


# --------------------------------------------------------------------- errors
class PasskeyError(Exception):
    """Base class; ``str()`` is one friendly sentence."""


class Unavailable(PasskeyError):
    """No library / no key / no OS support: use the password instead."""


class Cancelled(PasskeyError):
    """The user cancelled, did not touch in time, or declined the PIN."""


class WrongKey(PasskeyError):
    """The key touched is not registered for this vault, or its output did
    not open the slot (wrong key, or registered with a different PIN mode)."""


class PinError(PasskeyError):
    """The security key's own PIN was wrong, blocked or not set."""


class Unsupported(PasskeyError):
    """The key cannot do hmac-secret (U2F-only keys, some passkey providers)."""


# --------------------------------------------------------------------- utils
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    text = str(text)
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def prf_salt(value: bytes) -> bytes:
    """The WebAuthn PRF -> CTAP hmac-secret salt mapping."""
    return hashlib.sha256(b"WebAuthn PRF\x00" + value).digest()


def _info(purpose: str, cred_id: bytes) -> bytes:
    return _DOMAIN + b"|" + purpose.encode("ascii") + b"|" + cred_id


def derive_kek(prf_output: bytes, prf_input: bytes, purpose: str,
               cred_id: bytes) -> bytes:
    if len(prf_output) != 32:
        raise WrongKey("The security key returned no usable secret.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=prf_input,
                info=_info(purpose, cred_id)).derive(prf_output)


def wrap(prf_output: bytes, prf_input: bytes, purpose: str, cred_id: bytes,
         secret: bytes) -> bytes:
    kek = derive_kek(prf_output, prf_input, purpose, cred_id)
    nonce = os.urandom(12)
    return nonce + AESGCM(kek).encrypt(nonce, secret, _info(purpose, cred_id))


def unwrap(prf_output: bytes, prf_input: bytes, purpose: str, cred_id: bytes,
           blob: bytes) -> bytes:
    kek = derive_kek(prf_output, prf_input, purpose, cred_id)
    try:
        return AESGCM(kek).decrypt(blob[:12], blob[12:], _info(purpose, cred_id))
    except Exception:
        raise WrongKey("That security key did not open this vault "
                       "(wrong key, or it was registered with the PIN "
                       "setting the other way).")


# ------------------------------------------------------------ fido2 detection
def _fido2_api() -> int:
    """0 = python-fido2 missing, 1 = 1.x API, 2 = 2.x API.

    Detected by feature, not ``__version__`` (the 2.0.0 wheel reports
    "1.2.1-dev.0")."""
    try:
        import fido2.client  # noqa: F401
    except Exception:
        return 0
    try:
        from fido2.client import DefaultClientDataCollector  # noqa: F401
        return 2
    except Exception:
        return 1


def library_version() -> str:
    try:
        from importlib.metadata import version
        return version("fido2")
    except Exception:
        try:
            import fido2
            return str(getattr(fido2, "__version__", "?"))
        except Exception:
            return ""


def _is_windows() -> bool:
    return sys.platform == "win32"


def _windows_client_cls():
    try:
        from fido2.client.windows import WindowsClient      # 2.x
        return WindowsClient
    except Exception:
        pass
    try:
        from fido2.client import WindowsClient              # 1.x
        return WindowsClient
    except Exception:
        return None


def _windows_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _hid_devices() -> list:
    try:
        from fido2.hid import CtapHidDevice
        return list(CtapHidDevice.list_devices())
    except Exception:
        return []


def _hidraw_hint() -> str:
    """On Linux, a key nobody may open looks exactly like no key at all."""
    if not sys.platform.startswith("linux"):
        return ""
    try:
        nodes = [os.path.join("/dev", n) for n in os.listdir("/dev")
                 if n.startswith("hidraw")]
    except OSError:
        return ""
    closed = [n for n in nodes if not os.access(n, os.R_OK | os.W_OK)]
    if closed:
        return (" If it is plugged in, this account may not be allowed to "
                "open it (udev 'uaccess' applies to the person logged in at "
                "the screen; remote sessions need the 'plugdev' group or a "
                "udev rule).")
    return ""


def status(require_device: bool = True) -> Tuple[bool, str]:
    """``(usable, reason)`` -- reason is shown greyed out in the UI.

    With ``require_device`` False only the library/OS side is checked (to
    decide whether to *offer* the option at all)."""
    api = _fido2_api()
    if api == 0:
        return False, ("Security keys need the python3-fido2 package, which "
                       "is not installed.")
    if _is_windows():
        cls = _windows_client_cls()
        if cls is not None and cls.is_available() and not _windows_admin():
            if api < 2:
                return False, ("Security keys on Windows need python-fido2 "
                               "2.0 or newer.")
            return True, "Windows Hello / security key"
        if not _windows_admin():
            return False, ("This Windows version has no WebAuthn API "
                           "(needs Windows 10 1903 or newer).")
        # Running elevated: Windows lets admins talk HID directly.
    if not require_device:
        return True, "python-fido2 " + library_version()
    devs = _hid_devices()
    if not devs:
        return False, "No security key detected - plug it in." + _hidraw_hint()
    return True, _device_name(devs[0])


def _device_name(dev) -> str:
    try:
        d = dev.descriptor
        name = getattr(d, "product_name", None) or ""
        return name or "Security key"
    except Exception:
        return "Security key"


# ---------------------------------------------------------------- interaction
class Interaction:
    """Callbacks from the authenticator to the UI. Called on the worker
    thread that runs the ceremony -- the GUI marshals them itself."""

    def request_pin(self) -> Optional[str]:
        return None

    def prompt_touch(self) -> None:
        pass


class Authenticator:
    """The interface the vaults use. Tests swap in a software key."""

    def register(self, rp_id: str, rp_name: str, user_id: bytes,
                 user_name: str, uv: bool,
                 exclude: Sequence[bytes] = ()) -> bytes:
        raise NotImplementedError

    def prf(self, rp_id: str, cred_ids: Sequence[bytes], input1: bytes,
            input2: Optional[bytes] = None, uv: bool = True
            ) -> Tuple[bytes, bytes, Optional[bytes]]:
        """Touch -> ``(credential id used, output1, output2|None)``."""
        raise NotImplementedError

    def cancel(self) -> None:
        pass


def _map_ctap(exc) -> PasskeyError:
    """Translate python-fido2 exceptions (1.x and 2.x) into ours."""
    try:
        from fido2.ctap import CtapError
        from fido2.client import ClientError
    except Exception:                     # pragma: no cover
        return PasskeyError(str(exc))
    cause = exc
    if isinstance(exc, ClientError):
        if type(exc).__name__ == "PinRequiredError":
            return Cancelled("No PIN entered for the security key.")
        if exc.code == ClientError.ERR.DEVICE_INELIGIBLE:
            return WrongKey("That security key is not registered here.")
        if exc.code == ClientError.ERR.TIMEOUT:
            return Cancelled("Timed out waiting for the security key.")
        cause = getattr(exc, "cause", None) or exc
    if isinstance(cause, CtapError):
        code = int(cause.code)
        if code in (0x2E,):
            return WrongKey("That security key is not registered here.")
        if code == 0x19:
            return PasskeyError("That security key is already registered.")
        if code in (0x27, 0x2D, 0x2F, 0x3A):     # denied / keepalive cancel / timeout
            return Cancelled("The security key was not touched (cancelled).")
        if code == 0x31:
            return PinError("Wrong security-key PIN.")
        if code in (0x32, 0x34):
            return PinError("The security key's PIN is blocked - remove and "
                            "re-insert it, or reset the key.")
        if code in (0x35, 0x36):
            return PinError("This security key has no PIN set. Set one (for "
                            "example in Yubico Authenticator) or turn off "
                            "'Require the key's PIN'.")
        if code == 0x2B:
            return Unsupported("The security key does not support this option.")
    if isinstance(exc, OSError):
        return Unavailable("Could not talk to the security key (%s)." % exc)
    return PasskeyError("Security key error: %s" % (exc,))


class Fido2Authenticator(Authenticator):
    """python-fido2 backend: HID on Linux/macOS (and elevated Windows),
    the Windows WebAuthn API otherwise."""

    def __init__(self, interaction: Optional[Interaction] = None, device=None):
        self.api = _fido2_api()
        if self.api == 0:
            raise Unavailable(status()[1])
        self.interaction = interaction or Interaction()
        self._device = device
        if self.api == 1:
            # 1.x warns about a JSON-mapping change we do not depend on;
            # keep its current (bytes) behaviour explicitly and quietly.
            try:
                import fido2.features
                if fido2.features.webauthn_json_mapping._enabled is None:
                    fido2.features.webauthn_json_mapping.enabled = False
            except Exception:
                pass
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    # -- client construction
    def _user_interaction(self):
        from fido2.client import UserInteraction
        outer = self.interaction

        class _UI(UserInteraction):
            def prompt_up(self):
                outer.prompt_touch()

            def request_pin(self, permissions, rd_id):
                return outer.request_pin()

            def request_uv(self, permissions, rd_id):
                return True

        return _UI()

    def _client(self, rp_id: str):
        origin = "https://" + rp_id
        device = self._device
        if device is None and _is_windows() and not _windows_admin():
            cls = _windows_client_cls()
            if cls is None or not cls.is_available():
                raise Unavailable(status()[1])
            if self.api < 2:
                raise Unavailable("Security keys on Windows need "
                                  "python-fido2 2.0 or newer.")
            from fido2.client import DefaultClientDataCollector
            return cls(DefaultClientDataCollector(origin),
                       allow_hmac_secret=True), True
        if device is None:
            devs = _hid_devices()
            if not devs:
                raise Unavailable("No security key detected - plug it in."
                                  + _hidraw_hint())
            device = devs[0]
        if self.api >= 2:
            from fido2.client import Fido2Client, DefaultClientDataCollector
            client = Fido2Client(
                device, client_data_collector=DefaultClientDataCollector(origin),
                user_interaction=self._user_interaction())
        else:
            from fido2.client import Fido2Client
            client = Fido2Client(device, origin,
                                 user_interaction=self._user_interaction())
        try:
            exts = list(client.info.extensions or [])
        except Exception:
            exts = []
        if "hmac-secret" not in exts:
            raise Unsupported("This security key cannot derive secrets "
                              "(no FIDO2 hmac-secret support). A FIDO2 key "
                              "such as a YubiKey 5 is needed.")
        return client, False

    def _hints(self):
        """2.x: steer the Windows dialog to roaming security keys (Windows
        Hello has no hmac-secret). 1.x options have no 'hints' field."""
        return {"hints": ["security-key"]} if self.api >= 2 else {}

    @staticmethod
    def _webauthn():
        from fido2 import webauthn as w
        return w

    def register(self, rp_id, rp_name, user_id, user_name, uv, exclude=()):
        w = self._webauthn()
        self._event.clear()
        client, windows = self._client(rp_id)
        ext = {"prf": {}} if self.api >= 2 else {"hmacCreateSecret": True}
        uvreq = (w.UserVerificationRequirement.REQUIRED if uv
                 else w.UserVerificationRequirement.DISCOURAGED)
        options = w.PublicKeyCredentialCreationOptions(
            rp=w.PublicKeyCredentialRpEntity(name=rp_name, id=rp_id),
            user=w.PublicKeyCredentialUserEntity(
                name=user_name, id=user_id, display_name=user_name),
            challenge=os.urandom(32),
            pub_key_cred_params=[
                w.PublicKeyCredentialParameters(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, alg=-7),
                w.PublicKeyCredentialParameters(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, alg=-8)],
            timeout=TIMEOUT_MS,
            exclude_credentials=[
                w.PublicKeyCredentialDescriptor(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, id=c)
                for c in exclude] or None,
            authenticator_selection=w.AuthenticatorSelectionCriteria(
                resident_key=w.ResidentKeyRequirement.DISCOURAGED,
                require_resident_key=False, user_verification=uvreq),
            attestation=w.AttestationConveyancePreference.NONE,
            extensions=ext, **self._hints())
        try:
            result = client.make_credential(options, event=self._event)
        except PasskeyError:
            raise
        except Exception as exc:
            err = _map_ctap(exc)
            if isinstance(err, WrongKey):     # CREDENTIAL_EXCLUDED on create
                err = PasskeyError("That security key is already registered.")
            raise err
        cred_id, enabled = _registration_result(result)
        if not enabled:
            raise Unsupported("The security key did not enable hmac-secret "
                              "for this credential.")
        return cred_id

    def prf(self, rp_id, cred_ids, input1, input2=None, uv=True):
        w = self._webauthn()
        self._event.clear()
        client, windows = self._client(rp_id)
        if self.api >= 2:
            ev = {"first": input1}
            if input2 is not None:
                ev["second"] = input2
            ext = {"prf": {"eval": ev}}
        else:
            hs = {"salt1": prf_salt(input1)}
            if input2 is not None:
                hs["salt2"] = prf_salt(input2)
            ext = {"hmacGetSecret": hs}
        uvreq = (w.UserVerificationRequirement.REQUIRED if uv
                 else w.UserVerificationRequirement.DISCOURAGED)
        options = w.PublicKeyCredentialRequestOptions(
            challenge=os.urandom(32), timeout=TIMEOUT_MS, rp_id=rp_id,
            allow_credentials=[
                w.PublicKeyCredentialDescriptor(
                    type=w.PublicKeyCredentialType.PUBLIC_KEY, id=c)
                for c in cred_ids],
            user_verification=uvreq, extensions=ext, **self._hints())
        try:
            sel = client.get_assertion(options, event=self._event)
            resp = sel.get_response(0)
        except PasskeyError:
            raise
        except Exception as exc:
            raise _map_ctap(exc)
        cred_id, out1, out2 = _assertion_result(resp)
        if cred_id is None and len(cred_ids) == 1:
            cred_id = cred_ids[0]
        if out1 is None:
            raise Unsupported("The security key (or this Windows version) "
                              "returned no hmac-secret output.")
        return cred_id, out1, out2


def _get(obj, *names):
    for n in names:
        if obj is None:
            return None
        if isinstance(obj, dict):
            obj = obj.get(n)
        else:
            obj = getattr(obj, n, None)
    return obj


def _as_bytes(v):
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, str):
        return b64d(v)
    return bytes(v)


def _ext_results(resp) -> dict:
    for attr in ("client_extension_results", "extension_results"):
        val = getattr(resp, attr, None)
        if val:
            try:
                return dict(val)
            except Exception:
                return val
    return {}


def _registration_result(result):
    """``(credential id, hmac-secret enabled)`` from a 1.x or 2.x result."""
    att = (_get(result, "response", "attestation_object")
           or _get(result, "attestation_object"))
    cred_id = _as_bytes(_get(att, "auth_data", "credential_data",
                             "credential_id"))
    if cred_id is None:
        cred_id = _as_bytes(getattr(result, "raw_id", None))
    ext = _ext_results(result)
    enabled = False
    prf = _get(ext, "prf")
    if prf is not None:
        enabled = bool(_get(prf, "enabled"))
    if ext.get("hmacCreateSecret") if isinstance(ext, dict) else False:
        enabled = True
    if not enabled:                      # fall back to the raw auth data
        try:
            enabled = bool((att.auth_data.extensions or {}).get("hmac-secret"))
        except Exception:
            pass
    return cred_id, enabled


def _assertion_result(resp):
    cred_id = _as_bytes(getattr(resp, "raw_id", None))
    if cred_id is None:
        cred_id = _as_bytes(_get(resp, "credential_id"))
    if cred_id is None:
        cred = getattr(resp, "credential", None)
        cred_id = _as_bytes(_get(cred, "id"))
    ext = _ext_results(resp)
    res = _get(ext, "prf", "results")
    if res is not None:
        return cred_id, _as_bytes(_get(res, "first")), _as_bytes(_get(res, "second"))
    hs = _get(ext, "hmacGetSecret")
    if hs is not None:
        return cred_id, _as_bytes(_get(hs, "output1")), _as_bytes(_get(hs, "output2"))
    return cred_id, None, None


# ------------------------------------------------------------------ key ring
#
# The section an app stores in its (non-secret) header:
#
#   {"v": 1, "rp": "<rp id>", "user": "<b64 random user handle>",
#    "uv": true,                              # key PIN required
#    "prefer": true,                          # offer the key first at unlock
#    "inputs": {"unlock": "<b64 32 B>", ["release": "<b64 32 B>"]},
#    "keys": [{"id": "<b64 credential id>", "label": "Primary",
#              "added": "2026-11-29",
#              "wraps": {"unlock": "<b64>", ["release": "<b64>"]}}],
#    "mac": "<b64 HMAC-SHA-256 under a key derived from the data key>"}
#
# The section travels inside the vault file, so a copied vault unlocks with
# the same key on any machine (fixed RP id, no machine-local state). It is
# readable before unlock (it holds nothing secret) and integrity-protected
# by "mac": after ANY unlock the app recomputes it from the data key, so a
# slot added, removed or edited outside the app is detected.

def new_section(rp_id: str, uv: bool, purposes: Iterable[str] = ("unlock",),
                prefer: bool = True) -> Dict[str, Any]:
    return {"v": SECTION_VERSION, "rp": rp_id, "user": b64e(os.urandom(16)),
            "uv": bool(uv), "prefer": bool(prefer),
            "inputs": {p: b64e(os.urandom(INPUT_LEN)) for p in purposes},
            "keys": []}


def _mac_key(dek: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_DOMAIN + b"|section-mac").derive(dek)


def section_mac(section: Dict[str, Any], dek: bytes) -> str:
    body = {k: v for k, v in section.items() if k != "mac"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return b64e(_hmac.new(_mac_key(dek), canon, hashlib.sha256).digest())


def seal_section(section: Dict[str, Any], dek: bytes) -> Dict[str, Any]:
    out = {k: v for k, v in section.items() if k != "mac"}
    out["mac"] = section_mac(out, dek)
    return out


def section_ok(section: Optional[Dict[str, Any]], dek: bytes) -> bool:
    if not isinstance(section, dict) or not isinstance(section.get("mac"), str):
        return False
    return _hmac.compare_digest(section["mac"], section_mac(section, dek))


def prefers_key(section) -> bool:
    return has_keys(section) and bool(section.get("prefer", True))


def keys(section: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(section, dict) or section.get("v") != SECTION_VERSION:
        return []
    out = section.get("keys")
    return [k for k in out if isinstance(k, dict) and k.get("id")] \
        if isinstance(out, list) else []


def has_keys(section) -> bool:
    return bool(keys(section))


def _cred_ids(section, purpose="unlock") -> List[bytes]:
    return [b64d(k["id"]) for k in keys(section)
            if isinstance(k.get("wraps"), dict) and k["wraps"].get(purpose)]


def register_key(section: Dict[str, Any], auth: Authenticator, label: str,
                 secrets: Dict[str, Optional[bytes]], rp_name: str,
                 user_name: str) -> Dict[str, Any]:
    """Create a credential on the key and add a slot wrapping each secret.

    Two touches: one to create the credential, one to evaluate its PRF
    (hmac-secret output only exists on assertions). Returns a NEW section;
    the caller persists it. ``secrets`` maps purpose -> secret bytes (None =
    no wrap for that purpose on this key)."""
    if len(keys(section)) >= MAX_KEYS:
        raise PasskeyError("Two security keys are already registered "
                           "(primary + backup). Remove one first.")
    rp = section["rp"]
    uv = bool(section.get("uv", True))
    existing = [b64d(k["id"]) for k in keys(section)]
    cred_id = auth.register(rp, rp_name, b64d(section["user"]), user_name, uv,
                            exclude=existing)
    purposes = [p for p, s in secrets.items() if s is not None]
    if not purposes:
        raise PasskeyError("Nothing to protect.")
    inputs = {p: b64d(section["inputs"][p]) for p in purposes}
    first, second = purposes[0], (purposes[1] if len(purposes) > 1 else None)
    used, out1, out2 = auth.prf(rp, [cred_id], inputs[first],
                                inputs[second] if second else None, uv)
    if used is not None and used != cred_id:
        raise WrongKey("A different security key answered.")
    outs = {first: out1}
    if second:
        if out2 is None:
            raise Unsupported("The security key returned only one secret.")
        outs[second] = out2
    wraps = {p: b64e(wrap(outs[p], inputs[p], p, cred_id, secrets[p]))
             for p in purposes}
    new = {k: v for k, v in section.items() if k != "mac"}
    new["keys"] = keys(section) + [{
        "id": b64e(cred_id), "label": (label or "Security key")[:40],
        "added": _dt.date.today().isoformat(), "wraps": wraps}]
    return new


def open_secret(section: Dict[str, Any], auth: Authenticator,
                purpose: str = "unlock") -> Tuple[bytes, bytes]:
    """One touch of any registered key -> ``(credential id, secret)``."""
    ids = _cred_ids(section, purpose)
    if not ids:
        raise Unavailable("No security key is registered for this.")
    prf_input = b64d(section["inputs"][purpose])
    used, out1, _ = auth.prf(section["rp"], ids, prf_input, None,
                             bool(section.get("uv", True)))
    if used is None:
        raise WrongKey("The security key did not say which credential it used.")
    for k in keys(section):
        if b64d(k["id"]) == used:
            blob = (k.get("wraps") or {}).get(purpose)
            if not blob:
                break
            return used, unwrap(out1, prf_input, purpose, used, b64d(blob))
    raise WrongKey("That security key is not registered here.")


def add_wrap(section: Dict[str, Any], cred_id: bytes, purpose: str,
             prf_output: bytes, secret: bytes) -> Dict[str, Any]:
    """Add/replace one wrap on an existing slot (used when a second key gets
    access to a secret only the first key could open)."""
    prf_input = b64d(section["inputs"][purpose])
    new = {k: v for k, v in section.items() if k != "mac"}
    new_keys = []
    for k in keys(section):
        k = dict(k)
        if b64d(k["id"]) == cred_id:
            w = dict(k.get("wraps") or {})
            w[purpose] = b64e(wrap(prf_output, prf_input, purpose, cred_id,
                                   secret))
            k["wraps"] = w
        new_keys.append(k)
    new["keys"] = new_keys
    return new


def remove_key(section: Dict[str, Any], cred_id_b64: str) -> Dict[str, Any]:
    before = keys(section)
    after = [k for k in before if k["id"] != cred_id_b64]
    if len(after) == len(before):
        raise PasskeyError("That security key is not registered.")
    new = {k: v for k, v in section.items() if k != "mac"}
    new["keys"] = after
    return new


# ---------------------------------------------------------------- diagnostics
def error_line(exc) -> str:
    """'<when> <ErrorClass>: message' -- what the GUI shows and what the
    diagnostics report as the last error. Never contains a secret: our
    messages are fixed sentences plus library error codes."""
    when = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return "%s %s: %s" % (when, type(exc).__name__, exc)


def remember_error(path: str, exc) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(error_line(exc) + "\n")
    except Exception:
        pass


def diagnose(last_error_path: Optional[str] = None) -> List[str]:
    """Human-readable report for a failed live test. Touches no vault and
    needs no touch: it only reads the key's public authenticatorGetInfo.
    Safe to paste: no secrets, no credential ids."""
    out = ["Security-key diagnostics",
           "  python      : %s" % sys.version.split()[0],
           "  platform    : %s" % sys.platform]
    api = _fido2_api()
    if api == 0:
        out.append("  python-fido2: MISSING (install python3-fido2)")
        out.append("  verdict: NOT USABLE - the password path still works")
        if last_error_path:
            try:
                with open(last_error_path, encoding="utf-8") as fh:
                    out.append("  last security-key error: %s" % fh.read().strip())
            except OSError:
                pass
        return out
    out.append("  python-fido2: %s (API %d.x)" % (library_version(), api))
    if _is_windows():
        cls = _windows_client_cls()
        try:
            from fido2.client.win_api import WEBAUTHN_API_VERSION as wv   # 2.x
        except Exception:
            try:
                from fido2.win_api import WEBAUTHN_API_VERSION as wv     # 1.x
            except Exception:
                wv = "unknown"
        out.append("  Windows WebAuthn API version: %s" % wv)
        out.append("  WindowsClient available: %s; elevated: %s" % (
            bool(cls and cls.is_available()), _windows_admin()))
        if api < 2:
            out.append("  -> hmac-secret through Windows needs python-fido2 >= 2.0")
    if sys.platform.startswith("linux"):
        try:
            nodes = sorted(n for n in os.listdir("/dev") if n.startswith("hidraw"))
        except OSError:
            nodes = []
        for n in nodes:
            p = os.path.join("/dev", n)
            ok = os.access(p, os.R_OK | os.W_OK)
            out.append("  /dev/%s: %s" % (n, "read/write OK" if ok else
                                           "NO ACCESS for this user"))
        if not nodes:
            out.append("  no /dev/hidraw* nodes at all")
    devs = _hid_devices()
    out.append("  FIDO HID devices seen: %d" % len(devs))
    for d in devs:
        out.append("   - %s" % _device_name(d))
        try:
            from fido2.ctap2 import Ctap2
            info = Ctap2(d).get_info()
            out.append("     versions  : %s" % ", ".join(info.versions))
            out.append("     extensions: %s" % ", ".join(info.extensions or []))
            out.append("     hmac-secret: %s" % ("YES" if "hmac-secret" in
                                                 (info.extensions or []) else "NO"))
            opts = dict(info.options or {})
            out.append("     PIN set   : %s" % opts.get("clientPin"))
            out.append("     options   : %s" % opts)
            if opts.get("clientPin"):
                try:
                    from fido2.ctap2.pin import ClientPin
                    out.append("     PIN retries left: %s" %
                               (ClientPin(Ctap2(d)).get_pin_retries()[0],))
                except Exception as exc:
                    out.append("     PIN retries: unknown (%s)" % exc)
        except Exception as exc:
            out.append("     getInfo failed: %s" % exc)
    ok, why = status()
    out.append("  verdict: %s - %s" % ("USABLE" if ok else "NOT USABLE", why))
    if last_error_path:
        try:
            with open(last_error_path, encoding="utf-8") as fh:
                last = fh.read().strip()
        except OSError:
            last = "(none recorded)"
        out.append("  last security-key error: %s" % last)
    return out
