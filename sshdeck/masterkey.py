r"""The master password: one passphrase that protects the whole profile.

Session profiles live in ``sessions.json`` in the clear until a master
password is set. Once it is, they move into ``sessions.vault`` -- a single
encrypted envelope (see :mod:`sshdeck.vault`) -- and the plaintext file is
removed. Nothing else in the app changes: :mod:`sshdeck.sessions` reads and
writes through here either way.

**There is no recovery.** The passphrase is never stored, so a forgotten one
means the vault cannot be opened by anybody, including us. That is the
property that makes it worth having, and the reason the setup screen says so
before accepting one. A *hint* can be saved to soften it: it sits outside the
ciphertext so someone locked out can still read it, which also means it must
not paraphrase the passphrase itself.

The decrypted contents are held in memory for the life of the app and dropped
on :func:`lock`.

**Security keys** (FIDO2 hmac-secret, see :mod:`sshdeck.passkey`): once a key
is registered the vault becomes format 2 -- a random data key wrapped by the
passphrase *and* by each registered key -- so one touch (+ the key's PIN)
opens the profile, with the passphrase always working as the fallback. The
same keys can guard stored SSH passwords / key passphrases: those are sealed
to a release public key whose private half is only reachable through a key
touch, so each connect that uses one needs the key again. Everything (slots,
settings) lives in ``sessions.vault`` itself; copying that one file to
another machine carries it.
"""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Optional

from . import vault
from .errors import SSHDeckError
from .guiconfig import config_dir

VAULT_NAME = "sessions.vault"
PLAIN_NAME = "sessions.json"

_lock = threading.RLock()
_passphrase: Optional[str] = None      # held only while unlocked (format 1)
_cache: Optional[List[Any]] = None
_ring = None                           # vault.Keyring while unlocked (format 2)
_secrets: Dict[str, Dict[str, str]] = {}   # sealed per-session secrets (format 2)
_how: Optional[str] = None             # "passphrase" | "key"

PASSKEY_RP = "sshdeck.quickopen.ai"     # fixed WebAuthn RP id (any machine/OS)


class Locked(SSHDeckError):
    """Raised when the vault exists but has not been unlocked this run."""


def vault_path(path: Optional[str] = None) -> str:
    return path or os.path.join(config_dir(), VAULT_NAME)


def plain_path(path: Optional[str] = None) -> str:
    return path or os.path.join(config_dir(), PLAIN_NAME)


def is_configured(path: Optional[str] = None) -> bool:
    """True when a master password protects this profile."""
    return os.path.exists(vault_path(path))


def is_unlocked() -> bool:
    with _lock:
        return _passphrase is not None or _ring is not None


def hint(path: Optional[str] = None) -> str:
    """The saved reminder, readable without unlocking."""
    return vault.read_hint(vault_path(path))


def _split(data):
    """Payload -> (sessions, secrets). Format 1 is a bare list."""
    if isinstance(data, dict):
        sess = data.get("sessions")
        sec = data.get("secrets")
        return (sess if isinstance(sess, list) else None,
                sec if isinstance(sec, dict) else {})
    return (data if isinstance(data, list) else None), {}


def unlock(passphrase: str, path: Optional[str] = None) -> List[Any]:
    """Open the vault and hold it for this run. Raises on a wrong passphrase."""
    envelope = vault.read_envelope(vault_path(path))
    data, ring = vault.open_any(envelope, passphrase)
    items, secrets = _split(data)
    if items is None:
        raise vault.VaultError("The vault opened but its contents are damaged.")
    with _lock:
        global _passphrase, _cache, _ring, _secrets, _how
        _passphrase = passphrase if ring is None else None
        _ring = ring
        _secrets = secrets
        _cache = items
        _how = "passphrase"
    return items


def lock() -> None:
    """Drop the decrypted contents, the passphrase and the data key."""
    with _lock:
        global _passphrase, _cache, _ring, _secrets, _how
        _passphrase = None
        _cache = None
        _ring = None
        _secrets = {}
        _how = None


def read(path: Optional[str] = None) -> List[Any]:
    """The session list from the vault. Requires an unlock first."""
    with _lock:
        if not is_unlocked():
            raise Locked("The profile is locked — enter the master password.")
        return list(_cache or [])


def _payload(items):
    names = {d.get("name") for d in items if isinstance(d, dict)}
    kept = {n: v for n, v in _secrets.items() if n in names and v}
    return {"sessions": list(items), "secrets": kept}


def write(items: List[Any], path: Optional[str] = None) -> None:
    """Re-seal the session list under the current passphrase / data key."""
    with _lock:
        global _cache, _secrets
        if _ring is not None:
            payload = _payload(items)
            vault.write_envelope(vault_path(path), vault.seal_v2(payload, _ring))
            _secrets = payload["secrets"]
            _cache = list(items)
            return
        if _passphrase is None:
            raise Locked("The profile is locked — enter the master password.")
        vault.write_vault(vault_path(path), items, _passphrase,
                          hint(path))
        _cache = list(items)


def enable(passphrase: str, items: List[Any], hint_text: str = "",
           path: Optional[str] = None) -> None:
    """Turn on the master password, moving *items* into the vault.

    The plaintext file is removed only after the vault has been written and
    read back successfully -- a failure part way through must not leave the
    user with neither copy.
    """
    if not passphrase:
        raise vault.VaultError("Choose a master password.")
    target = vault_path(path)
    vault.write_vault(target, items, passphrase, hint_text)
    check = vault.read_vault(target, passphrase)      # prove it opens
    if check != items:
        raise vault.VaultError("The vault did not read back correctly.")
    with _lock:
        global _passphrase, _cache
        _passphrase = passphrase
        _cache = list(items)
    plain = plain_path(path)
    if os.path.exists(plain):
        try:
            os.replace(plain, plain + ".pre-vault")
        except OSError:
            pass          # keeping the old copy is better than failing here


def disable(passphrase: str, path: Optional[str] = None) -> List[Any]:
    """Turn the master password off, returning the sessions to plaintext.
    Registered security keys and stored secrets go with the vault file."""
    items, _sec = _split(vault.read_vault(vault_path(path), passphrase))
    lock()
    try:
        os.unlink(vault_path(path))
    except OSError as exc:
        raise vault.VaultError(f"Could not remove the vault: {exc}.")
    return items if isinstance(items, list) else []


def change(old: str, new: str, hint_text: Optional[str] = None,
           path: Optional[str] = None) -> None:
    """Change the master password, keeping the hint unless a new one is given."""
    vault.change_passphrase(vault_path(path), old, new, hint_text)
    with _lock:
        global _passphrase, _ring
        if _passphrase is not None:
            _passphrase = new
        if _ring is not None:              # pick up the new salt / wrap
            data, _ring = vault.open_any(vault.read_envelope(vault_path(path)), new)


# --------------------------------------------------------------------------- #
# Security keys
# --------------------------------------------------------------------------- #
def _pk():
    from . import passkey
    return passkey


def passkey_section(path: Optional[str] = None):
    return vault.passkey_section(vault_path(path))


def passkeys(path: Optional[str] = None) -> List[Dict[str, Any]]:
    return _pk().keys(passkey_section(path))


def prefers_key(path: Optional[str] = None) -> bool:
    return _pk().prefers_key(passkey_section(path))


def unlocked_with() -> Optional[str]:
    return _how


def passkeys_intact() -> bool:
    """After an unlock: False when the stored key list fails its MAC."""
    with _lock:
        if _ring is None or not _ring.passkeys:
            return True
        return _pk().section_ok(_ring.passkeys, _ring.dek)


def unlock_with_passkey(auth, path: Optional[str] = None) -> List[Any]:
    """One touch of a registered key (+ its PIN) opens the profile."""
    pk = _pk()
    envelope = vault.read_envelope(vault_path(path))
    sec = envelope.get("passkeys") if envelope.get("version") == vault.VERSION_KEYS else None
    if not pk.has_keys(sec):
        raise vault.VaultError("No security key is registered for this profile.")
    _cid, dek = pk.open_secret(sec, auth, "unlock")
    if not pk.section_ok(sec, dek):
        raise vault.VaultError(
            "The security-key list in this vault was changed outside SSHDeck. "
            "Unlock with the master password, then register your keys again.")
    data = vault.open_v2_with_dek(envelope, dek)
    items, secrets = _split(data)
    if items is None:
        raise vault.VaultError("The vault opened but its contents are damaged.")
    with _lock:
        global _passphrase, _cache, _ring, _secrets, _how
        _passphrase = None
        _ring = vault._ring_from(envelope, dek)
        _secrets = secrets
        _cache = items
        _how = "key"
    return items


def _verify_passphrase(passphrase: str, path: Optional[str]):
    """Full fallback factor, re-checked before any key change."""
    envelope = vault.read_envelope(vault_path(path))
    data, ring = vault.open_any(envelope, passphrase)
    return envelope, data, ring


def add_passkey(passphrase: str, auth, label: str = "Primary",
                require_pin: bool = True, prefer: bool = True,
                existing_auth=None, release_key: Optional[bytes] = None,
                path: Optional[str] = None) -> Dict[str, Any]:
    """Register a security key (needs the master passphrase).

    The first key converts the vault to format 2 and creates the release key
    pair for stored secrets. A second key can unlock straight away; for it to
    release stored secrets too, ``existing_auth`` (a touch of an already
    registered key) or ``release_key`` (obtained from such a touch) hands
    over the release key -- without it the new key
    opens the profile but stored secrets still need the first key or typing.
    """
    pk = _pk()
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    envelope, data, ring = _verify_passphrase(passphrase, path)
    items, secrets = _split(data)
    if items is None:
        raise vault.VaultError("The vault opened but its contents are damaged.")
    release_priv = None
    if ring is None or not pk.has_keys(ring.passkeys):
        if ring is None:
            ring = vault.new_keyring(passphrase, vault.read_hint(vault_path(path)))
        sec = pk.new_section(PASSKEY_RP, require_pin, ("unlock", "release"), prefer)
        priv = X25519PrivateKey.generate()
        release_priv = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw,
                                          ser.NoEncryption())
        sec["release_pub"] = pk.b64e(priv.public_key().public_bytes(
            ser.Encoding.Raw, ser.PublicFormat.Raw))
        secrets = {}                     # nothing could release older ones
    else:
        sec = ring.passkeys
        if not pk.section_ok(sec, ring.dek):
            raise vault.VaultError("The stored security-key list fails its "
                                   "integrity check - remove the keys first.")
        if release_key is not None:            # already released by the GUI
            release_priv = bytes(release_key)
        elif existing_auth is not None:
            _cid, release_priv = pk.open_secret(sec, existing_auth, "release")
    sec = pk.register_key(sec, auth, label, {"unlock": ring.dek,
                                             "release": release_priv},
                          "SSHDeck", "SSHDeck profile")
    ring.passkeys = pk.seal_section(sec, ring.dek)
    payload = {"sessions": items, "secrets": secrets}
    vault.write_envelope(vault_path(path), vault.seal_v2(payload, ring))
    with _lock:
        global _passphrase, _cache, _ring, _secrets
        if is_unlocked():
            _passphrase, _ring, _cache, _secrets = None, ring, items, secrets
    return ring.passkeys


def remove_passkey(passphrase: str, cred_id_b64: str,
                   path: Optional[str] = None) -> None:
    """Remove a key (needs the master passphrase). Removing the LAST key
    writes format 1 again; stored secrets are dropped then, since nothing
    could release them any more."""
    pk = _pk()
    envelope, data, ring = _verify_passphrase(passphrase, path)
    if ring is None:
        raise vault.VaultError("No security key is registered.")
    items, secrets = _split(data)
    sec = pk.remove_key(ring.passkeys, cred_id_b64)
    global _passphrase, _cache, _ring, _secrets
    if pk.has_keys(sec):
        ring.passkeys = pk.seal_section(sec, ring.dek)
        vault.write_envelope(vault_path(path),
                             vault.seal_v2({"sessions": items, "secrets": secrets}, ring))
        with _lock:
            if is_unlocked():
                _passphrase, _ring, _cache, _secrets = None, ring, items, secrets
        return
    vault.write_vault(vault_path(path), items, passphrase, ring.hint)
    with _lock:
        if is_unlocked():
            _passphrase, _ring, _cache, _secrets = passphrase, None, items, {}


def set_prefer(value: bool, path: Optional[str] = None) -> None:
    """'Offer the key first' -- stored in the vault file (MAC'd)."""
    pk = _pk()
    with _lock:
        if _ring is None or not _ring.passkeys:
            return
        sec = dict(_ring.passkeys)
        sec["prefer"] = bool(value)
        _ring.passkeys = pk.seal_section(sec, _ring.dek)
        vault.write_envelope(vault_path(path),
                             vault.seal_v2(_payload(_cache or []), _ring))


# ---- stored SSH secrets, released per connect --------------------------------
KINDS = ("password", "passphrase")


def can_store_secrets() -> bool:
    with _lock:
        return bool(_ring is not None and _ring.passkeys
                    and _ring.passkeys.get("release_pub")
                    and _pk().has_keys(_ring.passkeys))


def has_secret(name: str, kind: str) -> bool:
    with _lock:
        return bool(_ring is not None and (_secrets.get(name) or {}).get(kind))


def _aad(name: str, kind: str) -> bytes:
    return b"sshdeck-secret/v1|" + kind.encode() + b"|" + name.encode("utf-8")


def store_secret(name: str, kind: str, value: str,
                 path: Optional[str] = None) -> None:
    """Seal *value* to the release public key -- no touch needed to store,
    a touch needed to read back."""
    if kind not in KINDS:
        raise ValueError(kind)
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey)
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pk = _pk()
    with _lock:
        if not can_store_secrets():
            raise vault.VaultError("Register a security key first.")
        pub_raw = pk.b64d(_ring.passkeys["release_pub"])
        eph = X25519PrivateKey.generate()
        eph_raw = eph.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        shared = eph.exchange(X25519PublicKey.from_public_bytes(pub_raw))
        key = HKDF(hashes.SHA256(), 32, eph_raw + pub_raw,
                   _aad(name, kind)).derive(shared)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, value.encode("utf-8"), _aad(name, kind))
        global _secrets
        entry = dict(_secrets.get(name) or {})
        entry[kind] = pk.b64e(eph_raw + nonce + ct)
        _secrets = dict(_secrets)
        _secrets[name] = entry
        write(list(_cache or []), path)


def forget_secret(name: str, kind: Optional[str] = None,
                  path: Optional[str] = None) -> None:
    global _secrets
    with _lock:
        if _ring is None or name not in _secrets:
            return
        _secrets = dict(_secrets)
        if kind is None:
            _secrets.pop(name, None)
        else:
            entry = dict(_secrets[name]); entry.pop(kind, None)
            _secrets[name] = entry
        write(list(_cache or []), path)


def release_secret(auth, name: str, kind: str) -> str:
    """Key touch (+ PIN) -> the stored secret. The release private key is
    unwrapped for this one call and dropped again."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pk = _pk()
    with _lock:
        if _ring is None or not has_secret(name, kind):
            raise vault.VaultError("Nothing stored for this session.")
        sec = _ring.passkeys
        blob = pk.b64d(_secrets[name][kind])
    if not pk.section_ok(sec, _ring.dek):
        raise vault.VaultError("The stored security-key list fails its integrity check.")
    _cid, priv_raw = pk.open_secret(sec, auth, "release")
    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    eph_raw, nonce, ct = blob[:32], blob[32:44], blob[44:]
    pub_raw = pk.b64d(sec["release_pub"])
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_raw))
    key = HKDF(hashes.SHA256(), 32, eph_raw + pub_raw, _aad(name, kind)).derive(shared)
    try:
        return AESGCM(key).decrypt(nonce, ct, _aad(name, kind)).decode("utf-8")
    except Exception:
        raise vault.VaultError("The stored secret could not be opened.")
