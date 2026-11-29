r"""A software CTAP2 authenticator for tests -- no hardware needed.

It speaks real CTAP2 CBOR over python-fido2's :class:`CtapDevice` interface,
so the app's production code path (``Fido2Client`` from python-fido2 1.x
*or* 2.x, ClientPIN key agreement, the hmac-secret extension) runs
unchanged against it. Implemented faithfully where it matters for key
material:

* ``authenticatorGetInfo`` / ``MakeCredential`` / ``GetAssertion`` /
  ``ClientPIN`` (getRetries, getKeyAgreement, getPinToken and
  getPinUvAuthTokenUsingPinWithPermissions), PIN/UV auth protocols 1 and 2;
* **hmac-secret**: per credential a random CredRandom; on CTAP 2.1 keys two
  of them (``CredRandomWithUV`` / ``CredRandomWithoutUV``), so an assertion
  made without the PIN yields *different* output than one made with it --
  exactly what real 2.1 keys (YubiKey 5, firmware 5.2+) do;
* salts arrive encrypted under the ECDH shared secret, are authenticated with
  ``saltAuth`` and the outputs ``HMAC-SHA-256(CredRandom, salt)`` go back
  encrypted, like on hardware;
* user presence is a callback (``touch``) that can refuse, and the
  "waiting for touch" keepalive is sent so UI prompts are exercised.

Credentials are non-resident and live in this object only. Nothing here
ever ships in a package: tests only.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2

try:                                     # 1.x and 2.x both have these
    from fido2.hid import CAPABILITY, CTAPHID, STATUS
except Exception:                        # pragma: no cover
    CAPABILITY = CTAPHID = STATUS = None

ERR_INVALID_COMMAND = 0x01
ERR_INVALID_PARAMETER = 0x02
ERR_MISSING_PARAMETER = 0x14
ERR_CREDENTIAL_EXCLUDED = 0x19
ERR_UNSUPPORTED_ALGORITHM = 0x26
ERR_OPERATION_DENIED = 0x27
ERR_NO_CREDENTIALS = 0x2E
ERR_PIN_INVALID = 0x31
ERR_PIN_BLOCKED = 0x32
ERR_PIN_AUTH_INVALID = 0x33
ERR_PIN_NOT_SET = 0x35
ERR_PUAT_REQUIRED = 0x36
ERR_UNSUPPORTED_OPTION = 0x2B

AAGUID = bytes.fromhex("51756963b04f70656e536f66744b6579")   # "QuicKOpenSoftKey"-ish


def _cose_ec2(pub, alg):
    nums = pub.public_numbers()
    return {1: 2, 3: alg, -1: 1,
            -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}


def _pub_from_cose(key):
    x = int.from_bytes(key[-2], "big")
    y = int.from_bytes(key[-3], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


class SoftFido2Device(CtapDevice):
    """In-memory CTAP2 authenticator. ``pin=None`` = no PIN set."""

    def __init__(self, pin=None, touch=None, hmac_secret=True, ctap21=True,
                 cred_id_len=64, ed25519=True):
        self.pin = pin
        self.touch = touch or (lambda: True)
        self.hmac_secret = hmac_secret
        self.ctap21 = ctap21
        self.cred_id_len = cred_id_len
        self.ed25519 = ed25519            # False = a token without EdDSA
        self.creds = {}
        self.touches = 0
        self.pin_retries = 8
        self.counter = 0
        self._ka = ec.generate_private_key(ec.SECP256R1())
        self._token = None

    # ---- state hand-over (lets a test register under python-fido2 1.x and
    # unlock under 2.x in another process with the "same" key)
    def export_state(self):
        from cryptography.hazmat.primitives import serialization as ser
        return {"pin": self.pin, "ctap21": self.ctap21, "creds": {
            cid.hex(): {"rp_hash": c["rp_hash"].hex(), "hmac": c["hmac"],
                        "alg": c.get("alg", -7),
                        "cr_uv": c["cr_uv"].hex(), "cr_nouv": c["cr_nouv"].hex(),
                        "priv": c["priv"].private_bytes(
                            ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                            ser.NoEncryption()).hex()}
            for cid, c in self.creds.items()}}

    @classmethod
    def from_state(cls, state, **kw):
        from cryptography.hazmat.primitives import serialization as ser
        dev = cls(pin=state["pin"], ctap21=state["ctap21"], **kw)
        for cid, c in state["creds"].items():
            dev.creds[bytes.fromhex(cid)] = {
                "rp_hash": bytes.fromhex(c["rp_hash"]), "hmac": c["hmac"],
                "alg": c.get("alg", -7),
                "cr_uv": bytes.fromhex(c["cr_uv"]),
                "cr_nouv": bytes.fromhex(c["cr_nouv"]),
                "priv": ser.load_der_private_key(bytes.fromhex(c["priv"]), None)}
        return dev

    # ---- CtapDevice interface
    @property
    def capabilities(self):
        return int(CAPABILITY.CBOR) if CAPABILITY is not None else 0x04

    @classmethod
    def list_devices(cls):
        return iter(())

    def close(self):
        pass

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        if CTAPHID is not None and cmd != CTAPHID.CBOR:
            raise CtapError(ERR_INVALID_COMMAND)
        op, body = data[0], data[1:]
        req = cbor.decode(body) if body else {}
        handler = {0x04: self._get_info, 0x06: self._client_pin,
                   0x01: self._make_credential,
                   0x02: self._get_assertion}.get(op)
        if handler is None:
            return bytes([ERR_INVALID_COMMAND])
        try:
            resp = handler(req, on_keepalive)
        except CtapError as exc:
            return bytes([exc.code])
        return b"\x00" + (cbor.encode(resp) if resp is not None else b"")

    # ---- helpers
    def _protocol(self, n):
        if n == 2:
            return PinProtocolV2()
        if n == 1 or n is None:
            return PinProtocolV1()
        raise CtapError(ERR_INVALID_PARAMETER)

    def _shared(self, proto, peer_cose):
        z = self._ka.exchange(ec.ECDH(), _pub_from_cose(peer_cose))
        return proto.kdf(z)

    def _user_presence(self, on_keepalive):
        if on_keepalive is not None and STATUS is not None:
            on_keepalive(STATUS.UPNEEDED)
        self.touches += 1
        if not self.touch():
            raise CtapError(ERR_OPERATION_DENIED)

    def _check_pin_auth(self, req, cdh, auth_key, proto_key):
        """True when a valid pinUvAuthParam proves UV for this request."""
        param = req.get(auth_key)
        if param is None:
            return False
        if self._token is None:
            raise CtapError(ERR_PIN_AUTH_INVALID)
        proto = self._protocol(req.get(proto_key))
        expect = proto.authenticate(self._token, cdh)
        if not hmac.compare_digest(bytes(param), expect):
            raise CtapError(ERR_PIN_AUTH_INVALID)
        return True

    def _auth_data(self, rp_id, flags, attested=None, ext=None):
        self.counter += 1
        out = hashlib.sha256(rp_id.encode()).digest()
        if attested is not None:
            flags |= 0x40
        if ext:
            flags |= 0x80
        out += bytes([flags]) + struct.pack(">I", self.counter)
        if attested is not None:
            cred_id, cose = attested
            out += AAGUID + struct.pack(">H", len(cred_id)) + cred_id
            out += cbor.encode(cose)
        if ext:
            out += cbor.encode(ext)
        return out

    # ---- commands
    def _get_info(self, req, _ka):
        opts = {"rk": True, "up": True, "plat": False,
                "clientPin": self.pin is not None}
        if self.ctap21:
            opts["pinUvAuthToken"] = True
            opts["makeCredUvNotRqd"] = True
        info = {1: ["FIDO_2_0", "FIDO_2_1"] if self.ctap21 else ["FIDO_2_0"],
                2: ["hmac-secret"] if self.hmac_secret else [],
                3: AAGUID, 4: opts, 5: 1200,
                6: [2, 1] if self.ctap21 else [1]}
        return info

    def _client_pin(self, req, _ka):
        proto = self._protocol(req.get(1))
        sub = req.get(2)
        if sub == 0x01:                               # getPINRetries
            return {3: self.pin_retries}
        if sub == 0x02:                               # getKeyAgreement
            return {1: _cose_ec2(self._ka.public_key(), -25)}
        if sub in (0x05, 0x09):                       # getPinToken (+permissions)
            if self.pin is None:
                raise CtapError(ERR_PIN_NOT_SET)
            if self.pin_retries <= 0:
                raise CtapError(ERR_PIN_BLOCKED)
            shared = self._shared(proto, req[3])
            pin_hash = proto.decrypt(shared, req[6])
            want = hashlib.sha256(self.pin.encode()).digest()[:16]
            if not hmac.compare_digest(pin_hash[:16], want):
                self.pin_retries -= 1
                self._ka = ec.generate_private_key(ec.SECP256R1())
                raise CtapError(ERR_PIN_INVALID)
            self.pin_retries = 8
            self._token = os.urandom(32)
            return {2: proto.encrypt(shared, self._token)}
        raise CtapError(ERR_INVALID_PARAMETER)

    def _make_credential(self, req, on_keepalive):
        cdh, rp, params = req.get(1), req.get(2), req.get(4)
        if cdh is None or rp is None or params is None:
            raise CtapError(ERR_MISSING_PARAMETER)
        algs = [p.get("alg") for p in params]
        alg = next((a for a in algs if a == -7 or (a == -8 and self.ed25519)), None)
        if alg is None:
            raise CtapError(ERR_UNSUPPORTED_ALGORITHM)
        rp_id = rp["id"]
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        uv = self._check_pin_auth(req, cdh, 8, 9)
        options = req.get(7) or {}
        if options.get("uv"):
            raise CtapError(ERR_UNSUPPORTED_OPTION)   # no built-in UV
        if self.pin is not None and not uv and not self.ctap21:
            raise CtapError(ERR_PUAT_REQUIRED)
        for desc in req.get(5) or []:
            c = self.creds.get(bytes(desc["id"]))
            if c and c["rp_hash"] == rp_hash:
                self._user_presence(on_keepalive)
                raise CtapError(ERR_CREDENTIAL_EXCLUDED)
        self._user_presence(on_keepalive)
        priv = (ed25519.Ed25519PrivateKey.generate() if alg == -8
                else ec.generate_private_key(ec.SECP256R1()))
        cred_id = os.urandom(self.cred_id_len)
        want_hmac = bool((req.get(6) or {}).get("hmac-secret")) and self.hmac_secret
        cr_uv = os.urandom(32)
        self.creds[cred_id] = {
            "rp_hash": rp_hash, "priv": priv, "hmac": want_hmac, "alg": alg,
            "cr_uv": cr_uv,
            # CTAP 2.0 keys have ONE CredRandom; 2.1 keys keep two.
            "cr_nouv": os.urandom(32) if self.ctap21 else cr_uv,
        }
        ext = {"hmac-secret": True} if want_hmac else None
        flags = 0x01 | (0x04 if uv else 0)
        if alg == -8:
            from cryptography.hazmat.primitives import serialization as ser
            cose = {1: 1, 3: -8, -1: 6, -2: priv.public_key().public_bytes(
                ser.Encoding.Raw, ser.PublicFormat.Raw)}
        else:
            cose = _cose_ec2(priv.public_key(), -7)
        auth_data = self._auth_data(rp_id, flags, (cred_id, cose), ext)
        return {1: "none", 2: auth_data, 3: {}}

    def _get_assertion(self, req, on_keepalive):
        rp_id, cdh = req.get(1), req.get(2)
        if rp_id is None or cdh is None:
            raise CtapError(ERR_MISSING_PARAMETER)
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        found = None
        for desc in req.get(3) or []:
            c = self.creds.get(bytes(desc["id"]))
            if c and c["rp_hash"] == rp_hash:
                found = bytes(desc["id"]), c
                break
        options = req.get(5) or {}
        up = options.get("up", True)
        uv = self._check_pin_auth(req, cdh, 6, 7)
        if found is None:
            if up:
                self._user_presence(on_keepalive)
            raise CtapError(ERR_NO_CREDENTIALS)
        cred_id, cred = found
        if up:
            self._user_presence(on_keepalive)
        ext = None
        hs = (req.get(4) or {}).get("hmac-secret")
        if hs is not None and cred["hmac"] and up:
            proto = self._protocol(hs.get(4, 1))
            shared = self._shared(proto, hs[1])
            salt_enc, salt_auth = hs[2], hs[3]
            if not hmac.compare_digest(bytes(salt_auth),
                                       proto.authenticate(shared, salt_enc)):
                raise CtapError(ERR_PIN_AUTH_INVALID)
            salts = proto.decrypt(shared, salt_enc)
            if len(salts) not in (32, 64):
                raise CtapError(ERR_INVALID_PARAMETER)
            cr = cred["cr_uv"] if uv else cred["cr_nouv"]
            out = hmac.new(cr, salts[:32], hashlib.sha256).digest()
            if len(salts) == 64:
                out += hmac.new(cr, salts[32:], hashlib.sha256).digest()
            ext = {"hmac-secret": proto.encrypt(shared, out)}
        flags = (0x01 if up else 0) | (0x04 if uv else 0)
        auth_data = self._auth_data(rp_id, flags, None, ext)
        if cred.get("alg") == -8:
            sig = cred["priv"].sign(auth_data + cdh)
        else:
            sig = cred["priv"].sign(auth_data + cdh, ec.ECDSA(hashes.SHA256()))
        return {1: {"type": "public-key", "id": cred_id}, 2: auth_data, 3: sig}
