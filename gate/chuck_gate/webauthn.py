"""Checking a passkey's answers (the WebAuthn standard).

Any standard passkey is accepted: one kept on a phone, or a hardware security
key. The gate does not check who made the passkey (no attestation); it checks
that every answer comes from the one that was registered, for this page, for
this exact question, with the person verified by PIN or screen lock.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from . import cbor
from .util import b64u, b64u_decode

FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_BACKUP_ELIGIBLE = 0x08     # the passkey may be copied to other devices
FLAG_BACKED_UP = 0x10           # it has been copied or backed up
FLAG_HAS_CREDENTIAL = 0x40
FLAG_HAS_EXTENSIONS = 0x80


class BadAnswer(Exception):
    """The passkey's answer is not acceptable. The text says why, for the log."""


@dataclass
class Credential:
    credential_id: str      # base64url
    public_key: bytes       # DER, SubjectPublicKeyInfo
    alg: int                # COSE number: -7 ES256, -8 EdDSA, -257 RS256
    sign_count: int
    backup_eligible: bool = False
    backed_up: bool = False


def _client_data(raw: bytes, want_type: str, challenge: bytes, origin: str) -> None:
    try:
        cd = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BadAnswer("client data is not JSON") from None
    if not isinstance(cd, dict) or cd.get("type") != want_type:
        raise BadAnswer("wrong kind of answer")
    got = cd.get("challenge")
    if not isinstance(got, str) or not hmac.compare_digest(got.encode(), b64u(challenge).encode()):
        raise BadAnswer("wrong number")
    if cd.get("origin") != origin:
        raise BadAnswer("wrong web address")
    if cd.get("crossOrigin") not in (None, False):
        raise BadAnswer("answer given inside another web page")


def _auth_data(data: bytes, rp_id: str) -> tuple[int, int, bytes]:
    if len(data) < 37:
        raise BadAnswer("authenticator data too short")
    if not hmac.compare_digest(data[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise BadAnswer("answer made for another web address")
    flags = data[32]
    if not flags & FLAG_USER_PRESENT:
        raise BadAnswer("user not present")
    if not flags & FLAG_USER_VERIFIED:
        raise BadAnswer("user was not verified")
    if flags & FLAG_BACKED_UP and not flags & FLAG_BACKUP_ELIGIBLE:
        raise BadAnswer("says it is backed up but cannot be backed up")
    return flags, int.from_bytes(data[33:37], "big"), data[37:]


RSA_MAX_BITS = 4096


def _remainder_ok(flags: int, rest: bytes) -> bool:
    """What follows the fixed part: nothing, unless the passkey says it sends
    extensions, and then one map."""
    if not flags & FLAG_HAS_EXTENSIONS:
        return rest == b""
    return len(rest) >= 1 and rest[0] >> 5 == 5


def _public_key_from_cose(cose: dict):
    kty, alg = cose.get(1), cose.get(3)
    try:
        # numbers must be numbers and key material must be bytes: "true" is
        # not 1, and a list of numbers is not a byte string
        if any(type(cose.get(label)) is not int for label in (1, 3)) or \
                any(not isinstance(cose.get(label), (bytes, int)) or
                    isinstance(cose.get(label), bool) for label in (-1, -2, -3) if label in cose):
            raise ValueError
        if kty == 2 and alg == -7 and cose.get(-1) == 1:
            x, y = cose[-2], cose[-3]
            if not isinstance(x, bytes) or not isinstance(y, bytes) \
                    or len(x) != 32 or len(y) != 32:
                raise ValueError
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        elif kty == 1 and alg == -8 and cose.get(-1) == 6:
            if not isinstance(cose[-2], bytes):
                raise ValueError
            key = ed25519.Ed25519PublicKey.from_public_bytes(cose[-2])
        elif kty == 3 and alg == -257:
            if not isinstance(cose[-1], bytes) or not isinstance(cose[-2], bytes):
                raise ValueError
            n, e = int.from_bytes(cose[-1], "big"), int.from_bytes(cose[-2], "big")
            # larger keys register but can never be checked, which would
            # leave an approver that does not work
            if not 2048 <= n.bit_length() <= RSA_MAX_BITS:
                raise ValueError
            key = rsa.RSAPublicNumbers(e, n).public_key()
        else:
            raise BadAnswer("kind of passkey not accepted")
    except (KeyError, TypeError, ValueError):
        raise BadAnswer("passkey's public key is malformed") from None
    return alg, key.public_bytes(serialization.Encoding.DER,
                                 serialization.PublicFormat.SubjectPublicKeyInfo)


def check_registration(registration, challenge: bytes, origin: str, rp_id: str) -> Credential:
    """Check a new passkey made on the page, and return what to store."""
    try:
        client_raw = b64u_decode(registration["clientDataJSON"])
        att = cbor.decode(b64u_decode(registration["attestationObject"]))
        auth = att["authData"]
        if not isinstance(auth, bytes):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise BadAnswer("registration is malformed") from None
    _client_data(client_raw, "webauthn.create", challenge, origin)
    flags, count, rest = _auth_data(auth, rp_id)
    if not flags & FLAG_HAS_CREDENTIAL or len(rest) < 18:
        raise BadAnswer("registration carries no passkey")
    id_len = int.from_bytes(rest[16:18], "big")
    cred_id = rest[18:18 + id_len]
    if not 1 <= id_len <= 1023 or len(cred_id) != id_len:
        raise BadAnswer("registration is malformed")
    try:
        cose, end = cbor.decode_first(rest, 18 + id_len)
    except ValueError:
        raise BadAnswer("registration is malformed") from None
    if not isinstance(cose, dict):
        raise BadAnswer("registration is malformed")
    if not _remainder_ok(flags, rest[end:]):
        raise BadAnswer("registration is malformed")
    alg, der = _public_key_from_cose(cose)
    return Credential(b64u(cred_id), der, alg, count,
                      bool(flags & FLAG_BACKUP_ELIGIBLE), bool(flags & FLAG_BACKED_UP))


def check_answer(cred: Credential, answer, challenge: bytes, origin: str,
                 rp_id: str) -> tuple[int, bool]:
    """Check one answer from a registered passkey. Returns the new counter and
    whether the passkey now says it is backed up."""
    try:
        client_raw = b64u_decode(answer["clientDataJSON"])
        auth = b64u_decode(answer["authenticatorData"])
        sig = b64u_decode(answer["signature"])
    except (KeyError, TypeError, ValueError):
        raise BadAnswer("answer is malformed") from None
    _client_data(client_raw, "webauthn.get", challenge, origin)
    flags, count, rest = _auth_data(auth, rp_id)
    if flags & FLAG_HAS_CREDENTIAL or not _remainder_ok(flags, rest):
        raise BadAnswer("answer is malformed")
    if bool(flags & FLAG_BACKUP_ELIGIBLE) != cred.backup_eligible:
        # whether a passkey can be copied is fixed when it is made
        raise BadAnswer("the passkey's 'can be copied' flag changed")
    signed = auth + hashlib.sha256(client_raw).digest()
    key = serialization.load_der_public_key(cred.public_key)
    try:
        if cred.alg == -7:
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif cred.alg == -8:
            key.verify(sig, signed)
        elif cred.alg == -257:
            key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise BadAnswer("kind of passkey not accepted")
    except InvalidSignature:
        raise BadAnswer("signature does not match the registered passkey") from None
    if (count or cred.sign_count) and count <= cred.sign_count:
        raise BadAnswer("counter went backwards (a copied passkey?)")
    return count, bool(flags & FLAG_BACKED_UP)
