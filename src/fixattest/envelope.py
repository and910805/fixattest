"""Verify only the original DSSE payload. No signing, PAE or crypto code here."""

import base64
import binascii
from dataclasses import dataclass
from hashlib import sha256

from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import VerificationError
from securesystemslib.signer import SSlibKey

from .contracts import MIME, OUTER, ROLES, Problem, validate


@dataclass(frozen=True)
class Verified:
    payload: bytes
    role: str
    principal: str
    key_id: str

    @property
    def digest(self):
        return sha256(self.payload).hexdigest()


def decoded(value, pointer):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Problem(pointer=pointer) from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise Problem(pointer=pointer)
    return raw


def authenticate(outer, role, keys):
    if "signatures" not in outer or outer["signatures"] == []:
        raise Problem("SIGNATURE_MISSING", "/signatures")
    validate(outer, OUTER)
    if outer["payloadType"] != MIME or len(outer["signatures"]) != 1:
        raise Problem("UNSUPPORTED_FORMAT")
    sig = outer["signatures"][0]
    decoded(outer["payload"], "/payload")
    if len(decoded(sig["sig"], "/signatures/0/sig")) != 64:
        raise Problem("SIGNATURE_INVALID", "/signatures/0/sig")
    # securesystemslib 1.6 matches keyid before verification. Use the SAME
    # untrusted hint for each candidate alias. Authorize only the trusted
    # record whose public key actually verified, never the hint.
    hint = sig.get("keyid", "unlabelled")
    envelope = Envelope.from_dict({**outer, "signatures": [{**sig, "keyid": hint}]})
    found = []
    for record in keys:
        key = SSlibKey(hint, "ed25519", "ed25519", {"public": record["public_hex"]})
        try:
            envelope.verify([key], 1)
        except VerificationError:
            continue
        found.append(record)
    if len(found) != 1:
        raise Problem("SIGNATURE_INVALID", "/signatures")
    source = found[0]
    if source["role"] != ROLES[role]:
        raise Problem("SIGNER_UNAUTHORIZED", "/signatures")
    if source["revoked"]:
        raise Problem("SIGNER_REVOKED", "/signatures")
    return Verified(envelope.payload, role, source["principal"], source["id"])
