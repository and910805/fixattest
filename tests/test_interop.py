"""Cross-check the four owned examples directly with cryptography Ed25519.

The test bypasses the application and Envelope.verify(). It shares the public
securesystemslib Envelope parser and pae() with the normal path and may share
the underlying crypto backend. It exercises a second verification call path,
not a second DSSE implementation. The local PIN checks fixture consistency
only. This is not an independent trust bootstrap or a time-policy evaluation.
"""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from securesystemslib.dsse import Envelope


ROOT = Path(__file__).resolve().parents[1] / "examples" / "current"
SLOTS = {
    "claim": ("vendor", "https://openvex.dev/ns"),
    "build": ("builder", "https://slsa.dev/provenance/v1"),
    "sbom": ("inventory", "https://cyclonedx.org/bom"),
    "test-01": ("tester", "https://example.invalid/attestation/owned-qa/v1"),
}


class OwnedInterop(unittest.TestCase):
    def setUp(self):
        policy = (ROOT / "review/policy.json").read_bytes()
        self.assertEqual(sha256(policy).hexdigest(), (ROOT / "PIN").read_text("ascii").strip())
        self.policy = json.loads(policy)
        trust = (ROOT / "review/trust.json").read_bytes()
        self.assertEqual(sha256(trust).hexdigest(), self.policy["trust_sha256"])
        self.keys = {}
        for entry in json.loads(trust)["keys"]:
            role = entry["role"]
            self.assertNotIn(role, self.keys)
            self.assertEqual(entry["scheme"], "ed25519")
            self.assertIs(entry["revoked"], False)
            self.keys[role] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["public_hex"]))
        self.assertEqual(set(self.keys), {role for role, _ in SLOTS.values()})

        inventory = self.policy["inventory"]
        self.assertCountEqual([item["slot"] for item in inventory], list(SLOTS))
        self.pins = {item["slot"]: item["sha256"] for item in inventory}
        artifact = (ROOT / "case/artifact.bin").read_bytes()
        self.digest = sha256(artifact).hexdigest()
        self.assertEqual(self.digest, self.policy["artifact_sha256"])
        self.assertEqual(len(artifact), self.policy["size"])

    def _verified(self, slot):
        role, predicate_type = SLOTS[slot]
        outer = (ROOT / "case" / f"{slot}.dsse.json").read_bytes()
        self.assertEqual(sha256(outer).hexdigest(), self.pins[slot])
        fields = json.loads(outer)
        self.assertEqual(fields["payloadType"], "application/vnd.in-toto+json")
        self.assertEqual(len(fields["signatures"]), 1)
        # Capture bytes before passing the mutable dictionary to the parser.
        raw = b64decode(fields["payload"], validate=True)
        signature = b64decode(fields["signatures"][0]["sig"], validate=True)
        envelope = Envelope.from_dict(fields)
        self.assertEqual(raw, envelope.payload)
        message = envelope.pae()

        # Select the public key by the expected role, never by a keyid hint.
        self.keys[role].verify(signature, message)
        for other, key in self.keys.items():
            if other != role:
                with self.assertRaises(InvalidSignature):
                    key.verify(signature, message)

        body = json.loads(raw)
        self.assertEqual(body["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(body["predicateType"], predicate_type)
        self.assertEqual(
            body["subject"], [{"name": self.policy["product"], "digest": {"sha256": self.digest}}]
        )
        return sha256(raw).hexdigest(), body["predicate"]

    def test_each_slot_and_all_other_role_keys(self):
        for slot in SLOTS:
            with self.subTest(slot=slot):
                self._verified(slot)

    def test_receipt_links_to_exact_payloads_and_release(self):
        _, receipt = self._verified("test-01")
        for slot in ("claim", "build"):
            digest, _ = self._verified(slot)
            self.assertEqual(receipt[f"{slot}_payload_sha256"], digest)
            self.assertNotEqual(digest, self.pins[slot])
        self.assertEqual(receipt["tested_sha256"], self.digest)
        # The SBOM is pinned by the policy inventory. This receipt does not
        # assert a direct SBOM hash link.
        _, bom = self._verified("sbom")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(
            bom["metadata"]["component"]["hashes"], [{"alg": "SHA-256", "content": self.digest}]
        )
