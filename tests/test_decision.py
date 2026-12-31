"""All mutations use local test documents. No candidate file runs here."""

import base64
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from securesystemslib.signer import CryptoSigner

from fixattest.contracts import utc
from fixattest.decision import evaluate, DECLARED, VERIFIED, INSUFFICIENT
from unittest.mock import patch
from fixattest.example_keys import DEMO_KEYS
from tools.make_example import digest, signed, wire

ROOT = Path("examples/current")


def after(text, seconds):
    return (utc(text) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Review(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).relative_to(Path.cwd())
        self.case = self.base / "case"
        self.review = self.base / "review"
        self.case.mkdir()
        self.review.mkdir()
        self.asof = (ROOT / "AS_OF").read_text().strip()
        self.p = json.loads((ROOT / "review/policy.json").read_bytes())
        self.t = json.loads((ROOT / "review/trust.json").read_bytes())
        self.keys = {}
        for key in self.t["keys"]:
            signer = CryptoSigner.generate_ed25519(keyid=key["id"])
            self.keys[key["role"]] = signer
            key["public_hex"] = signer.public_key.keyval["public"]
        self.artifact = (ROOT / "case/artifact.bin").read_bytes()
        self.body = {
            f.name.split(".")[0]: json.loads(
                base64.b64decode(json.loads(f.read_bytes())["payload"])
            )
            for f in (ROOT / "case").glob("*.dsse.json")
        }
        self.role = dict(claim="vendor", sbom="inventory", build="builder")
        self.receipt = self.body["test-01"]["predicate"]
        self.realm = "owned-example"

    def stage(self, override=None):
        (self.case / "artifact.bin").write_bytes(self.artifact)
        files = {
            slot: signed(self.keys[self.role.get(slot, "tester")], wire(body))
            for slot, body in self.body.items()
        }
        files.update(override or {})
        for old in self.case.glob("*.dsse.json"):
            old.unlink()
        for slot, data in files.items():
            (self.case / (slot + ".dsse.json")).write_bytes(data)
        self.p["inventory"] = [dict(slot=k, sha256=digest(b)) for k, b in sorted(files.items())]
        (self.review / "trust.json").write_bytes(wire(self.t))
        self.p["trust_sha256"] = digest(wire(self.t))
        (self.review / "policy.json").write_bytes(wire(self.p))
        return digest(wire(self.p))

    def decide(self, pin=None):
        return evaluate(
            str(self.review), str(self.case), self.realm, pin or self.stage(), self.asof
        )

    def expect(self, code, status=INSUFFICIENT, pin=None):
        r = self.decide(pin)
        self.assertEqual((r["primary_reason"], r["status"]), (code, status), r["reason"])
        self.assertFalse(r["independent_time_witness"])
        self.assertFalse(r["production_eligible"])
        self.assertEqual(r["reason"]["code"], code)
        return r

    def test_full_proofs(self):
        r = self.expect("POLICY_SATISFIED", VERIFIED)
        self.assertEqual(len(r["authenticated"]), 4)
        self.assertTrue(all(i["accepted"] for i in r["authenticated"]))
        self.assertEqual(len(r["inputs"]), 7)
        self.assertEqual(r["cases_per_run"], 3)

    def test_local_contract_with_distinct_disposable_test_keys(self):
        # Simulated reviewer data to exercise the interface, never a real release.
        self.realm = "owned-local"
        self.p.update(
            realm=self.realm,
            name="unitsum",
            product="pkg:generic/unitsum@1.0.0",
            claim_id="https://qa.invalid/claim/1",
        )
        self.t["realm"] = self.realm
        for key in self.t["keys"]:
            key["id"] = "local-" + key["role"]
        self.receipt["realm"] = self.realm
        for record in self.body.values():
            record["subject"][0]["name"] = self.p["product"]
        claim = self.body["claim"]["predicate"]
        claim["@id"] = self.p["claim_id"]
        claim["statements"][0]["products"][0]["@id"] = self.p["product"]
        self.body["sbom"]["predicate"]["metadata"]["component"].update(
            name=self.p["name"], purl=self.p["product"]
        )
        for slot in ("claim", "build"):
            self.receipt[slot + "_payload_sha256"] = digest(wire(self.body[slot]))
        self.expect("POLICY_SATISFIED", VERIFIED)
        for realm in ("synthetic", "example"):
            fingerprint = digest(bytes.fromhex(self.t["keys"][1]["public_hex"]))
            with patch.dict(DEMO_KEYS, {realm: [fingerprint]}):
                self.expect("REALM_MISMATCH")
        self.t["keys"][1]["id"] = "example-builder-1"
        self.expect("REALM_MISMATCH")

    def test_deliberate_inventory_without_test(self):
        self.body.pop("test-01")
        self.expect("ARTIFACT_TEST_MISSING", DECLARED)

    def test_witness_is_required_even_if_no_test(self):
        self.p["time_basis"] = "witness_required"
        self.expect("WITNESS_MISSING")
        self.body.pop("test-01")
        self.expect("WITNESS_MISSING")

    def test_deleted_member_beats_missing_signature(self):
        pin = self.stage({"claim": b"{}"})
        (self.case / "test-01.dsse.json").unlink()
        self.expect("INVENTORY_MEMBER_MISSING", pin=pin)

    def test_extra_member(self):
        pin = self.stage()
        (self.case / "test-02.dsse.json").write_bytes(b"{}")
        self.expect("INVENTORY_MEMBER_EXTRA", pin=pin)

    def test_policy_then_trust_then_file_then_inventory(self):
        pin = self.stage()
        filename = self.case / "build.dsse.json"
        filename.write_bytes(b"{}")
        self.expect("INVENTORY_HASH_MISMATCH", pin=pin)
        (self.case / "artifact.bin").write_bytes(b"ordinary other output")
        self.expect("ARTIFACT_DIGEST_MISMATCH", pin=pin)
        (self.review / "trust.json").write_bytes(b"{}")
        self.expect("TRUST_PIN_MISMATCH", pin=pin)
        self.expect("POLICY_PIN_MISMATCH", pin="0" * 64)

    def test_untrusted_or_invalid_signature(self):
        signer = CryptoSigner.generate_ed25519(keyid="example-vendor-1")
        pin = self.stage({"claim": signed(signer, wire(self.body["claim"]))})
        self.expect("SIGNATURE_INVALID", pin=pin)
        self.expect("SIGNATURE_MISSING", pin=self.stage({"claim": b"{}"}))

    def test_role_and_hint(self):
        self.role["claim"] = "tester"
        self.expect("SIGNER_UNAUTHORIZED")
        env = json.loads(signed(self.keys["vendor"], wire(self.body["claim"])))
        env["signatures"][0]["keyid"] = "example-tester-1"
        r = self.expect("POLICY_SATISFIED", VERIFIED, pin=self.stage({"claim": wire(env)}))
        self.assertEqual(r["authenticated"][1]["key_id"], "example-vendor-1")

    def test_revoked_blocks_pre_revocation_and_declaration_only(self):
        self.t["keys"][2]["revoked"] = True
        self.expect("SIGNER_REVOKED")
        self.body.pop("test-01")
        self.expect("SIGNER_REVOKED")

    def test_role_separation(self):
        for field in ("principal", "id", "public_hex"):
            with self.subTest(field=field):
                old = self.t["keys"][1].copy()
                self.t["keys"][1][field] = self.t["keys"][0][field]
                self.expect("ROLE_CONFLICT")
                self.t["keys"][1] = old

    def test_event_age_and_snapshot_age(self):
        self.p["max_age_s"]["test"] = 1
        self.asof = after(self.asof, 2)
        self.expect("EVIDENCE_EXPIRED")
        self.asof = after(self.asof, 86400)
        self.expect("TRUST_EXPIRED")

    def test_future_and_reversed_times(self):
        self.receipt["finished_at"] = after(self.asof, 1)
        self.expect("TIME_ORDER_INVALID")
        self.receipt["finished_at"] = after(self.receipt["started_at"], -1)
        self.expect("TIME_ORDER_INVALID")
        self.receipt["finished_at"] = "2026-02-31T00:00:00Z"
        self.expect("TIME_INVALID")

    def test_expiration_is_exclusive(self):
        self.p["valid_until"] = self.asof
        self.expect("POLICY_EXPIRED")
        self.p["valid_until"] = after(self.asof, 10)
        self.t["keys"][0]["valid_until"] = self.asof
        self.expect("KEY_EXPIRED")

    def test_semantic_and_exact_bytes(self):
        body = self.body["claim"]
        data = json.dumps(body, separators=(",", ":")).encode()
        pin = self.stage({"claim": signed(self.keys["vendor"], data)})
        self.expect("CLAIM_BINDING_MISMATCH", pin=pin)
        self.receipt["claim_payload_sha256"] = digest(data)
        self.expect(
            "POLICY_SATISFIED",
            VERIFIED,
            pin=self.stage({"claim": signed(self.keys["vendor"], data)}),
        )

    def test_unauthorized_time_basis_invalid_version_and_type(self):
        self.p["revision"] = True
        self.expect("INPUT_INVALID")
        self.p["revision"] = 1
        for value in ("unknown", "", "1.*", "1.0.0-1ubuntu", "01.0.0"):
            self.p["version"] = value
            self.expect("VERSION_UNKNOWN")
        self.p["version"] = "1.0.0"
        self.p["time_basis"] = "guess"
        self.expect("POLICY_INVALID")

    def test_missing_mandatory_records(self):
        for slot, code in (
            ("claim", "CLAIM_MISSING"),
            ("sbom", "SBOM_MISSING"),
            ("build", "PROVENANCE_MISSING"),
        ):
            body = self.body.pop(slot)
            self.expect(code)
            self.body[slot] = body

    def test_authenticated_subject_mismatch_for_every_role(self):
        for slot, body in self.body.items():
            with self.subTest(slot=slot):
                target = body["subject"][0]["digest"]
                target["sha256"] = "f" * 64
                r = self.expect("ARTIFACT_DIGEST_MISMATCH")
                self.assertEqual(r["reason"]["slot"], slot)
                self.assertEqual(r["reason"]["layer"], "payload")
                self.assertTrue(r["authenticated"] and not r["authenticated"][-1]["accepted"])
                target["sha256"] = self.p["artifact_sha256"]

    def test_signed_test_binding_and_source_test(self):
        for field, value, code in (
            ("tested_sha256", "1" * 64, "ARTIFACT_DIGEST_MISMATCH"),
            ("target_kind", "source", "TEST_TARGET_INVALID"),
            ("claim_payload_sha256", "2" * 64, "CLAIM_BINDING_MISMATCH"),
            ("build_payload_sha256", "3" * 64, "BUILD_BINDING_MISMATCH"),
            ("environment", "different", "SCOPE_MISMATCH"),
            ("realm", "synthetic", "SCOPE_MISMATCH"),
            ("issue", "QA-OTHER", "SCOPE_MISMATCH"),
        ):
            with self.subTest(field=field):
                old = self.receipt[field]
                self.receipt[field] = value
                self.expect(code)
                self.receipt[field] = old

    def test_test_results(self):
        rows = self.receipt["results"]
        for key, value, code in (
            ("exit_code", False, "INPUT_INVALID"),
            ("exit_code", 1, "TEST_FAILED"),
            ("stdout", "unexpected", "TEST_FAILED"),
            ("outcome", "UNKNOWN", "TEST_FAILED"),
            ("expected", "other", "PLAN_MISMATCH"),
            ("args", ["3"], "PLAN_MISMATCH"),
        ):
            old = rows[0][key]
            rows[0][key] = value
            self.expect(code)
            rows[0][key] = old
        rows.pop()
        self.expect("COVERAGE_INVALID")

    def test_different_receipts(self):
        second = self.body["test-02"] = deepcopy(self.body["test-01"])
        second["predicate"]["run_id"] = "new"
        self.expect("POLICY_SATISFIED", VERIFIED)
        second["predicate"]["results"][0]["outcome"] = "FAIL"
        self.expect("TEST_FAILED")
        second["predicate"]["run_id"] = self.receipt["run_id"]
        self.expect("RECEIPT_CONFLICT")

    def test_invalid_payload(self):
        for raw in (b'{"a":1,"a":2}', b'{"x":1.0}', rb'{"x":"\ud800"}'):
            pin = self.stage({"sbom": signed(self.keys["inventory"], raw)})
            self.expect("INPUT_INVALID", pin=pin)

    def test_bounded_documents(self):
        pin = self.stage({"sbom": b" " * 1048577})
        self.expect("LIMIT_EXCEEDED", pin=pin)

    def test_invalid_claim_and_sbom(self):
        self.body["sbom"]["predicate"]["specVersion"] = "1.7"
        self.expect("UNSUPPORTED_FORMAT")
        self.body["claim"]["predicate"]["statements"][0]["status"] = "affected"
        self.expect("CLAIM_NOT_FIXED")
