"""Semantic checks only. These constructed Statements carry no signatures."""

from copy import deepcopy
import unittest

from fixattest.standards import check_standard
from tools.standard_examples import make_standard


POLICY = {
    "product": "pkg:generic/rowtotals@1.0.0",
    "version": "1.0.0",
    "issue": "OWNED-COUNT-01",
    "artifact_sha256": "a" * 64,
    "source_sha256": "b" * 64,
    "source_uri": "https://example.invalid/owned/source",
    "builder": "https://example.invalid/owned/builder",
    "build_type": "https://example.invalid/owned/build/v1",
    "author": "Example owner",
    "claim_id": "https://example.invalid/owned/claim/1",
    "claim_version": 1,
    "platform": "linux-amd64",
    "name": "rowtotals",
    "release_id": "owned-release-1",
}
START = "2026-01-10T10:00:00Z"
END = "2026-01-10T10:01:00Z"
ROLES = ("claim", "build", "sbom")
INVALID = "INPUT_INVALID"
FORMAT = "UNSUPPORTED_FORMAT"
DIGEST = "ARTIFACT_DIGEST_MISMATCH"
SCOPE = "SCOPE_MISMATCH"
CLAIM = "CLAIM_BINDING_MISMATCH"
BUILD = "BUILD_MISMATCH"
SBOM = "SBOM_MISMATCH"


def _body(role):
    return make_standard(role, POLICY, START, END)


def _locations(obj, path=""):
    """Only static fixture keys are traversed. None require pointer escaping."""
    if type(obj) in (list, dict):
        for key, value in enumerate(obj) if type(obj) is list else obj.items():
            pointer = f"{path}/{key}"
            yield obj, key, pointer
            yield from _locations(value, pointer)


class StandardTests(unittest.TestCase):
    def test_examples_and_purity(self):
        for role in ROLES:
            policy = deepcopy(POLICY)
            body = make_standard(role, policy, START, END)
            original = deepcopy(body)
            self.assertEqual(check_standard(role, body, policy), [])
            self.assertEqual(body, original)
            self.assertEqual(policy, POLICY)
        self.assertEqual(_body("claim")["predicate"]["timestamp"], END)
        self.assertEqual(_body("sbom")["predicate"]["metadata"]["timestamp"], END)
        self.assertEqual(
            _body("build")["predicate"]["runDetails"]["metadata"],
            {"startedOn": START, "finishedOn": END},
        )

    def test_all_required_fields_missing_or_null(self):
        for role in ROLES:
            body = _body(role)
            for parent, key, pointer in list(_locations(body)):
                original = parent[key]
                with self.subTest(role=role, pointer=pointer, case="null"):
                    parent[key] = None
                    self.assertIn((INVALID, pointer), check_standard(role, body, POLICY))
                    parent[key] = original
                if type(parent) is dict:
                    with self.subTest(role=role, pointer=pointer, case="missing"):
                        del parent[key]
                        self.assertIn((INVALID, pointer), check_standard(role, body, POLICY))
                        parent[key] = original

    def test_reject_zero_or_multiple_subjects_dependencies_and_targets(self):
        for role in ROLES:
            body = _body(role)
            for parent, key, pointer in list(_locations(body)):
                original = parent[key]
                if type(original) is list:
                    for bad in ([], original + original):
                        with self.subTest(role=role, pointer=pointer, count=len(bad)):
                            parent[key] = bad
                            self.assertIn((INVALID, pointer), check_standard(role, body, POLICY))
                            parent[key] = original

    def test_role_and_format_confusion(self):
        self.assertEqual(check_standard("unknown", {}, POLICY), [(FORMAT, "/predicateType")])
        self.assertEqual(check_standard("claim", [], POLICY), [(INVALID, "")])
        with self.assertRaises(ValueError):
            _body("unknown")
        for role in ROLES:
            body = _body(role)
            for other in ROLES:
                if other != role:
                    self.assertEqual(
                        check_standard(other, body, POLICY), [(FORMAT, "/predicateType")]
                    )
            body["_type"] = "https://in-toto.io/Statement/v0.1"
            self.assertIn((FORMAT, "/_type"), check_standard(role, body, POLICY))

    def test_subject_scope_and_distinct_digest_bindings(self):
        for role in ROLES:
            body = _body(role)
            subject = body["subject"][0]
            subject["name"] += "-other"
            subject["digest"]["sha256"] = POLICY["source_sha256"]
            self.assertEqual(
                check_standard(role, body, POLICY),
                [
                    (SCOPE, "/subject/0/name"),
                    (DIGEST, "/subject/0/digest/sha256"),
                ],
            )
        for role, path in (
            ("claim", "/predicate/statements/0/products/0/hashes/sha-256"),
            ("sbom", "/predicate/metadata/component/hashes/0/content"),
        ):
            body = _body(role)
            body["subject"][0]["digest"]["sha256"] = "c" * 64
            self._change(body, path, "d" * 64)
            self.assertEqual(
                check_standard(role, body, POLICY),
                [
                    (DIGEST, "/subject/0/digest/sha256"),
                    (DIGEST, path),
                ],
            )

    @staticmethod
    def _change(body, path, new):
        for parent, key, pointer in _locations(body):
            if path == pointer:
                parent[key] = new
                return
        raise AssertionError("unknown test pointer")

    def _reject_fields(self, role, fields):
        for path, value, code in fields:
            with self.subTest(role=role, pointer=path, value=value):
                body = _body(role)
                self._change(body, path, value)
                self.assertEqual(check_standard(role, body, POLICY), [(code, path)])

    def test_openvex_fixed_claim(self):
        st = "/predicate/statements/0"
        self._reject_fields(
            "claim",
            [
                ("/predicateType", "text/vex", FORMAT),
                ("/predicate/@context", "https://openvex.dev/ns/v0.2.0", FORMAT),
                ("/predicate/@id", "https://example.invalid/another", CLAIM),
                ("/predicate/author", "Different author", CLAIM),
                ("/predicate/version", True, INVALID),
                ("/predicate/version", "1", INVALID),
                ("/predicate/version", 2, CLAIM),
                (st + "/vulnerability/name", "OWNED-COUNT-02", CLAIM),
                (st + "/products/0/@id", "pkg:generic/rowtotals@1.0.1", SCOPE),
                (st + "/products/0/hashes/sha-256", "x", DIGEST),
                *(
                    (st + "/status", state, "CLAIM_NOT_FIXED")
                    for state in ("not_affected", "under_investigation", "affected", "FIXED")
                ),
            ],
        )
        body = _body("claim")
        body["predicate"]["statements"][0]["timestamp"] = START
        self.assertIn((FORMAT, st), check_standard("claim", body, POLICY))

    def test_slsa_builder_source_and_parameter_binding(self):
        base = "/predicate/buildDefinition"
        params = base + "/externalParameters"
        deps = base + "/resolvedDependencies/0"
        self._reject_fields(
            "build",
            [
                ("/predicate/runDetails/builder/id", "https://example.invalid/other", BUILD),
                (base + "/buildType", "https://example.invalid/other", BUILD),
                (params + "/platform", "another-platform", SCOPE),
                (params + "/releaseId", "another-release", BUILD),
                (params + "/source", "https://example.invalid/other", BUILD),
                (deps + "/uri", "https://example.invalid/other", BUILD),
                (deps + "/digest/sha256", POLICY["artifact_sha256"], BUILD),
            ],
        )
        body = _body("build")
        body["predicate"]["buildDefinition"]["externalParameters"]["private/name"] = 1
        self.assertEqual(check_standard("build", body, POLICY), [(FORMAT, params)])

    def test_cyclonedx_document_and_application_are_distinct(self):
        component = "/predicate/metadata/component"
        self._reject_fields(
            "sbom",
            [
                ("/predicateType", "https://cyclonedx.org/bom/v1.6", FORMAT),
                ("/predicate/bomFormat", "other", FORMAT),
                ("/predicate/specVersion", "1.5", FORMAT),
                ("/predicate/version", True, INVALID),
                ("/predicate/version", 2, SBOM),
                (component + "/type", "library", SBOM),
                (component + "/name", "another-app", SBOM),
                (component + "/version", "NOASSERTION", SBOM),
                (component + "/purl", "pkg:generic/rowtotals@1.0.1", SCOPE),
                (component + "/hashes/0/alg", "sha256", FORMAT),
                (component + "/hashes/0/content", POLICY["source_sha256"], DIGEST),
            ],
        )
        # A matching child does not identify the outer application.
        body = _body("sbom")
        bom = body["predicate"]
        bom["components"] = [bom["metadata"].pop("component")]
        errors = check_standard("sbom", body, POLICY)
        self.assertIn((INVALID, component), errors)
        self.assertIn((FORMAT, "/predicate"), errors)

    def test_time_values_are_required_but_evaluated_externally(self):
        for role in ROLES:
            body = make_standard(role, POLICY, "opaque start", "opaque finish")
            self.assertEqual(check_standard(role, body, POLICY), [])
            self.assertTrue(check_standard(role, make_standard(role, POLICY, START, ""), POLICY))

    def test_unrelated_statement_and_slsa_extensions_cannot_supply_values(self):
        body = _body("build")
        body["extra"] = {"subject": body["subject"]}
        body["predicate"]["buildDefinition"]["extra"] = {"buildType": POLICY["build_type"]}
        self.assertEqual(check_standard("build", body, POLICY), [])
        del body["predicate"]["buildDefinition"]["buildType"]
        self.assertEqual(
            check_standard("build", body, POLICY),
            [(INVALID, "/predicate/buildDefinition/buildType")],
        )
