# Standards and evidence scope

The standards adapter checks three authenticated statements about one owned release file. The reader also checks zero to four separate artifact-test receipts.
The question is whether each statement matches the reviewer's pinned expectations.
The examples concern a benign application and a private issue label. They contain
no vulnerability reproduction or instruction to run a target.

## Interface and trust boundary

`check_standard(role, body, p)` consumes the parsed, authenticated payload and
an independently validated policy. It returns a list of `(code, JSON_pointer)`
pairs. Pointers start at the Statement root. A missing member points to its
expected location. An extra member in a closed object points to that object,
so an arbitrary submitted name cannot enter diagnostics.

The caller must check the original signature bytes, signer authority, policy
pins, the release file hash, the pinned source digest and timestamp syntax, order and age. The reader checks the source digest in the signed record against policy. It never opens source files.
The adapter requires nonblank strings at the designated time paths. It never
reads a clock, opens files, fetches a URI, signs, verifies signatures or executes
code from evidence. An empty list means this adapter's checks passed. Release
approval and applicable test evidence require separate decisions.

## One statement, one output

The [in-toto Statement v1 contract](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
binds claims to subjects by digest. The local profile also requires one exact
versioned PURL as the subject name. For each role the following values apply.

| Statement path | Required value |
| --- | --- |
| `/_type` | `https://in-toto.io/Statement/v1` |
| `/subject` | One descriptor with only `name` and `digest` |
| `/subject/0/name` | `p.product`, e.g. `pkg:generic/rowtotals@1.0.0` |
| `/subject/0/digest/sha256` | `p.artifact_sha256`, the release file's digest |
| `/predicateType` | The exact role URI below |
| `/predicate` | A JSON object for that role |

All digest maps contain one named algorithm. Policy values are compared
exactly, including type. The adapter never substitutes tags, comparable version
ranges or the source digest for the release bytes. It checks the two type
identifiers before assigning any semantics to the payload. A digest mismatch
in the subject and another inside the predicate are reported separately.

The [in-toto extension rules](https://github.com/in-toto/attestation/blob/main/spec/v1/README.md#parsing-rules)
allow additive metadata. Unrelated Statement-level and SLSA record extensions
are ignored. This local profile restricts resource descriptors, digest maps,
external build parameters and the two other predicate formats to the fields
listed here. Other documents can be valid under the upstream standards and
still fall outside this profile. This is a field-level adapter, with no claim
of full schema validation or certification.

## Claim · OpenVEX v0.2.0

Use `https://openvex.dev/ns` as both `predicateType` and `predicate.@context`.
The [tagged specification](https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md#document-struct-fields)
fixes that context. The [attestation examples at the same tag](https://github.com/openvex/spec/blob/v0.2.0/ATTESTING.md#the-vex-product-and-the-attestations-subject)
show different predicate identifiers. This profile chooses the context URI,
rejects `text/vex` and always uses Statement v1.

* `@id`, `author` and positive integer `version` match `claim_id`, `author`
  and `claim_version`. This version tracks the VEX document revision.
* The one statement inherits `/predicate/timestamp` from its document.
  An overriding timestamp or additional statement is outside this profile.
* `statements[0].vulnerability.name` equals the private policy `issue`.
  The [status](https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md#status-labels)
  must be exactly `fixed`. This is the author's assertion.
* The sole [product](https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md#product-data-structure)
  repeats `product` in `@id` and `artifact_sha256` in `hashes["sha-256"]`.
  The adapter requires both even when the upstream format allows inheritance.

## Build · SLSA Build Provenance v1

Use `https://slsa.dev/provenance/v1`. The [SLSA v1.2 format](https://slsa.dev/spec/v1.2/build-provenance)
retains that v1 URI. In line with [SLSA verification guidance](https://slsa.dev/spec/v1.2/verifying-artifacts),
the policy identifies both the builder and the expected build definition.

| Field under `predicate` | Local requirement |
| --- | --- |
| `buildDefinition.buildType` | `build_type`, identifying this parameter contract |
| `buildDefinition.externalParameters` | Exactly `source = source_uri`, `platform = platform` and `releaseId = release_id` |
| `buildDefinition.resolvedDependencies` | One descriptor with `uri = source_uri` and `digest.sha256 = source_sha256` |
| `runDetails.builder.id` | `builder` |
| `runDetails.metadata` | Both `startedOn` and `finishedOn` |

The external parameters are specific to the local build type. SLSA does
not prescribe their names. The source URI maps directly to the dependency
URI. A matching record describes the claimed build and its selected input.
It cannot establish dependency completeness, a SLSA level, publication or
the outcome of a release test.

## SBOM · CycloneDX 1.6 JSON

Use `https://cyclonedx.org/bom`, the type URI in the
[in-toto CycloneDX predicate definition](https://github.com/in-toto/attestation/blob/main/spec/predicates/cyclonedx.md).
Its historical example uses a version suffix. This profile fixes the version
inside the predicate using the [CycloneDX 1.6 JSON schema](https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json).

* Require `bomFormat = "CycloneDX"`, `specVersion = "1.6"` and integer
  `version = 1`. The last field is the local BOM revision.
* Require `/predicate/metadata/timestamp` and `metadata.component`.
  The component has `type = "application"` and exact `name`, `version`
  and `purl` from policy `name`, `version` and `product`.
* The sole entry in the component's `hashes` array has `alg = "SHA-256"`
  and `content = artifact_sha256`. Neither a nested component nor a BOM
  identifier qualifies. This minimal document identifies the application
  and makes no assertion about completeness or component safety.

## Interpretation and tests

`INPUT_INVALID` identifies missing fields, wrong types and invalid cardinality.
`UNSUPPORTED_FORMAT` marks an unsupported type, version, algorithm or field set.
`SCOPE_MISMATCH` covers PURL or platform differences. A release hash mismatch
is `ARTIFACT_DIGEST_MISMATCH`. The role-specific mismatches are
`CLAIM_BINDING_MISMATCH`, `CLAIM_NOT_FIXED`, `BUILD_MISMATCH` and `SBOM_MISMATCH`.

`tools.standard_examples.make_standard(role, p, started, finished)` returns
a new unsigned Statement. Only the build uses `started`. Each role uses
`finished` for its own completion or issue time. Use distinct times as appropriate.
The fixture constructor is separate from the installed adapter.

From the project root with its environment active, run
`PYTHONPATH=src python -B -m unittest tests.test_standards`.
These tests cover local structural and semantic checks, including source
substitution and misplaced child hashes. They do not test signatures or time.
