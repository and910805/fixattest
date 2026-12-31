# Owned evidence profile v1

The reader evaluates a single immutable release file for one ordinary regression claim. The policy pins the release record and plan together. After the optional producer exercise, compare the generated examples/current/review/policy.json and trust.json with the output of `./demo.sh json`. The example has no authority over local reviews.

## Inputs

Every option in the [CLI](../README.md) is mandatory once. Directories are relative, at most 1,024 ASCII characters with up to 32 slash-separated components of 1–255 characters from letters, digits, dot, underscore and hyphen. Dot and double-dot components are prohibited. The trusted working directory and all mounts must be stable. Only the following file names are allowed.

| Root | File | Role and binding |
|---|---|---|
| review | policy.json | SHA-256 of exact bytes must equal the reviewer-selected pin |
| review | trust.json | Exact SHA-256 pinned by policy |
| case | artifact.bin | Opaque positive-size file with expected SHA-256 and length |
| case | build.dsse.json | Builder, SLSA build record |
| case | claim.dsse.json | Vendor, OpenVEX declaration |
| case | sbom.dsse.json | Inventory signer, CycloneDX root application |
| case | test-01.dsse.json through test-04.dsse.json | Zero to four authorized artifact-test records |

Policy inventory slots are the envelope filenames without `.dsse.json`. Each slot and digest must be unique. Sorted slot names are stable even across gaps. The actual envelope set must exactly match the policy. At least build, claim and sbom are mandatory. All pinned receipts must independently meet the plan. A signed failure blocks a matching success. A missing pinned slot blocks every positive outcome. A deliberately empty test set may qualify for declaration only. Before pinning, an issuer may omit records. Detecting such omissions requires external knowledge.

Documents are bounded UTF-8 JSON objects. Reject BOM, malformed encoding, duplicate names, fractions, exponents, nonfinite values, negative zero, integers outside ±9,007,199,254,740,991, lone surrogates and noncharacters. Key and value spelling is preserved. Integer 1 differs from true. No Unicode normalization is performed. Null cannot satisfy a required value. Canonicalization uses RFC 8785 for report output only, followed by LF. Every input hash and DSSE payload check uses original bytes. Document and memory limits appear in [SECURITY](../SECURITY.md).

## Reviewer authority

The executable [schema definitions](../src/fixattest/contracts.py) and [semantic checks](../src/fixattest/trust.py) close the policy and trust objects. Digests are lowercase SHA-256 hex. IDs are nonempty printable ASCII up to 256 characters with no spaces. Labels permit spaces. Positive integers exclude booleans. Times are exactly `YYYY-MM-DDThh:mm:ssZ` with a valid Gregorian calendar date.

- `owned-policy/1` requires id, positive revision, realm, valid_from, valid_until, time_basis, max_age_s, trust_sha256, inventory and the identity and plan fields below. The revision is informational outside an external reviewer ledger. A pin covers the entire policy. It authenticates no one by itself.
- Exact identity uses name, version, product, platform, issue, release_id, artifact_sha256 and size. Product must be `pkg:generic/<name>@<version>`. Name is a lower-case alphanumeric followed by up to 62 lower-case alphanumerics, dots or hyphens. Each of the three decimal version components has one to nine digits, without leading zeros. No sorting, tags, version ranges, component substitution, vendor backport inference or distribution suffixes. Unsupported versions do not qualify.
- The issue is a private uppercase `QA-` label. Set source_uri, source_sha256, builder, build_type, author, claim_id and positive claim_version. URI-shaped strings are compared literally, never fetched. The reader compares the source reference to signed provenance. Independent source review is external.
- The plan selects one environment and an ordered required list of 1–32 unique IDs with 1–32 argument labels and one expected output label each. It is data. No plan invokes a command. The receipt commits to its explicit inputs and expectations. The reviewer pin binds the exact plan and envelope set.
- `owned-trust/1` holds realm, snapshot_at, expires_at and exactly four keys. Each key has a role, id, principal, scheme `ed25519`, public_hex for a 32-byte public key, valid_from, valid_until and a mandatory Boolean revoked flag. IDs, principals and public key bytes must each be distinct. Vendor principal equals author. Builder principal equals builder. The other principals are fixed by their inventory and tester roles in the pinned snapshot. Any revoked or expired key invalidates this profile, even without a test. Rotate via a new reviewed snapshot and pin. No online refresh.
- `owned-example` is dedicated to RowTotals and its reserved claim URI prefix. `owned-local` rejects that name, prefix and historical example key fingerprints and the example- key ID prefix. It accepts only reviewer-controlled QA cases. The example generator cannot issue a local profile. New identities generated elsewhere still require a real approval process. No production mode exists.

## Authentication, times and test record

Every envelope contains one signature, standard padded base64 and `application/vnd.in-toto+json`. The reader uses [securesystemslib](https://github.com/secure-systems-lab/securesystemslib) for [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md). It requires exactly one successful trusted key across the snapshot and authorizes the verified record. An optional keyid is a lookup hint only. Review [standard predicate mappings](STANDARDS.md) for field-level bindings and extension behavior.

Times have second precision. Equality is allowed at event boundaries. Policy and keys cover the review instant on half-open intervals. Build starts at or after policy valid_from. Build completes before or at the declaration and BOM times. Testing starts no earlier than both build completion and claim time. Each interval is ordered, covered by its role key and ends by snapshot_at. Snapshot must be at or before as-of, and as-of strictly before expires_at. Event end and snapshot ages may equal the respective positive `max_age_s` limits for build, claim, sbom, test and snapshot. The policy validity window must cover events even for a retrospective review. Only signer_asserted and witness_required are recognized. No independent witness is implemented. Witness-required policies fail closed.

The private test predicate type is `https://example.invalid/attestation/owned-qa/v1` inside in-toto Statement v1. The one subject uses the same generic PURL and SHA-256 as the policy. The predicate contains realm, issue, release_id, platform, environment, target_kind set to artifact, tested_sha256, claim_payload_sha256, build_payload_sha256, run_id, started_at, finished_at and ordered results. Both payload hashes refer to decoded Statement bytes. The BOM binds separately through the policy and subject. Each result repeats the planned id, args and expected string, then supplies stdout, integer exit_code and outcome. Success requires matching stdout, zero and PASS. The producer removes one terminal LF only after checking exact stdout and empty stderr. The reader cannot observe execution or infer omitted output. Duplicate run IDs fail. A source-level result cannot stand in for a file-level result.

## Error priority and trace

The first failed prerequisite determines the reason. After failure, later checks are unassessed. Within a step, objects follow schema order. Closed objects check unexpected names first. Arrays use index order. A malformed document cannot be interpreted as an absent receipt.

1. Check runtime and isolated launcher, then syntax and all arguments before any evidence access. Invalid invocation exits 64. A runtime, unexpected I/O or output failure exits 70. Discard incomplete output on signals or failures. A runtime failure can preclude any decision.
2. Collect both roots and their allowed entries. Observable unsafe input, changes or limits return 20 at snapshot. Read review files first, then artifact, claim, build, BOM and numbered receipts. Missing named members are evaluated after collection. Missing or unreadable root directories are read errors.
3. Policy existence, raw pin, parsing, schema, realm, validity and semantics precede trust existence, raw pin, schema, time and role checks. Then match artifact presence, SHA-256 and length.
4. Compare actual and expected envelopes by sorted slot. Check missing member, extra member and wrong hash for each slot. Then require build, claim and sbom in that order.
5. Process build, claim, sbom and numbered tests in order. Parse the envelope, verify and authorize, parse the original payload, validate type and role bindings, check time. The first standard-adapter error is emitted. A signature can be valid while a payload is rejected.
6. Block a required missing witness. If every other check passed, no test gives exit 10. One to four accepted tests give exit 0. Other evidence failures give exit 20. Report serialization and writes must also succeed.

The `owned-report/1` JSON includes tool name (FixAttest), reader version, realm, non-production flag, time limitations, policy pin, dependency lock, observed input sizes and hashes, scope when available, checks, authenticated keys and raw payload hashes, decision, guidance and one reason. Reason slot names are fixed. The layer distinguishes document, envelope and payload. The empty JSON pointer means the root. Each authenticated entry records whether its semantic and time checks also succeeded. Hashes of a complete report include its final LF. Run `python -B -m tests.scenarios` after creating the example.
