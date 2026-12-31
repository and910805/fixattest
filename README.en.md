# FixAttest

[繁體中文](README.md) · **English**

**FixAttest checks whether signed evidence for a claimed fix covers the exact release file in your hands.**

**1.0.0rc2 · Non-production release candidate · Linux x86-64 · Python 3.12 · Apache-2.0**

A release tag can stay the same while the bytes change. A test can pass against source before the release file exists. Even a valid signature can describe the wrong build. FixAttest helps a reviewer tell these cases apart by checking the file digest, who signed each record, what the test covered and which records the reviewer expected to see.

Use this release only with synthetic or self-owned, benign QA evidence. A policy match cannot prove that a vulnerability is absent or that a signed statement is true.

[Quick start](#quick-start) · [Decisions](#read-the-decision) · [Evidence contract](docs/CONTRACT.md) · [Tests](#tests-and-ci) · [Security](SECURITY.md)

> **Version note.** The bilingual documentation changes the source archive and wheel digests. To reproduce the published RC2, use its attached archive with its own manifest and lock files. Keep the copies separate.
>
> The original [RC2 release](https://github.com/and910805/fixattest/releases/tag/v1.0.0rc2) quick start passed on one Linux host. A later WSL2 Ubuntu 24.04 run lacked pip and ensurepip, so the original installation could not finish. With temporary virtual environments and the hash-verified pinned pip, all 109 regression tests passed and the original source archive and wheel were reproduced. The same operator ran both checks. Isolation and host disconnection were unverified on WSL.

## What the reviewer gets

| Situation | Decision | Why |
|---|---|---|
| The supplier declares a fix. The approved inventory lists no artifact test. | `DECLARED_FIXED` | The declaration is supported, but test coverage is missing. |
| The signed test covers the measured file, the approved plan and the exact claim and build records. | `VERIFIED_UNDER_POLICY` | All required checks pass for that file at the chosen time. |
| The release label matches, but the file has a different SHA-256. | `INSUFFICIENT_EVIDENCE` | The supplied file cannot inherit another build’s result. |

The first row assumes all other requirements passed. If a receipt **was** listed and has disappeared, the decision is `INSUFFICIENT_EVIDENCE`. That distinction helps a reviewer decide whether to request a new test or recover a missing record.

## Quick start

Start in a fresh, trusted copy of the source root. Verify the archive SHA-256 through an independent channel before extracting it. Preserve executable bits and LF line endings. Run the commands from the directory containing this README.

**Requirements** include Linux x86-64, glibc 2.34 or newer, CPython 3.12 with `venv`, `ensurepip` and pip, GNU coreutils and a POSIX shell. The example producer also needs Linux memfd sealing and `/proc/self/fd`. Use an unprivileged account. Keep submitted files outside the source tree.

### 1. Prepare dependencies

The source archive contains **no wheels**. Skip the download if an approved cache already exists at `../wheelhouse`. Otherwise, run this one networked step on a trusted preparation machine matching the target platform. Transfer the source and its sibling wheel directory to the offline host.

```sh
python3 -IB -m pip --isolated --disable-pip-version-check download \
  --index-url https://pypi.org/simple --only-binary=:all: --no-deps \
  --require-hashes -r build.lock -r requirements.lock -d ../wheelhouse
```

### 2. Build and install offline

```sh
sha256sum -c --quiet SOURCE.sha256
python3 -IB tools/check_dependencies.py ../wheelhouse
./bootstrap.sh ../wheelhouse
. .venv/bin/activate
fixattest --version
fixattest --help
```

Expect `1.0.0rc2`. Bootstrap creates a build environment in `.builder` and a runtime environment in `.venv`. It checks nine external wheels, builds the reader twice and verifies the result against [application.lock](application.lock). It never installs a submitted release. For later sessions, activate the existing environment. To retry a failed installation, use a fresh source copy.

### 3. Make a benign example

```sh
mkdir examples
python -B -m tools.make_example examples/current
./demo.sh
```

The separate developer tool builds **RowTotals**, a tiny integer-sum program, from fixed source. It checks the pinned bytes, runs the sums `1 + 2`, `0` and `-7 + 0 + 2`, then repeats the exercise after issuing the claim. Expected results are `3`, `0` and `-5`. It accepts a new output directory and no artifact or command argument. The installed reader never runs RowTotals.

The example file has 666 bytes and SHA-256 `a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979`. The text report includes these lines.

```text
OWNED EXAMPLE ONLY. One producer controls all roles.
No independent time witness. Signers assert event times.
The provider could omit unfavorable records before inventory pinning.
Different keys do not prove independent custody or truthful execution.
Ordinary QA evidence only. No vulnerability or production assurance.
VERIFIED_UNDER_POLICY  POLICY_SATISFIED
```

### 4. Inspect the exact invocation

The demo wrapper supplies the example’s own pin and historical review instant. Run its equivalent directly to see the canonical JSON report, then try five controlled variations.

```sh
fixattest verify --realm owned-example \
  --case examples/current/case --review examples/current/review \
  --policy-sha256 "$(cat examples/current/PIN)" \
  --as-of "$(cat examples/current/AS_OF)" --format json
python -B -m tests.scenarios
```

The scenario harness repeats each review twice. Look for the three decisions above plus `INVENTORY_MEMBER_MISSING` and `WITNESS_MISSING`. The harness succeeds when the reader returns the expected decisions, including the expected refusals. The example’s self-supplied pin is for demonstration only.

## How it works

```mermaid
flowchart TD
    P["Reviewer policy hash and UTC instant"] --> R["Check policy and trust snapshot"]
    K["Review directory: policy and role keys"] --> R
    F["Opaque release file"] --> H["Stream SHA-256 and byte count"]
    R --> I["Match file identity and pinned inventory"]
    H --> I
    S["Signed claim, build, BOM and test receipts"] --> I
    I --> V["Verify DSSE signatures and authorized roles"]
    V --> C["Check scope, time, receipt links and outcomes"]
    C --> O["Decision, reason and evidence hashes"]
```

The reader stops at the first failed prerequisite. Verification uses securesystemslib and cryptography over the original payload bytes. Only the output is canonicalized with RFC 8785. Identifiers in the records are compared as data. The reader never fetches URLs, unpacks artifacts or launches tests.

## Review existing QA evidence

The reviewer first establishes the expected release, plan, signing authorities, current revocation snapshot, inventory and review time. Obtain the policy hash independently. **Never replace that pin with one supplied by the submitter.** Use a trusted, immutable, local snapshot with two separate directories.

| Directory | Required files | Meaning |
|---|---|---|
| `approved/` | `policy.json`, `trust.json` | Reviewer-selected release, scope, ordered plan, signed-record inventory, freshness rules and role keys |
| `incoming/` | `artifact.bin` | The exact bytes under review, up to 256 MiB |
| `incoming/` | `claim.dsse.json`, `build.dsse.json`, `sbom.dsse.json` | Signed OpenVEX declaration, SLSA provenance and CycloneDX application metadata |
| `incoming/` | Zero to four `test-NN.dsse.json` files, numbered 01–04 | Signed outcomes for the artifact. Every listed record must be present and every supplied record must be listed. |

With the installed environment active, change to the trusted snapshot parent. Supply the approved SHA-256 and a UTC instant in the form `YYYY-MM-DDThh:mm:ssZ`. The following template requires your own authorized snapshot and reviewer-provided variables.

```sh
fixattest verify --realm owned-local --case incoming --review approved \
  --policy-sha256 "${REVIEWER_POLICY_SHA256:?independent pin required}" \
  --as-of "${REVIEW_UTC:?review time required}" --format json
```

The [field mappings](docs/STANDARDS.md) support a narrow in-toto Statement v1 profile with OpenVEX, SLSA provenance v1, CycloneDX 1.6 JSON and a separate [artifact-test receipt](docs/CONTRACT.md). A receipt binds the tested digest to the original claim and build payload hashes. A BOM identifies the root application. It cannot establish dependency completeness or test coverage.

## Read the decision

| Exit | Result | Reviewer action |
|---:|---|---|
| 0 | `VERIFIED_UNDER_POLICY` | Review the scope, signer custody and limitations before relying on it. |
| 10 | `DECLARED_FIXED` | Request a signed artifact-level receipt and a newly reviewed inventory. |
| 20 | `INSUFFICIENT_EVIDENCE` | Inspect the reason and indicated record. Resolve the discrepancy before another review. |
| 64 | Usage error | Correct the invocation. No decision was issued. |
| 70 | Operational error | Discard all output. Check the runtime, input access and output stream. |

Use `--format text` for a human summary or `--format json` for an `owned-report/1` document. Start with `status` and `primary_reason`. Follow `reason.slot`, `reason.layer` and `reason.pointer` to locate the issue. The `inputs` and `authenticated` arrays distinguish file hashes from signed payload hashes. An authenticated record may still fail a semantic check. Require complete output and a matching exit code. Discard truncated output or signal-terminated runs.

## Trust boundaries and limitations

- The `owned-example` generator controls all four disposable keys. `owned-local` requires a reviewer-controlled policy. No production trust roots are shipped. All JSON reports set `production_eligible` to `false`.
- Distinct keys do not establish independent custody. A signature authenticates a statement, while honest execution and plan quality require separate review.
- The selected instant can be historical. There is no independent timestamp, online revocation check or rollback detector. A required independent time witness always blocks acceptance.
- Inventory pinning can reveal a later deletion. It cannot reveal a record omitted before pinning.
- Only an exact generic PURL and three-part version are supported. The reader does not infer version ranges, distribution backports or component safety. A source-only test cannot stand in for a release-file test.
- Supply stable, read-only storage and controlled mount topology. Path checks cannot prove immutability or exclude same-device bind mounts. Protect reports because hashes and signer labels may identify a project.

## Tests and CI

From the source root after the quick start, with `.venv` active, run the local regression and reproducibility checks.

```sh
python -B -m unittest discover -v
.builder/bin/python -IB tools/build_wheel.py
python3 -IB tools/source_archive.py ../fixattest-rebuilt.tar.gz
```

Use an unused archive destination. The source builder reads only [the manifest](SOURCE.sha256) and its listed files. Rebuilding the same reviewed tree with the tested toolchain should reproduce the source archive. Issuing fresh evidence changes keys and timestamps. Replaying the same frozen inputs, policy pin and instant produces identical canonical JSON.

The optional Linux isolation test needs Bubblewrap, libseccomp, a merged-usr shell and permission to create a private read-only input mount.

```sh
python -B -m tests.isolated
```

For a private CI runner, use the same offline steps in a clean workspace with a trusted cache. Treat unsupported isolation checks as unverified. No hosted CI workflow or automatic publication is included. Independent operator reproduction, exhaustive system-call tracing and a human usability study remain open.

## Roadmap

1. Repeat the build and offline checks on a second independently controlled host.
2. Evaluate the reports with the [five-person interpretation exercise](docs/USABILITY.md).
3. Assess independent time, revocation freshness and record completeness before widening the assurance claims.

## Security and license

To report a security concern about FixAttest privately, open [and910805/fixattest](https://github.com/and910805/fixattest) and choose **Security → Advisories → Report a vulnerability**. GitHub may label the tab **Security and quality**. If the button is missing, follow [SECURITY.md](SECURITY.md). Never post sensitive details publicly or submit private data, credentials or real evidence files. Use only a minimal synthetic example.

Original FixAttest material is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [licensing scope](LICENSING.md), [third-party terms](THIRD_PARTY.md), the [SPDX inventory](dependencies.spdx.json) and [change history](CHANGELOG.md).
