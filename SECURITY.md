# FixAttest security policy · 1.0.0rc2

**Non-production evaluation only.** Use authorized, self-owned or synthetic QA material. Avoid real vulnerability records, employer systems, production hosts and unrelated private data.

## Report a security concern privately

Use GitHub private vulnerability reporting for concerns about FixAttest itself. This channel does not accept submissions for software review or verification of third-party fixes.

1. Sign in to GitHub and open [and910805/fixattest](https://github.com/and910805/fixattest).
2. Choose **Security → Advisories → Report a vulnerability**. The tab may appear as **Security and quality**, sometimes under the repository navigation dropdown. You can also open [Advisories](https://github.com/and910805/fixattest/security/advisories) directly.
3. Review the policy above the form. Include the FixAttest version, expected and observed behavior, relevant reason code and potential impact. Use only a minimal synthetic example. Check the content before selecting **Submit report**.

**Never post sensitive details in a public issue, discussion, pull request or comment.** Even in a private report, do not submit personal or employer data, credentials, keys, real artifacts, signed receipts, raw logs or private reports. Do not test live systems. Private reporting does not guarantee a response time.

The button is available only when private vulnerability reporting is enabled and your account can use it. If it is missing, withhold all details. If issues are open, ask only for a private reporting contact, without describing the concern. Wait for a maintainer to confirm a private channel before sharing a sanitized report. See [GitHub’s reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).

## Assumptions

The reviewer controls the interpreter, installed environment, PATH, source and wheel verification, snapshot roots, working directory, mount topology, policy digest and review time. Run unprivileged and offline. The host must independently provide a stable local read-only snapshot without unexpected bind mounts or concurrent writers. Neither a path nor a device number can prove these properties. Never run any setup script from a submitted directory.

The policy pin commits to bytes. Authorization, recency and custody are separate decisions. Require four distinct public keys, principals and identifiers and independently confirm who controls them. Snapshot revocation checks cannot detect subsequent changes, rollback, collusion, false claims or omissions before the inventory was pinned. The verifier has no external timestamp, revocation service or history. A required independent witness blocks acceptance. Only signer-asserted time is available.

## Defensive limits

The reader uses relative paths, directory descriptors, fixed filenames and no-follow opens. It rejects links, nonregular files, visible device changes at leaf files and observed changes. It does not unpack the artifact, interpret commands or fetch identifiers. It bounds artifacts to 256 MiB, individual JSON files to 1 MiB, aggregate JSON to 8 MiB, document nesting to 24 and JSON values to 20,000. The launcher requests an address-space ceiling of at most 256 MiB, disables core dumps and sets a 30-second alarm. Use additional process supervision when required.

Keep the complete report and exit code together. Signals, truncation, invalid JSON, unexpected versions and mismatched exits invalidate the result. Reports can identify a project by digest, time, scope or signer labels even when paths and raw evidence are omitted. Store them privately. No telemetry, persistent report cache or automated disclosure is implemented.

## Isolation exercise

The optional Linux test stages seven fixed example inputs in a private tmpfs and remounts it read-only. Its libseccomp filter blocks selected socket, process creation, asynchronous I/O and write operations for the reader. Runtime directories are read-only. The host-side harness verifies input hashes and the decision. This check provides neither full syscall tracing nor proof of host disconnection. It is separate from the verifier. No fallback with weaker controls is attempted.

The developer tools create temporary files and can execute only the explicitly owned arithmetic exercise as a test artifact. They are outside the installed reader. Keep the environment used for builds, demonstrations and tests separate from submitted records.
