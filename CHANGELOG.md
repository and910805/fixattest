# Change history

## 1.0.0rc2 · Source release preview

- Use FixAttest as the project name, `fixattest` as the command and Python package, and include the tool name in reports. Retain non-production and independent-time warnings.
- License original work under Apache-2.0 and include license and attribution files with the source and built wheel. The source archive excludes binaries, wheels, generated evidence, historical runs, signing keys, CI and deployment configuration.
- Recreate the ordinary QA example locally with disposable keys. Reserve the example key ID prefix for that realm and reject prior example keys by fingerprint.
- Check external build and runtime wheels against exact locks and a package-level SPDX inventory. Rebuild the application twice and verify the expected wheel hash before installation.
- Add a source-only manifest check, a deterministic archive builder and a three-case interpretation exercise.

## 1.0.0rc1 · Earlier private prototype

The earlier prototype established the file-only reader, signed record checks, explicit inventory, pinned trust snapshot, canonical report and three decisions. It also included offline dependencies and frozen example records. Those materials remain outside this source preview. Existing example material cannot establish local-review authority.

No production release is declared.
