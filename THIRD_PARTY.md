# External dependency inventory

This source archive references nine separately provisioned Python wheels. No wheel, copied dependency source or native runtime is included. [SPDX 2.3 JSON](dependencies.spdx.json) records exact filenames, original download URLs, SHA-256 values, upstream projects, package-level expressions and dependency roles. The [runtime](requirements.lock) and [build](build.lock) pins cover Linux x86-64 and CPython 3.12.

| Project and release | Source | Use | Primary terms | Notice-related files |
|---|---|---|---|---:|
| [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) | [upstream](https://github.com/python-cffi/cffi) | runtime | MIT-0 | 1 |
| [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/) | [upstream](https://github.com/pyca/cryptography/) | runtime | Apache-2.0 OR BSD-3-Clause | 3 |
| [packaging 26.4](https://pypi.org/project/packaging/26.4/) | [upstream](https://github.com/pypa/packaging) | build | Apache-2.0 OR BSD-2-Clause | 3 |
| [pip 26.3](https://pypi.org/project/pip/26.3/) | [upstream](https://github.com/pypa/pip) | build | MIT | 42 |
| [pycparser 3.12](https://pypi.org/project/pycparser/3.12/) | [upstream](https://github.com/eliben/pycparser) | runtime | BSD-3-Clause | 1 |
| [rfc8785 0.1.4](https://pypi.org/project/rfc8785/0.1.4/) | [upstream](https://github.com/trailofbits/rfc8785.py) | runtime | Apache-2.0 | 1 |
| [securesystemslib 1.6.0](https://pypi.org/project/securesystemslib/1.6.0/) | [upstream](https://github.com/secure-systems-lab/securesystemslib) | runtime | MIT | 2 |
| [setuptools 84.2.1](https://pypi.org/project/setuptools/84.2.1/) | [upstream](https://github.com/pypa/setuptools) | build | MIT | 17 |
| [wheel 0.48.0](https://pypi.org/project/wheel/0.48.0/) | [upstream](https://github.com/pypa/wheel) | build | MIT | 1 |

The file count includes license, copying, authorship, copyright and NOTICE files, including duplicated or vendored copies. It is not a count of independent licenses. Each wheel was checked against its PyPI version JSON and examined for distribution metadata, referenced license files and embedded notices. The rfc8785 expression comes from the included Apache 2.0 license text. Other primary expressions come from License-Expression metadata.

## Exceptions to retain in any separate redistribution review

- setuptools includes `setuptools/config/NOTICE` and `setuptools/config/_validate_pyproject/NOTICE`. They identify validate-pyproject schema and generated material under MPL-2.0 and fastjsonschema material under BSD-3-Clause. Retain both notices and examine file-specific obligations.
- pip carries separate vendor licenses in its distribution metadata and package tree. The primary MIT label does not describe every bundled work. securesystemslib also includes a vendored Ed25519 license under CC0-1.0. cffi identifies exceptions in its license text.
- cryptography and packaging offer alternative licenses. Keep the applicable texts. The [cryptography wheel documentation](https://cryptography.io/en/51.0.1/installation/#static-wheels) describes static linking. No complete legal or native-component inventory is claimed for OpenSSL, libffi or other compiled dependencies.
- Python, ensurepip, shell, coreutils and the optional Bubblewrap and libseccomp host tools are prerequisites outside the wheel inventory. No rights to redistribute them are inferred.

The offline checker compares supplied wheel hashes, the locks, runtime metadata and SPDX references. It does not access the network. Upstream provenance, detailed transitive license review and any future binary redistribution need separate approval.
