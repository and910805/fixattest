"""Narrow policy checks on already authenticated in-toto Statement v1 objects."""

from dataclasses import dataclass


STATEMENT = "https://in-toto.io/Statement/v1"
PREDICATE_TYPES = {
    "claim": "https://openvex.dev/ns",
    "build": "https://slsa.dev/provenance/v1",
    "sbom": "https://cyclonedx.org/bom",
}

_UNSUPPORTED = "UNSUPPORTED_FORMAT"
_SCOPE = "SCOPE_MISMATCH"
_DIGEST = "ARTIFACT_DIGEST_MISMATCH"
_CLAIM = "CLAIM_BINDING_MISMATCH"
_BUILD = "BUILD_MISMATCH"
_SBOM = "SBOM_MISMATCH"
_TIME = object()


@dataclass(frozen=True)
class _Expected:
    value: str | int
    mismatch: str


@dataclass(frozen=True)
class _Extensible:
    """in-toto and SLSA ignore unrelated extension fields."""

    fields: dict


def _claim(p):
    return {
        "@context": _Expected(PREDICATE_TYPES["claim"], _UNSUPPORTED),
        "@id": _Expected(p["claim_id"], _CLAIM),
        "author": _Expected(p["author"], _CLAIM),
        "version": _Expected(p["claim_version"], _CLAIM),
        "timestamp": _TIME,
        "statements": [
            {
                "vulnerability": {"name": _Expected(p["issue"], _CLAIM)},
                "products": [
                    {
                        "@id": _Expected(p["product"], _SCOPE),
                        "hashes": {"sha-256": _Expected(p["artifact_sha256"], _DIGEST)},
                    }
                ],
                "status": _Expected("fixed", "CLAIM_NOT_FIXED"),
            }
        ],
    }


def _build(p):
    return _Extensible(
        {
            "buildDefinition": _Extensible(
                {
                    "buildType": _Expected(p["build_type"], _BUILD),
                    # These are the complete external inputs of the local build type.
                    "externalParameters": {
                        "source": _Expected(p["source_uri"], _BUILD),
                        "platform": _Expected(p["platform"], _SCOPE),
                        "releaseId": _Expected(p["release_id"], _BUILD),
                    },
                    "resolvedDependencies": [
                        {
                            "uri": _Expected(p["source_uri"], _BUILD),
                            "digest": {"sha256": _Expected(p["source_sha256"], _BUILD)},
                        }
                    ],
                }
            ),
            "runDetails": _Extensible(
                {
                    "builder": _Extensible({"id": _Expected(p["builder"], _BUILD)}),
                    "metadata": _Extensible({"startedOn": _TIME, "finishedOn": _TIME}),
                }
            ),
        }
    )


def _sbom(p):
    return {
        "bomFormat": _Expected("CycloneDX", _UNSUPPORTED),
        "specVersion": _Expected("1.6", _UNSUPPORTED),
        "version": _Expected(1, _SBOM),
        "metadata": {
            "timestamp": _TIME,
            "component": {
                "type": _Expected("application", _SBOM),
                "name": _Expected(p["name"], _SBOM),
                "version": _Expected(p["version"], _SBOM),
                "purl": _Expected(p["product"], _SCOPE),
                "hashes": [
                    {
                        "alg": _Expected("SHA-256", _UNSUPPORTED),
                        "content": _Expected(p["artifact_sha256"], _DIGEST),
                    }
                ],
            },
        },
    }


def _compare(value, rule, path, errors):
    """Walk the fixed contract only. Never include submitted names in pointers."""
    if rule is _TIME:
        # Calendar validity, ordering and age belong to the time evaluator.
        if type(value) is not str or not value.strip():
            errors.append(("INPUT_INVALID", path))
    elif isinstance(rule, _Expected):
        if type(value) is not type(rule.value):
            errors.append(("INPUT_INVALID", path))
        elif value != rule.value:
            errors.append((rule.mismatch, path))
    elif isinstance(rule, list):
        if type(value) is not list or len(value) != 1:
            errors.append(("INPUT_INVALID", path))
        else:
            _compare(value[0], rule[0], path + "/0", errors)
    else:
        if type(value) is not dict:
            errors.append(("INPUT_INVALID", path))
            return
        if isinstance(rule, _Extensible):
            rule = rule.fields
        elif any(key not in rule for key in value):
            errors.append((_UNSUPPORTED, path))
        for key, child in rule.items():
            pointer = path + "/" + key
            if key not in value:
                errors.append(("INPUT_INVALID", pointer))
            else:
                _compare(value[key], child, pointer, errors)


def check_standard(role: str, body: dict, p: dict) -> list[tuple[str, str]]:
    """Compare one verified Statement with a validated policy, without I/O.

    Empty means these structural and identity checks passed. The caller still
    checks signature authority, time, local file digests and evidence completeness.
    """
    if type(role) is not str or role not in PREDICATE_TYPES:
        return [(_UNSUPPORTED, "/predicateType")]
    # A foreign predicate has no local semantics. Do not report e.g. a
    # missing VEX status when a different kind of Statement was supplied.
    errors = []
    header = _Extensible(
        {
            "_type": _Expected(STATEMENT, _UNSUPPORTED),
            "predicateType": _Expected(PREDICATE_TYPES[role], _UNSUPPORTED),
        }
    )
    _compare(body, header, "", errors)
    if errors:
        return errors
    predicate = {"claim": _claim, "build": _build, "sbom": _sbom}[role](p)
    contract = _Extensible(
        {
            "subject": [
                {
                    "name": _Expected(p["product"], _SCOPE),
                    "digest": {"sha256": _Expected(p["artifact_sha256"], _DIGEST)},
                }
            ],
            "predicate": predicate,
        }
    )
    _compare(body, contract, "", errors)
    return errors
