"""Unsigned, in-memory examples for the owned application only."""


def make_standard(role: str, p: dict, started: str, finished: str) -> dict:
    """Build a Statement. The caller supplies identity, timestamps and signing."""
    if role == "claim":
        predicate_type = "https://openvex.dev/ns"
        predicate = {
            "@context": predicate_type,
            "@id": p["claim_id"],
            "author": p["author"],
            "timestamp": finished,
            "version": p["claim_version"],
            "statements": [
                {
                    "vulnerability": {"name": p["issue"]},
                    "products": [
                        {
                            "@id": p["product"],
                            "hashes": {"sha-256": p["artifact_sha256"]},
                        }
                    ],
                    "status": "fixed",
                }
            ],
        }
    elif role == "build":
        predicate_type = "https://slsa.dev/provenance/v1"
        predicate = {
            "buildDefinition": {
                "buildType": p["build_type"],
                "externalParameters": {
                    "source": p["source_uri"],
                    "platform": p["platform"],
                    "releaseId": p["release_id"],
                },
                "resolvedDependencies": [
                    {
                        "uri": p["source_uri"],
                        "digest": {"sha256": p["source_sha256"]},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": p["builder"]},
                "metadata": {"startedOn": started, "finishedOn": finished},
            },
        }
    elif role == "sbom":
        predicate_type = "https://cyclonedx.org/bom"
        predicate = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": finished,
                "component": {
                    "type": "application",
                    "name": p["name"],
                    "version": p["version"],
                    "purl": p["product"],
                    "hashes": [{"alg": "SHA-256", "content": p["artifact_sha256"]}],
                },
            },
        }
    else:
        raise ValueError("unsupported standard role")
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": p["product"], "digest": {"sha256": p["artifact_sha256"]}}],
        "predicateType": predicate_type,
        "predicate": predicate,
    }
