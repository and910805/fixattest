"""Create only a fresh, self-controlled RowTotals example. No input files."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import resource

from securesystemslib.dsse import Envelope
from securesystemslib.signer import CryptoSigner
from fixattest.contracts import MIME, TEST_TYPE
from tools.owned_build import produce, CASES, VERSION, ARTIFACT_SHA256, SOURCE_SHA256
from tools.standard_examples import make_standard


def wire(value):
    return (json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode("ascii")


def digest(data):
    return sha256(data).hexdigest()


def stamp(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def signed(signer, payload):
    e = Envelope(payload, MIME, {})
    e.sign(signer)
    return wire(e.to_dict())


class FailedCheck(Exception):
    def __init__(self, preflight, results):
        super().__init__("Owned rebuild or regression check failed")
        self.observations = {"preflight": preflight, "after_claim": results}


def generate():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    start = stamp()
    expiry = stamp(7 * 86400)
    base = "https://example.invalid/rowtotals/"
    p = dict(
        schema="owned-policy/1",
        realm="owned-example",
        id="rowtotals-review",
        revision=1,
        valid_from=start,
        valid_until=expiry,
        time_basis="signer_asserted",
        max_age_s=dict(snapshot=86400, build=604800, claim=604800, sbom=604800, test=604800),
        name="rowtotals",
        version=VERSION,
        product="pkg:generic/rowtotals@" + VERSION,
        platform="linux-x86_64",
        issue="QA-SUM-01",
        release_id="rowtotals-" + VERSION,
        artifact_sha256=ARTIFACT_SHA256,
        source_uri=base + "source/1",
        source_sha256=SOURCE_SHA256,
        builder=base + "builder/1",
        build_type=base + "zip-store/1",
        author="RowTotals example owner",
        claim_id=base + "claims/sum",
        claim_version=1,
        environment="linux-x86_64-cpython-3.12-isolated",
        required=[dict(id=k, args=a, expected=e) for k, a, e in CASES],
    )
    signers = {}
    keys = []
    for role, principal in dict(
        vendor=p["author"], builder=p["builder"], tester="Example QA", inventory="Example inventory"
    ).items():
        kid = "example-" + role + "-1"
        signer = CryptoSigner.generate_ed25519(keyid=kid)
        signers[role] = signer
        keys.append(
            dict(
                id=kid,
                role=role,
                principal=principal,
                scheme="ed25519",
                public_hex=signer.public_key.keyval["public"],
                valid_from=start,
                valid_until=expiry,
                revoked=False,
            )
        )
    build_start = stamp()
    artifact, source, preflight = produce()
    built = stamp()
    p["size"] = len(artifact)
    outputs = {}
    payloads = {}

    def record(slot, role, body):
        payload = wire(body)
        payloads[slot] = digest(payload)
        outputs[slot] = signed(signers[role], payload)

    record("build", "builder", make_standard("build", p, build_start, built))
    record("sbom", "inventory", make_standard("sbom", p, built, stamp()))
    record("claim", "vendor", make_standard("claim", p, built, stamp()))
    # Run the producer anew after the claim. Only a byte-identical second build counts.
    test_start = stamp()
    tested, source2, results = produce()
    test_end = stamp()
    if (
        artifact != tested
        or source != source2
        or preflight != results
        or not all(r["outcome"] == "PASS" for r in results)
    ):
        raise FailedCheck(preflight, results)
    record(
        "test-01",
        "tester",
        {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": TEST_TYPE,
            "subject": [{"name": p["product"], "digest": {"sha256": digest(tested)}}],
            "predicate": dict(
                realm=p["realm"],
                issue=p["issue"],
                release_id=p["release_id"],
                platform=p["platform"],
                target_kind="artifact",
                tested_sha256=digest(tested),
                claim_payload_sha256=payloads["claim"],
                build_payload_sha256=payloads["build"],
                environment=p["environment"],
                run_id="rowtotals-check-01",
                started_at=test_start,
                finished_at=test_end,
                results=results,
            ),
        },
    )
    snapshot = stamp()
    trust = wire(
        dict(
            schema="owned-trust/1",
            realm=p["realm"],
            snapshot_at=snapshot,
            expires_at=expiry,
            keys=keys,
        )
    )
    p["trust_sha256"] = digest(trust)
    p["inventory"] = [dict(slot=slot, sha256=digest(outputs[slot])) for slot in sorted(outputs)]
    policy = wire(p)
    files = {
        "review/policy.json": policy,
        "review/trust.json": trust,
        "case/artifact.bin": artifact,
        "PIN": (digest(policy) + "\n").encode(),
        "AS_OF": (snapshot + "\n").encode(),
        "source.txt": source,
        "observations.json": wire(results),
    }
    files.update({"case/" + slot + ".dsse.json": raw for slot, raw in outputs.items()})
    return files


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m tools.make_example NEW_DIRECTORY")
    out = Path(sys.argv[1])
    out.mkdir(mode=0o700, exist_ok=False)
    (out / "review").mkdir()
    (out / "case").mkdir()
    try:
        files = generate()
    except FailedCheck as failed:
        with (out / "failed-observations.json").open("xb") as stream:
            stream.write(wire(failed.observations))
        sys.exit("Owned check failed. See failed-observations.json. No policy issued.")
    for filename, data in files.items():
        with (out / filename).open("xb") as stream:
            stream.write(data)
    print("OWNED EXAMPLE ONLY. One producer controls all four keys. No independent witness.")
    print("artifact SHA-256", digest(files["case/artifact.bin"]))
    print("policy SHA-256", files["PIN"].decode().strip())
    print("historical as-of", files["AS_OF"].decode().strip())


if __name__ == "__main__":
    main()
