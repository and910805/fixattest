"""One file, one claim, one externally pinned inventory. No network or execution."""

from . import VERSION, LOCK
from .contracts import Problem, TEST, TEST_TYPE, ROLES, utc, validate
from .envelope import authenticate
from .profile import equal, Invalid, Limit, loads
from .reader import collect
from .standards import STATEMENT, check_standard
from .trust import check_policy, check_trust, require

VERIFIED = "VERIFIED_UNDER_POLICY"
DECLARED = "DECLARED_FIXED"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
EXIT = {VERIFIED: 0, DECLARED: 10, INSUFFICIENT: 20}
WARNINGS = [
    "No independent time witness. Signers assert event times.",
    "The provider could omit unfavorable records before inventory pinning.",
    "Different keys do not prove independent custody or truthful execution.",
    "Ordinary QA evidence only. No vulnerability or production assurance.",
]


def parse(raw):
    try:
        return loads(raw)
    except Limit:
        raise Problem("LIMIT_EXCEEDED") from None
    except Invalid:
        raise Problem("INPUT_INVALID") from None


def check_test(body, p, proofs, runs):
    validate(body, TEST)
    require(
        body["_type"] == STATEMENT and body["predicateType"] == TEST_TYPE,
        "UNSUPPORTED_FORMAT",
        "/predicateType",
    )
    require(
        len(body["subject"]) == 1 and body["subject"][0]["name"] == p["product"],
        "SCOPE_MISMATCH",
        "/subject",
    )
    require(
        body["subject"][0]["digest"]["sha256"] == p["artifact_sha256"],
        "ARTIFACT_DIGEST_MISMATCH",
        "/subject/0/digest/sha256",
    )
    pred = body["predicate"]
    for key in ("realm", "issue", "release_id", "platform", "environment"):
        require(pred[key] == p[key], "SCOPE_MISMATCH", "/predicate/" + key)
    require(pred["target_kind"] == "artifact", "TEST_TARGET_INVALID", "/predicate/target_kind")
    require(
        pred["tested_sha256"] == p["artifact_sha256"],
        "ARTIFACT_DIGEST_MISMATCH",
        "/predicate/tested_sha256",
    )
    for role in ("build", "claim"):
        field = role + "_payload_sha256"
        require(
            pred[field] == proofs[role].digest,
            role.upper() + "_BINDING_MISMATCH",
            "/predicate/" + field,
        )
    require(pred["run_id"] not in runs, "RECEIPT_CONFLICT", "/predicate/run_id")
    runs.add(pred["run_id"])
    require(len(pred["results"]) == len(p["required"]), "COVERAGE_INVALID", "/predicate/results")
    for i, (row, plan) in enumerate(zip(pred["results"], p["required"], strict=True)):
        path = f"/predicate/results/{i}"
        require(all(equal(row[k], v) for k, v in plan.items()), "PLAN_MISMATCH", path)
        require(
            row["exit_code"] == 0
            and row["outcome"] == "PASS"
            and row["stdout"] == plan["expected"],
            "TEST_FAILED",
            path,
        )
    return pred["started_at"], pred["finished_at"]


def times(role, body):
    pred = body["predicate"]
    if role == "build":
        meta = pred["runDetails"]["metadata"]
        return meta["startedOn"], meta["finishedOn"]
    if role == "claim":
        return pred["timestamp"], pred["timestamp"]
    return pred["metadata"]["timestamp"], pred["metadata"]["timestamp"]


def check_interval(role, period, key, p, t, now, ends):
    begin, end = map(utc, period)
    lower = ends.get("build", utc(p["valid_from"]))
    if role == "test":
        lower = max(lower, ends["claim"])
    require(
        lower <= begin <= end <= utc(t["snapshot_at"]) <= now, "TIME_ORDER_INVALID", "/predicate"
    )
    require(
        utc(key["valid_from"]) <= begin <= end < utc(key["valid_until"]),
        "KEY_EXPIRED",
        "/predicate",
    )
    require((now - end).total_seconds() <= p["max_age_s"][role], "EVIDENCE_EXPIRED", "/predicate")
    return end


def evaluate(review, case, realm, pin, as_of):
    """Stop at the first dependent failure. Never reinterpret an error as absence."""
    now = utc(as_of)
    report = dict(
        schema="owned-report/1",
        tool="FixAttest",
        reader=VERSION,
        lock_sha256=LOCK,
        realm=realm,
        production_eligible=False,
        as_of=as_of,
        policy_pin=pin,
        time_assurance="signer_asserted",
        independent_time_witness=False,
        inventory_completeness="unknown_before_pinning",
        warnings=list(WARNINGS),
        inputs=[],
        authenticated=[],
        checks=[],
    )
    if realm == "owned-example":
        report["warnings"].insert(0, "OWNED EXAMPLE ONLY. One producer controls all roles.")

    def finish(status, code, slot, pointer="", layer="document"):
        report.update(
            status=status,
            primary_reason=code,
            reason=dict(code=code, slot=slot, pointer=pointer, layer=layer),
        )
        return report

    slot = "snapshot"
    layer = "document"
    try:
        items = collect(review, case)
        report["inputs"] = [dict(slot=x.role, sha256=x.digest, size=x.size) for x in items]
        files = {x.role: x for x in items}
        slot = "policy"
        require(slot in files, "POLICY_MISSING", "")
        require(files[slot].digest == pin, "POLICY_PIN_MISMATCH", "")
        p = parse(files[slot].raw)
        expected = check_policy(p, realm, now)
        report["scope"] = {
            k: p[k]
            for k in (
                "product",
                "version",
                "issue",
                "release_id",
                "platform",
                "artifact_sha256",
                "size",
                "source_sha256",
            )
        }
        report["policy"] = {
            k: p[k] for k in ("id", "revision", "schema", "valid_from", "valid_until", "time_basis")
        }
        report["checks"].append("POLICY_PINNED")
        slot = "trust"
        require(slot in files, "TRUST_MISSING", "")
        require(files[slot].digest == p["trust_sha256"], "TRUST_PIN_MISMATCH", "")
        t = parse(files[slot].raw)
        keys = check_trust(t, p, now)
        report["snapshot_at"] = t["snapshot_at"]
        report["checks"].append("TRUST_PINNED")
        slot = "artifact"
        require(slot in files, "ARTIFACT_MISSING", "")
        require(files[slot].digest == p["artifact_sha256"], "ARTIFACT_DIGEST_MISMATCH", "")
        require(files[slot].size == p["size"], "SIZE_MISMATCH", "")
        report["checks"].append("FILE_MATCH")
        actual = {k: x.digest for k, x in files.items() if k not in ("artifact", "policy", "trust")}
        for slot in sorted(set(expected) | set(actual)):
            require(slot in actual, "INVENTORY_MEMBER_MISSING", "")
            require(slot in expected, "INVENTORY_MEMBER_EXTRA", "")
            require(actual[slot] == expected[slot], "INVENTORY_HASH_MISMATCH", "")
        report["checks"].append("INVENTORY_MATCH")
        for slot, code in (
            ("build", "PROVENANCE_MISSING"),
            ("claim", "CLAIM_MISSING"),
            ("sbom", "SBOM_MISSING"),
        ):
            require(slot in expected, code, "")
        proofs = {}
        runs = set()
        ends = {}
        for slot in sorted(expected):
            layer = "envelope"
            role = slot.split("-")[0]
            proof = authenticate(parse(files[slot].raw), role, keys)
            proofs[slot] = proof
            key = next(k for k in keys if k["id"] == proof.key_id)
            record = dict(
                slot=slot,
                role=ROLES[role],
                key_id=proof.key_id,
                principal=proof.principal,
                payload_sha256=proof.digest,
                accepted=False,
            )
            report["authenticated"].append(record)
            layer = "payload"
            body = parse(proof.payload)
            if role == "test":
                period = check_test(body, p, proofs, runs)
            else:
                errors = check_standard(role, body, p)
                if errors:
                    raise Problem(*errors[0])
                period = times(role, body)
            ends[slot] = check_interval(role, period, key, p, t, now, ends)
            record.update(
                predicate_type=body["predicateType"],
                started_at=period[0],
                finished_at=period[1],
                accepted=True,
            )
            report["checks"].append(slot.upper() + "_ACCEPTED")
        if p["time_basis"] == "witness_required":
            return finish(INSUFFICIENT, "WITNESS_MISSING", "policy", "/time_basis")
        if not runs:
            return finish(DECLARED, "ARTIFACT_TEST_MISSING", "policy", "/inventory")
        report["accepted_runs"] = len(runs)
        report["cases_per_run"] = len(p["required"])
        return finish(VERIFIED, "POLICY_SATISFIED", "policy")
    except Problem as exc:
        return finish(INSUFFICIENT, exc.code, slot, exc.pointer, layer)
