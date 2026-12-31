"""Only a reviewer-supplied, exact pin authorizes a policy."""

import re
from hashlib import sha256
from .contracts import POLICY, TRUST, ROLES, Problem, utc, validate, SIZE_LIMIT
from .example_keys import DEMO_KEYS

SLOTS = {"build", "claim", "sbom", *(f"test-{i:02d}" for i in range(1, 5))}
REALMS = ("owned-example", "owned-local")


def require(condition, code, path):
    if not condition:
        raise Problem(code, path)


def check_policy(p, realm, now):
    validate(p, POLICY)
    require(p["schema"] == "owned-policy/1", "UNSUPPORTED_FORMAT", "/schema")
    require(realm in REALMS and p["realm"] == realm, "REALM_MISMATCH", "/realm")
    require(utc(p["valid_from"]) <= now < utc(p["valid_until"]), "POLICY_EXPIRED", "/valid_until")
    require(
        p["time_basis"] in ("signer_asserted", "witness_required"), "POLICY_INVALID", "/time_basis"
    )
    # An exact three-part identifier. No comparison with other versions.
    require(
        re.fullmatch(r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}", p["version"]),
        "VERSION_UNKNOWN",
        "/version",
    )
    require(p["product"] == f"pkg:generic/{p['name']}@{p['version']}", "SCOPE_MISMATCH", "/product")
    require(p["size"] <= SIZE_LIMIT, "LIMIT_EXCEEDED", "/size")
    for field in ("source_uri", "builder", "build_type", "claim_id"):
        require(
            re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9._/-]+", p[field]),
            "POLICY_INVALID",
            "/" + field,
        )
    reserved = "https://example.invalid/rowtotals/"
    if realm == "owned-example":
        require(
            p["name"] == "rowtotals" and p["claim_id"].startswith(reserved),
            "REALM_MISMATCH",
            "/claim_id",
        )
    else:
        require(
            p["name"] != "rowtotals" and not p["claim_id"].startswith(reserved),
            "REALM_MISMATCH",
            "/claim_id",
        )
    for field in ("name", "platform", "environment", "release_id", "author", "id"):
        require(
            p[field].strip().lower()
            not in {"unknown", "none", "null", "n/a", "unspecified", "*", "?"},
            "POLICY_INVALID",
            "/" + field,
        )
    plan = p["required"]
    require(
        1 <= len(plan) <= 32
        and len({x["id"] for x in plan}) == len(plan)
        and all(1 <= len(x["args"]) <= 32 for x in plan),
        "POLICY_INVALID",
        "/required",
    )
    slots = {m["slot"]: m["sha256"] for m in p["inventory"]}
    require(
        len(slots) == len(p["inventory"])
        and slots.keys() <= SLOTS
        and len(set(slots.values())) == len(slots),
        "POLICY_INVALID",
        "/inventory",
    )
    return slots


def check_trust(t, p, now):
    validate(t, TRUST)
    require(t["schema"] == "owned-trust/1", "UNSUPPORTED_FORMAT", "/schema")
    require(t["realm"] == p["realm"], "REALM_MISMATCH", "/realm")
    start = utc(t["snapshot_at"])
    require(
        start <= now < utc(t["expires_at"])
        and (now - start).total_seconds() <= p["max_age_s"]["snapshot"],
        "TRUST_EXPIRED",
        "/snapshot_at",
    )
    keys = t["keys"]
    require(
        len(keys) == 4
        and {k["role"] for k in keys} == set(ROLES.values())
        and all(len({k[f] for k in keys}) == 4 for f in ("id", "principal", "public_hex")),
        "ROLE_CONFLICT",
        "/keys",
    )
    for i, k in enumerate(keys):
        path = f"/keys/{i}/"
        require(k["scheme"] == "ed25519", "UNSUPPORTED_FORMAT", path + "scheme")
        require(
            sha256(bytes.fromhex(k["public_hex"])).hexdigest() not in DEMO_KEYS["synthetic"]
            and (
                t["realm"] == "owned-example"
                or sha256(bytes.fromhex(k["public_hex"])).hexdigest() not in DEMO_KEYS["example"]
            ),
            "REALM_MISMATCH",
            path + "public_hex",
        )
        require(
            utc(k["valid_from"]) <= now < utc(k["valid_until"]), "KEY_EXPIRED", path + "valid_until"
        )
        require(not k["revoked"], "SIGNER_REVOKED", path + "revoked")
        if t["realm"] == "owned-local":
            require(not k["id"].lower().startswith("example-"), "REALM_MISMATCH", path + "id")
        expected = {"builder": p["builder"], "vendor": p["author"]}.get(k["role"], k["principal"])
        require(k["principal"] == expected, "SIGNER_UNAUTHORIZED", path + "principal")
    return keys
