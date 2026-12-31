"""Owned QA profile v1. Schema names alone may be included in error pointers."""

from __future__ import annotations

from datetime import datetime, timezone
import re


MIME = "application/vnd.in-toto+json"
TEST_TYPE = "https://example.invalid/attestation/owned-qa/v1"
ROLES = dict(claim="vendor", build="builder", sbom="inventory", test="tester")
HEX = re.compile("[0-9a-f]{64}")
ID = re.compile(r"[!-~]{1,256}")
LABEL = re.compile(r"[ -~]{1,256}")
SIZE_LIMIT = 256 * 1024 * 1024
SMALL = 1024 * 1024


class Problem(Exception):
    """Evidence failure. Never use source text as a message."""

    def __init__(self, code="INPUT_INVALID", pointer=""):
        super().__init__(code)
        self.code, self.pointer = code, pointer


def utc(value, path=""):
    if type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        try:
            return datetime.fromisoformat(value).astimezone(timezone.utc)
        except ValueError:
            pass
    raise Problem("TIME_INVALID", path)


def positive(x):
    return type(x) is int and x > 0


OUTER = {"payloadType": ID, "payload": str, "signatures": [{"keyid?": ID, "sig": str}]}
KEY = dict(
    role=ID,
    id=ID,
    principal=LABEL,
    scheme=ID,
    public_hex=HEX,
    valid_from=utc,
    valid_until=utc,
    revoked=bool,
)
TRUST = dict(schema=ID, realm=ID, snapshot_at=utc, expires_at=utc, keys=[KEY])
CASE = dict(id=ID, args=[LABEL], expected=LABEL)
POLICY = dict(
    schema=ID,
    id=ID,
    revision=positive,
    realm=ID,
    valid_from=utc,
    valid_until=utc,
    trust_sha256=HEX,
    inventory=[dict(slot=ID, sha256=HEX)],
    time_basis=ID,
    max_age_s=dict.fromkeys(("snapshot", *ROLES), positive),
    name=re.compile("[a-z0-9][a-z0-9.-]{0,62}"),
    version=str,
    product=ID,
    platform=ID,
    issue=re.compile("QA-[A-Z0-9-]{1,62}"),
    release_id=ID,
    artifact_sha256=HEX,
    size=positive,
    source_uri=ID,
    source_sha256=HEX,
    builder=ID,
    build_type=ID,
    author=LABEL,
    claim_id=ID,
    claim_version=positive,
    environment=ID,
    required=[CASE],
)
TEST = dict(
    _type=ID,
    subject=[dict(name=ID, digest=dict(sha256=HEX))],
    predicateType=ID,
    predicate=dict(
        realm=ID,
        issue=ID,
        release_id=ID,
        platform=ID,
        target_kind=ID,
        tested_sha256=HEX,
        claim_payload_sha256=HEX,
        build_payload_sha256=HEX,
        environment=ID,
        run_id=ID,
        started_at=utc,
        finished_at=utc,
        results=[dict(**CASE, stdout=str, exit_code=int, outcome=ID)],
    ),
)


def validate(obj, schema, pointer=""):
    if type(schema) is dict:
        if type(obj) is not dict:
            raise Problem(pointer=pointer)
        known = {key.removesuffix("?") for key in schema}
        if obj.keys() - known:
            raise Problem("UNSUPPORTED_FORMAT", pointer)
        for name, field in schema.items():
            key = name.removesuffix("?")
            path = pointer + "/" + key
            if key not in obj:
                if name.endswith("?"):
                    continue
                code = (
                    "TIME_INVALID"
                    if field is utc
                    else "VERSION_UNKNOWN"
                    if key == "version" and schema is POLICY
                    else "INPUT_INVALID"
                )
                raise Problem(code, path)
            validate(obj[key], field, path)
    elif type(schema) is list:
        if type(obj) is not list:
            raise Problem(pointer=pointer)
        for n, item in enumerate(obj):
            validate(item, schema[0], pointer + "/" + str(n))
    elif schema is utc:
        utc(obj, pointer)
    elif isinstance(schema, re.Pattern):
        if type(obj) is not str or not schema.fullmatch(obj) or not obj.strip():
            raise Problem(pointer=pointer)
    elif isinstance(schema, type):
        if type(obj) is not schema:
            raise Problem(pointer=pointer)
    elif not schema(obj):
        raise Problem(pointer=pointer)
