"""A deliberately small, exact CLI. No automatic access to the clock or environment."""

import os
import sys
from . import VERSION
from .contracts import HEX, Problem, utc
from .decision import EXIT, evaluate
from .profile import canonical
from .reader import valid_root
from .trust import REALMS

HELP = (
    """fixattest """
    + VERSION
    + """ · Non-production offline QA evidence review for Linux
Usage
  fixattest verify --case DIR --review DIR --realm REALM
    --policy-sha256 HEX --as-of YYYY-MM-DDThh:mm:ssZ --format json|text

All six options are required exactly once. DIR is relative to the trusted
working directory. Use owned-example for the generated example, owned-local
only with your own independent policy pin and immutable local snapshot.
Read-only. No downloads or execution of the submitted artifact.
No independent time witness. Pre-inventory omissions cannot be ruled out.
Exit 0 policy met, 10 declaration only, 20 insufficient, 64 usage, 70 runtime.
"""
)
GUIDE = {
    "POLICY_SATISFIED": "Check scope, time and missing-record risks before relying on this result.",
    "ARTIFACT_TEST_MISSING": "Request an authorized receipt for this exact file and a newly reviewed inventory.",
    "ARTIFACT_DIGEST_MISMATCH": "Match the exact released bytes and signed subjects. A tag cannot substitute.",
    "WITNESS_MISSING": "Stop. This version cannot satisfy a witnessed-time policy.",
    "POLICY_PIN_MISMATCH": "Check the independently approved pin. Never copy a replacement from the submission.",
    "INVENTORY_MEMBER_MISSING": "Recover the missing pinned record. Do not silently shrink the inventory.",
    "TRUST_EXPIRED": "Request a fresh, independently reviewed revocation snapshot and policy.",
    "POLICY_EXPIRED": "Check the review instant and obtain a current approved policy.",
    "REALM_MISMATCH": "Separate example material from reviewer-controlled records.",
    "TEST_FAILED": "Review the recorded ordinary QA failure with its issuer.",
}


def parse_args(argv):
    keys = {"--case", "--review", "--realm", "--policy-sha256", "--as-of", "--format"}
    if len(argv) != 13 or argv[0] != "verify" or set(argv[1::2]) != keys:
        raise ValueError
    args = dict(zip(argv[1::2], argv[2::2], strict=True))
    if (
        args["--realm"] not in REALMS
        or args["--format"] not in ("text", "json")
        or not HEX.fullmatch(args["--policy-sha256"])
    ):
        raise ValueError
    for k in ("--case", "--review"):
        path = args[k]
        if (
            not valid_root(path)
            or len(path) > 1024
            or len(path.split("/")) > 32
            or any(len(x) > 255 for x in path.split("/"))
        ):
            raise ValueError
    utc(args["--as-of"])
    return args


def render(r):
    reason = r["reason"]
    rows = [
        f"FixAttest {VERSION} | {r['realm']} | NON-PRODUCTION QA REVIEW | {r['as_of']}",
        *r["warnings"],
        f"{r['status']}  {r['primary_reason']}",
        f"At {reason['slot']} ({reason['layer']}) {reason['pointer'] or '/'}",
        r["guidance"],
        "Policy pin  " + r["policy_pin"],
    ]
    if "scope" in r:
        s = r["scope"]
        rows.append(f"{s['product']}  {s['platform']}  {s['issue']}")
    rows += [f"{i['slot']:12s}{i['sha256']}" for i in r["inputs"]]
    return ("\n".join(rows) + "\n").encode("utf8")


def emit(raw):
    buf = memoryview(raw)
    while buf:
        n = os.write(1, buf)
        if n <= 0:
            raise OSError
        buf = buf[n:]


def main(argv):
    if argv in (["--help"], ["-h"]):
        emit(HELP.encode())
        return 0
    if argv == ["--version"]:
        emit((VERSION + "\n").encode())
        return 0
    try:
        a = parse_args(argv)
    except (Problem, ValueError):
        sys.stderr.write("USAGE_ERROR (use --help)\n")
        return 64
    try:
        r = evaluate(a["--review"], a["--case"], a["--realm"], a["--policy-sha256"], a["--as-of"])
    except OSError:
        sys.stderr.write("READ_ERROR\n")
        return 70
    r["guidance"] = GUIDE.get(
        r["primary_reason"],
        "Check the indicated record against the pinned contract. Obtain corrected authorized evidence.",
    )
    try:
        emit(canonical(r) + b"\n" if a["--format"] == "json" else render(r))
    except (OSError, ValueError):
        sys.stderr.write("OUTPUT_ERROR\n")
        return 70
    return EXIT[r["status"]]
