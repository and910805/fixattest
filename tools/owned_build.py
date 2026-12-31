"""Private, fixed RowTotals producer. Never imported by the review CLI."""

from __future__ import annotations

import fcntl
from hashlib import sha256
from io import BytesIO
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo


VERSION = "1.0.0"
SOURCE_SHA256 = "3f9f0eda2d9eac115b0589aa59776ac9ffbde61d06380ce156a92fa53918c886"
ARTIFACT_SHA256 = "a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979"

# Linux UAPI <linux/fcntl.h>. Some CPython builds omit these symbolic
# names. Require the kernel to acknowledge the complete seal set.
_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_SEALS = (
    getattr(fcntl, "F_SEAL_SEAL", 0x01)
    | getattr(fcntl, "F_SEAL_SHRINK", 0x02)
    | getattr(fcntl, "F_SEAL_GROW", 0x04)
    | getattr(fcntl, "F_SEAL_WRITE", 0x08)
)

# Keep the command arguments independent of the mutable public example list.
_EXAMPLES = (("SUM01", ("1", "2"), "3"), ("SUM02", ("0",), "0"), ("SUM03", ("-7", "0", "2"), "-5"))
CASES = [(name, list(args), expected) for name, args, expected in _EXAMPLES]

_SOURCE = b'''"""RowTotals 1.0.0. Add a row of signed decimal integers."""
import sys


def total(fields):
    if not fields:
        raise ValueError
    result = 0
    for field in fields:
        digits = field[1:] if field.startswith(("+", "-")) else field
        if not digits.isascii() or not digits.isdecimal():
            raise ValueError
        result += int(field, 10)
    return str(result)


if __name__ == "__main__":
    try:
        print(total(sys.argv[1:]))
    except ValueError:
        sys.exit("Usage: RowTotals INTEGER [INTEGER ...]")
'''


def _build() -> bytes:
    """One stored entry. All metadata is fixed, including the ZIP epoch."""
    data = BytesIO()
    entry = ZipInfo("__main__.py", (1980, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    entry.compress_type = ZIP_STORED
    with ZipFile(data, mode="w", allowZip64=False) as archive:
        archive.writestr(entry, _SOURCE)
    return data.getvalue()


def produce() -> tuple[bytes, bytes, list[dict]]:
    """Build twice from owned bytes and run the fixed examples on that build."""
    if sha256(_SOURCE).hexdigest() != SOURCE_SHA256:
        raise RuntimeError("RowTotals source pin mismatch")
    first, second = _build(), _build()
    if first != second:
        raise RuntimeError("RowTotals rebuild mismatch")
    if any(sha256(data).hexdigest() != ARTIFACT_SHA256 for data in (first, second)):
        raise RuntimeError("RowTotals artifact pin mismatch")

    results = []
    with TemporaryDirectory(prefix="rowtotals-") as work:
        # The anonymous file cannot be selected by the caller. Seal its exact
        # bytes before passing this one descriptor to the isolated interpreter.
        fd = os.memfd_create("RowTotals.pyz", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            if os.write(fd, first) != len(first):
                raise RuntimeError("Incomplete RowTotals write")
            fcntl.fcntl(fd, _ADD_SEALS, _SEALS)
            if fcntl.fcntl(fd, _GET_SEALS) & _SEALS != _SEALS:
                raise RuntimeError("Incomplete RowTotals file seals")
            for name, args, expected in _EXAMPLES:
                if os.pread(fd, len(first) + 1, 0) != first:
                    raise RuntimeError("RowTotals execution bytes differ from build")
                process = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", f"/proc/self/fd/{fd}", *args],
                    env={},
                    cwd=work,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    pass_fds=(fd,),
                    timeout=5,
                    check=False,
                )
                passed = (
                    process.returncode == 0
                    and not process.stderr
                    and process.stdout == (expected + "\n").encode("ascii")
                )
                results.append(
                    dict(
                        id=name,
                        args=list(args),
                        expected=expected,
                        stdout=process.stdout.decode("ascii").removesuffix("\n"),
                        exit_code=process.returncode,
                        outcome="PASS" if passed else "FAIL",
                    )
                )
        finally:
            os.close(fd)
    return first, _SOURCE, results
