"""Opt-in Linux checker for the existing private RowTotals example only.

The reader does not import this harness. No application is built or launched
here. Use the process filter described in SECURITY.md.
"""

from contextlib import ExitStack
import ctypes as C
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


PROJECT = Path(__file__).resolve().parents[1]
EXAMPLE = PROJECT / "examples" / "current"
ARTIFACT = "a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979"
SOURCE = "3f9f0eda2d9eac115b0589aa59776ac9ffbde61d06380ce156a92fa53918c886"
SLOTS = ("build", "claim", "sbom", "test-01")
EXPECTED = {
    "review": ("policy.json", "trust.json"),
    "case": ("artifact.bin", *(slot + ".dsse.json" for slot in SLOTS)),
}


class ArgComparison(C.Structure):
    """libseccomp scmp_arg_cmp for open flags."""

    _fields_ = [("arg", C.c_uint), ("op", C.c_int), ("a", C.c_uint64), ("b", C.c_uint64)]


def add_write_limits(lib, ctx):
    lib.seccomp_rule_add_array.argtypes = [
        C.c_void_p,
        C.c_uint32,
        C.c_int,
        C.c_uint,
        C.POINTER(ArgComparison),
    ]
    for name, arg in ((b"open", 1), (b"openat", 2)):
        number = lib.seccomp_syscall_resolve_name(name)
        for flag in (os.O_WRONLY, os.O_RDWR, os.O_CREAT, os.O_APPEND, os.O_TRUNC, os.O_TMPFILE):
            comparison = ArgComparison(arg, 7, flag, flag)  # SCMP_CMP_MASKED_EQ
            if number < 0 or lib.seccomp_rule_add_array(
                ctx, 0x80000000, number, 1, C.byref(comparison)
            ):
                raise RuntimeError("write-open rule unavailable")
    for name in (b"write", b"writev"):
        number = lib.seccomp_syscall_resolve_name(name)
        comparison = ArgComparison(0, 5, 3, 0)  # SCMP_CMP_GE, permit only standard descriptors
        if number < 0 or lib.seccomp_rule_add_array(
            ctx, 0x80000000, number, 1, C.byref(comparison)
        ):
            raise RuntimeError("nonstandard write rule unavailable")


def network_deny():
    """SCMP_ACT_KILL_PROCESS on network and child-creation calls."""
    lib = C.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [C.c_uint32]
    lib.seccomp_init.restype = C.c_void_p
    lib.seccomp_rule_add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint]
    lib.seccomp_export_bpf.argtypes = [C.c_void_p, C.c_int]
    lib.seccomp_release.argtypes = [C.c_void_p]
    lib.seccomp_syscall_resolve_name.argtypes = [C.c_char_p]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW as default
    if not ctx:
        raise RuntimeError("missing filter context")
    try:
        for name in (
            "socket socketpair connect accept accept4 bind listen sendto sendmsg "
            "sendmmsg recvfrom recvmsg recvmmsg shutdown getsockname getpeername "
            "setsockopt getsockopt io_uring_setup io_uring_enter io_uring_register clone clone3 fork vfork "
            "openat2 creat rename renameat renameat2 truncate ftruncate unlink unlinkat link linkat "
            "symlink symlinkat mkdir mkdirat rmdir chmod fchmod fchmodat pwrite64 pwritev pwritev2"
        ).split():
            num = lib.seccomp_syscall_resolve_name(name.encode())
            if num < 0 or lib.seccomp_rule_add(ctx, 0x80000000, num, 0):
                raise RuntimeError("network deny rule unavailable")
        add_write_limits(lib, ctx)
        fd = os.memfd_create("owned-example-deny")
        if lib.seccomp_export_bpf(ctx, fd):
            raise RuntimeError("filter export failed")
        os.lseek(fd, 0, 0)
        return fd
    finally:
        lib.seccomp_release(ctx)


def read_known(path):
    """Read only small, named members of this trusted example directory."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 65536:
        raise ValueError("Unexpected fixture type, links or size")
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) != info.st_size:
        raise ValueError("Unexpected fixture length")
    return data


def fixture():
    """Check the reviewed layout before creating a copy, without running the producer."""
    for folder in (EXAMPLE.parent, EXAMPLE, EXAMPLE / "review", EXAMPLE / "case"):
        if not stat.S_ISDIR(folder.lstat().st_mode):
            raise ValueError("Expected a fixed local example directory")
    pin = read_known(EXAMPLE / "PIN").decode("ascii").removesuffix("\n")
    as_of = read_known(EXAMPLE / "AS_OF").decode("ascii").removesuffix("\n")
    if not re.fullmatch("[a-f0-9]{64}", pin) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", as_of
    ):
        raise ValueError("Unexpected example selectors")
    data = {}
    for key, names in EXPECTED.items():
        root = EXAMPLE / key
        if {path.name for path in root.iterdir()} != set(names):
            raise ValueError("Unexpected example members")
        for name in names:
            data[f"{key}/{name}"] = read_known(root / name)
    hashes = {name: sha256(body).hexdigest() for name, body in data.items()}
    if hashes["review/policy.json"] != pin or hashes["case/artifact.bin"] != ARTIFACT:
        raise ValueError("Unexpected example policy or release file")
    policy = json.loads(data["review/policy.json"])
    if (
        policy["realm"] != "owned-example"
        or policy["product"] != "pkg:generic/rowtotals@1.0.0"
        or policy["source_sha256"] != SOURCE
        or policy["artifact_sha256"] != ARTIFACT
        or policy["trust_sha256"] != hashes["review/trust.json"]
        or len(policy["inventory"]) != len(SLOTS)
        or {entry["slot"]: entry["sha256"] for entry in policy["inventory"]}
        != {slot: hashes[f"case/{slot}.dsse.json"] for slot in SLOTS}
    ):
        raise ValueError("Unexpected RowTotals inventory")
    return pin, as_of, data, hashes


def snapshot():
    """Stage seven files into a fresh tmpfs, then run the fixed verifier command."""
    pin, as_of, data, hashes = fixture()
    base = Path(sys.base_prefix)
    venv = Path(sys.prefix)
    if base == venv:
        raise RuntimeError("Use the dedicated venv")
    cmd = ["bwrap", "--die-with-parent", "--clearenv", "--setenv", "PATH", "/venv/bin:/usr/bin"]
    for src, dest in [
        ("/usr", "/usr"),
        ("/lib", "/lib"),
        ("/lib64", "/lib64"),
        (base, base),
        (venv, "/venv"),
        (PROJECT / "bin", "/app/bin"),
        (PROJECT / "src", "/app/src"),
        (PROJECT / "requirements.lock", "/app/requirements.lock"),
    ]:
        cmd += ["--ro-bind", str(src), str(dest)]
    # The wheel script uses /bin/sh. Recreate the host merged-usr alias inside the sandbox.
    cmd += ["--symlink", "usr/bin", "/bin"]
    cmd += ["--tmpfs", "/input"]
    for folder in (
        "examples",
        "examples/current",
        "examples/current/review",
        "examples/current/case",
    ):
        cmd += ["--dir", "/input/" + folder]
    with ExitStack() as stack:
        fds = []
        for name, body in sorted(data.items()):
            fd = os.memfd_create("rowtotals-example")
            stack.callback(os.close, fd)
            if os.write(fd, body) != len(body):
                raise RuntimeError("Incomplete example copy")
            os.lseek(fd, 0, 0)
            fds.append(fd)
            cmd += ["--perms", "0444", "--file", str(fd), "/input/examples/current/" + name]
        filter_fd = network_deny()
        stack.callback(os.close, filter_fd)
        cmd += ["--remount-ro", "/input", "--chdir", "/input", "--seccomp", str(filter_fd), "--"]
        cmd += [
            "/venv/bin/fixattest"
            if (venv / "bin/fixattest").is_file()
            else "/app/bin/fixattest",
            "verify",
            "--case",
            "examples/current/case",
            "--review",
            "examples/current/review",
            "--realm",
            "owned-example",
            "--policy-sha256",
            pin,
            "--as-of",
            as_of,
            "--format",
            "json",
        ]
        result = subprocess.run(
            cmd,
            pass_fds=(*fds, filter_fd),
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=40,
        )
    if result.returncode or result.stderr:
        raise RuntimeError(
            f"Isolated review failed, exit {result.returncode}, stderr bytes {len(result.stderr)}"
        )
    doc = json.loads(result.stdout)
    if (doc["status"], doc["primary_reason"]) != ("VERIFIED_UNDER_POLICY", "POLICY_SATISFIED"):
        raise RuntimeError("Unexpected example decision")
    if sorted(hashes.values()) != sorted(item["sha256"] for item in doc["inputs"]):
        raise RuntimeError("Snapshot digest mismatch")
    return {
        "realm": "owned-example",
        "as_of": as_of,
        "policy_sha256": pin,
        "status": doc["status"],
        "primary_reason": doc["primary_reason"],
        "exit": result.returncode,
        "report_sha256": sha256(result.stdout).hexdigest(),
        "inputs": hashes,
        "mount": "private tmpfs remounted read-only before verifier startup",
        "filter": "libseccomp KILL_PROCESS on selected socket, io_uring, process and write calls",
        "full_syscall_trace": False,
        "independent_network_namespace": False,
    }


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit("usage: python -B -m tests.isolated")
    print(json.dumps(snapshot(), sort_keys=True))
