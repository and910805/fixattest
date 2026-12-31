"""Read a reviewer-staged, immutable local snapshot.

The reviewer controls the starting directory, mount topology and snapshot
lifetime. Observable changes are fatal. Metadata checks cannot prove that the
snapshot is local, immutable, or free of bind mounts.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
import re
import stat

from .contracts import Problem, SIZE_LIMIT, SMALL


@dataclass(frozen=True, slots=True)
class Item:
    role: str
    digest: str
    size: int
    raw: bytes | None


_REVIEW = {role + ".json": role for role in ("policy", "trust")}
_CASE = {
    "artifact.bin": "artifact",
    "claim.dsse.json": "claim",
    "build.dsse.json": "build",
    "sbom.dsse.json": "sbom",
    **{f"test-{n:02d}.dsse.json": f"test-{n:02d}" for n in range(1, 5)},
}
_TOTAL_SMALL = 8 * SMALL
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_DIR = _READ | os.O_DIRECTORY


def valid_root(s: str) -> bool:
    """Lexical check only, before filesystem access."""
    return isinstance(s, str) and all(
        part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in s.split("/")
    )


def _stamp(info):
    # Access time can change as a consequence of the read itself.
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _unchanged(before, after):
    if _stamp(before) != _stamp(after):
        raise Problem("INPUT_CHANGED")


@contextmanager
def _root(path):
    fd = os.open(".", _DIR)
    try:
        for part in path.split("/"):
            info = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise Problem("UNSAFE_INPUT")
            previous = fd
            fd = os.open(part, _DIR, dir_fd=previous)
            os.close(previous)
            _unchanged(info, os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def _members(fd, allowed, *, recheck=False):
    """Stop at the first unapproved name instead of buffering an entire listing."""
    names = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in allowed or entry.name in names:
                raise Problem("INPUT_CHANGED" if recheck else "UNSAFE_INPUT")
            names.add(entry.name)
    return names


def _inspect(fd, name):
    # This file was already observed in a successful directory enumeration.
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise Problem("INPUT_CHANGED") from exc


def _read(fd, role, expected):
    """One pass. Read at most one extra byte to detect a changed length."""
    count = 0
    digest = sha256()
    raw = None if role == "artifact" else bytearray()
    while block := os.read(fd, min(SMALL, expected - count + 1)):
        count += len(block)
        if count > expected:
            raise Problem("INPUT_CHANGED")
        digest.update(block)
        if raw is not None:
            raw.extend(block)
    if count != expected:
        raise Problem("INPUT_CHANGED")
    return Item(role, digest.hexdigest(), count, None if raw is None else bytes(raw))


def _file(root, name, role, before):
    try:
        fd = os.open(name, _READ | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=root)
    except FileNotFoundError as exc:
        raise Problem("INPUT_CHANGED") from exc
    try:
        _unchanged(before, os.fstat(fd))
        item = _read(fd, role, before.st_size)
        _unchanged(before, os.fstat(fd))
        return item
    finally:
        os.close(fd)


def collect(review: str, case: str) -> list[Item]:
    """Collect present items in contract order. Unexplained I/O errors propagate."""
    if not valid_root(review) or not valid_root(case):
        raise Problem("UNSAFE_INPUT")
    with _root(review) as review_fd, _root(case) as case_fd:
        if os.path.samestat(os.fstat(review_fd), os.fstat(case_fd)):
            raise Problem("UNSAFE_INPUT")
        roots = [
            (fd, os.fstat(fd), allowed, _members(fd, allowed))
            for fd, allowed in ((review_fd, _REVIEW), (case_fd, _CASE))
        ]
        items = []
        inspected = []
        remaining = _TOTAL_SMALL
        for fd, directory, allowed, names in roots:
            for name, role in allowed.items():
                if name not in names:
                    continue
                info = _inspect(fd, name)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_dev != directory.st_dev
                ):
                    raise Problem("UNSAFE_INPUT")
                limit = SIZE_LIMIT if role == "artifact" else min(SMALL, remaining)
                if not 0 <= info.st_size <= limit:
                    raise Problem("LIMIT_EXCEEDED")
                item = _file(fd, name, role, info)
                if role != "artifact":
                    remaining -= item.size
                items.append(item)
                inspected.append((fd, name, info))

        # Recheck identities and membership, without reopening any file contents.
        for fd, name, info in inspected:
            _unchanged(info, _inspect(fd, name))
        for fd, directory, allowed, names in roots:
            if names != _members(fd, allowed, recheck=True):
                raise Problem("INPUT_CHANGED")
            _unchanged(directory, os.fstat(fd))
        return items
