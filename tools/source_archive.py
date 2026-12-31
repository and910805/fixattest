"""Rebuild the reviewed source preview from its fixed text-file manifest."""

from hashlib import sha256
import gzip
from io import BytesIO
from pathlib import Path
import re
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "fixattest-1.0.0rc2/"
MANIFEST = "SOURCE.sha256"
COMMANDS = {"bin/fixattest", "scripts/fixattest", "bootstrap.sh", "demo.sh"}


def sources():
    raw = (ROOT / MANIFEST).read_bytes()
    documents = {MANIFEST: raw}
    for line in raw.decode("ascii").splitlines():
        h, name = line.split("  ", 1)
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", name) or name in documents:
            raise ValueError("Unexpected manifest entry")
        path = ROOT / name
        if (
            not path.resolve().is_relative_to(ROOT)
            or path.is_symlink()
            or path.resolve() != path
            or not path.is_file()
        ):
            raise ValueError("Unexpected source type")
        data = path.read_bytes()
        if sha256(data).hexdigest() != h or b"\0" in data:
            raise ValueError("Invalid source input")
        data.decode("utf-8")
        documents[name] = data
    return documents


def write(destination):
    data = sources()
    with (
        destination.open("xb") as out,
        gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive,
    ):
        for name, raw in sorted(data.items()):
            entry = tarfile.TarInfo(PREFIX + name)
            entry.mode = 0o755 if name in COMMANDS else 0o644
            entry.size = len(raw)
            archive.addfile(entry, BytesIO(raw))
    print(len(data), "files", sha256(destination.read_bytes()).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB tools/source_archive.py NEW_ARCHIVE")
    write(Path(sys.argv[1]))
