"""Offline consistency check for the nine external wheel references."""

from hashlib import sha256
import json
from pathlib import Path
import sys
import tomllib
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def verify(folder):
    doc = json.loads((ROOT / "dependencies.spdx.json").read_bytes())
    if doc["spdxVersion"] != "SPDX-2.3" or len(doc["packages"]) != 10:
        raise ValueError("Unexpected inventory")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    if doc["packages"][0]["versionInfo"] != project["version"]:
        raise ValueError("Project version mismatch")
    for kind, lock, count in (
        ("RUNTIME_DEPENDENCY_OF", "requirements.lock", 5),
        ("BUILD_DEPENDENCY_OF", "build.lock", 4),
    ):
        ids = {
            r["spdxElementId"]
            for r in doc["relationships"]
            if r["relationshipType"] == kind and r["relatedSpdxElement"] == "SPDXRef-Project"
        }
        rows = []
        for pkg in doc["packages"]:
            if pkg["SPDXID"] not in ids:
                continue
            filename = pkg["packageFileName"]
            if Path(filename).name != filename or not filename.endswith(".whl"):
                raise ValueError("Invalid filename")
            path = folder / filename
            digest = sha256(path.read_bytes()).hexdigest()
            if pkg["checksums"] != [dict(algorithm="SHA256", checksumValue=digest)]:
                raise ValueError("Dependency digest mismatch")
            with ZipFile(path) as archive:
                if archive.testzip() is not None:
                    raise ValueError("Wheel CRC mismatch")
            rows.append(f"{pkg['name']}=={pkg['versionInfo']} --hash=sha256:{digest}")
        if len(set(rows)) != count or sorted(rows) != sorted(
            (ROOT / lock).read_text().splitlines()
        ):
            raise ValueError("Lock mismatch")
        if kind == "RUNTIME_DEPENDENCY_OF" and sorted(row.split()[0] for row in rows) != sorted(
            project["dependencies"]
        ):
            raise ValueError("Metadata mismatch")
        print(lock, count, "exact wheel hashes matched")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB tools/check_dependencies.py LOCAL_WHEEL_DIRECTORY")
    verify(Path(sys.argv[1]))
