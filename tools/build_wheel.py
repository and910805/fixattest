"""Maintainer-only offline wheel builder. Run with trusted system build tools."""

from hashlib import sha256
from importlib.metadata import version
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED = {"pip": "26.3", "setuptools": "84.2.1", "wheel": "0.48.0", "packaging": "26.4"}


def build_once():
    with TemporaryDirectory() as folder:
        dest = Path(folder)
        for relative in (
            "pyproject.toml",
            "README.md",
            "LICENSE",
            "NOTICE",
            "THIRD_PARTY.md",
            "bin/fixattest",
            "scripts/fixattest",
            "requirements.lock",
        ):
            (dest / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PROJECT / relative, dest / relative)
            (dest / relative).chmod(0o755 if relative.startswith(("bin/", "scripts/")) else 0o644)
        package = Path("src/fixattest")
        (dest / package).mkdir(parents=True)
        for path in (PROJECT / package).glob("*.py"):
            shutil.copy2(path, dest / package / path.name)
            (dest / package / path.name).chmod(0o644)
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-m",
                "pip",
                "--isolated",
                "--disable-pip-version-check",
                "wheel",
                "--quiet",
                "--no-index",
                "--no-deps",
                "--no-cache-dir",
                "--no-build-isolation",
                "--wheel-dir",
                "wheels",
                ".",
            ],
            env={
                **os.environ,
                "SOURCE_DATE_EPOCH": "1704067200",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PIP_CONFIG_FILE": os.devnull,
            },
            # Fix generated ZIP permissions regardless of the caller's umask.
            umask=0o077,
            cwd=dest,
            check=True,
        )
        (whl,) = (dest / "wheels").glob("*.whl")
        with ZipFile(whl) as z:
            for filename in ("LICENSE", "NOTICE", "THIRD_PARTY.md"):
                (member,) = [
                    n for n in z.namelist() if n.endswith(".dist-info/licenses/" + filename)
                ]
                if z.read(member) != (PROJECT / filename).read_bytes():
                    raise RuntimeError("Wheel license text mismatch")
            if z.testzip() is not None:
                raise RuntimeError("Wheel CRC check failed")
            for path in (PROJECT / package).glob("*.py"):
                if z.read("fixattest/" + path.name) != path.read_bytes():
                    raise RuntimeError("Source mismatch")
            if any(
                n.startswith(("tools/", "legacy/", "tests/", "examples/")) for n in z.namelist()
            ):
                raise RuntimeError("Unexpected wheel input")
        return whl.name, whl.read_bytes()


def main():
    if sys.version_info[:2] != (3, 12) or any(version(k) != v for k, v in EXPECTED.items()):
        sys.exit("Use the documented offline maintainer environment.")
    print("Build tools", EXPECTED)
    first, second = build_once(), build_once()
    if first != second:
        raise RuntimeError("Wheel builds differ")
    name, raw = first
    app = PROJECT / "dist"
    app.mkdir(exist_ok=True)
    h = sha256(raw).hexdigest()
    print("Two identical wheels", name, h)
    files = {
        app / name: raw,
        PROJECT / "application.lock": f"fixattest==1.0.0rc2 --hash=sha256:{h}\n".encode(),
    }
    for path, data in files.items():
        if path.exists() and path.read_bytes() != data:
            sys.exit("Existing output differs. Use a new clean build directory.")
    for path, data in files.items():
        if not path.exists():
            with path.open("xb") as stream:
                stream.write(data)


if __name__ == "__main__":
    main()
