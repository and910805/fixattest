"""Replay fixed example decisions using the same CLI as the reviewer."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

SOURCE = Path("examples/current")
CLI = Path(".venv/bin/fixattest")
if not CLI.is_file():
    CLI = Path("bin/fixattest")


LABELS = {"A": "declared", "B": "substituted", "C": "matched"}


def run(label=None):
    with TemporaryDirectory(dir=".") as tmp:
        top = Path(tmp).relative_to(Path.cwd())
        for scenario, code, status, reason in [
            ("declared", 10, "DECLARED_FIXED", "ARTIFACT_TEST_MISSING"),
            ("matched", 0, "VERIFIED_UNDER_POLICY", "POLICY_SATISFIED"),
            ("substituted", 20, "INSUFFICIENT_EVIDENCE", "ARTIFACT_DIGEST_MISMATCH"),
            ("lost", 20, "INSUFFICIENT_EVIDENCE", "INVENTORY_MEMBER_MISSING"),
            ("witness", 20, "INSUFFICIENT_EVIDENCE", "WITNESS_MISSING"),
        ]:
            if label and scenario != LABELS[label]:
                continue
            folder = top / scenario
            for part in ("case", "review"):
                shutil.copytree(SOURCE / part, folder / part)
            pin = (SOURCE / "PIN").read_text().strip()
            if scenario in ("declared", "lost"):
                (folder / "case/test-01.dsse.json").unlink()
            if scenario == "substituted":
                artifact = folder / "case/artifact.bin"
                artifact.write_bytes(b"X" * artifact.stat().st_size)
            if scenario in ("declared", "witness"):
                # This is a simulated reviewer decision for the example only.
                path = folder / "review/policy.json"
                policy = json.loads(path.read_bytes())
                policy["revision"] += 1
                if scenario == "declared":
                    policy["inventory"] = [
                        row for row in policy["inventory"] if row["slot"] != "test-01"
                    ]
                else:
                    policy["time_basis"] = "witness_required"
                raw = (json.dumps(policy, indent=2) + "\n").encode()
                path.write_bytes(raw)
                pin = sha256(raw).hexdigest()
            cmd = [
                str(CLI),
                "verify",
                "--realm",
                "owned-example",
                "--case",
                str(folder / "case"),
                "--review",
                str(folder / "review"),
                "--as-of",
                (SOURCE / "AS_OF").read_text().strip(),
                "--policy-sha256",
                pin,
                "--format",
                "json",
            ]
            if label:
                result = subprocess.run(
                    cmd[:-1] + ["text"], capture_output=True, timeout=35, stdin=subprocess.DEVNULL
                )
                if result.returncode != code or result.stderr:
                    raise RuntimeError("Exercise failed")
                sys.stdout.buffer.write(result.stdout)
                return
            first, second = [
                subprocess.run(cmd, capture_output=True, timeout=35, stdin=subprocess.DEVNULL)
                for _ in range(2)
            ]
            r = json.loads(first.stdout)
            if (
                first.returncode != code
                or second.returncode != code
                or first.stderr
                or second.stderr
                or first.stdout != second.stdout
                or r["status"] != status
                or r["primary_reason"] != reason
                or r["production_eligible"]
                or r["realm"] != "owned-example"
            ):
                raise RuntimeError("Example disagrees with expected result")
            if scenario == "matched":
                demo = subprocess.run(
                    ["./demo.sh", "json"], capture_output=True, timeout=35, check=True
                )
                if demo.stderr or demo.stdout != first.stdout:
                    raise RuntimeError("Installed example report mismatch")
            print(
                json.dumps(
                    dict(
                        scenario=scenario,
                        exit=code,
                        status=status,
                        reason=reason,
                        matching_replays=2,
                        policy_sha256=pin,
                        report_sha256=sha256(first.stdout).hexdigest(),
                        realm="owned-example",
                    ),
                    sort_keys=True,
                )
            )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        run()
    elif len(sys.argv) == 3 and sys.argv[1] == "--exercise" and sys.argv[2] in LABELS:
        run(sys.argv[2])
    else:
        sys.exit("usage: python -B -m tests.scenarios [--exercise A|B|C]")
