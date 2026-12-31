"""Exercise the installed private reader only through its command line.

Run from the candidate root with the dedicated virtual environment activated.
All mutations affect fresh private copies. The tests never launch an artifact.
"""

from contextlib import chdir
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
READER = PROJECT / ".venv/bin/fixattest"
if not READER.is_file():
    READER = PROJECT / "bin/fixattest"
CURRENT = Path("examples/current")
RECEIPT = "test-01.dsse.json"
STATUS = {0: "VERIFIED_UNDER_POLICY", 10: "DECLARED_FIXED", 20: "INSUFFICIENT_EVIDENCE"}


def invoke(*args):
    return subprocess.run(
        [READER, *args],
        cwd=PROJECT,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=False,
        timeout=35,
    )


def arguments(options):
    return ["verify", *(part for pair in options.items() for part in pair)]


class ReaderCLI(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(PROJECT))
        self.options = {
            "--case": str(CURRENT / "case"),
            "--review": str(CURRENT / "review"),
            "--realm": "owned-example",
            "--policy-sha256": (CURRENT / "PIN").read_text("ascii").strip(),
            "--as-of": (CURRENT / "AS_OF").read_text("ascii").strip(),
            "--format": "json",
        }

    def private_dir(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(dir="."))
        return Path(temp).absolute().relative_to(PROJECT)

    def copy_example(self):
        root = self.private_dir()
        for folder in ("case", "review"):
            dest = root / folder
            dest.mkdir()
            for path in (CURRENT / folder).iterdir():
                self.assertFalse(path.is_symlink())
                shutil.copyfile(path, dest / path.name)
            self.options["--" + folder] = str(dest)
        return root

    def decision(self, exit_code, reason=None):
        result = invoke(*arguments(self.options))
        self.assertEqual(result.returncode, exit_code, result.stderr or result.stdout[:250])
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(str(PROJECT).encode(), result.stdout)
        data = json.loads(result.stdout)
        self.assertEqual(data["tool"], "FixAttest")
        self.assertEqual(data["status"], STATUS[exit_code])
        self.assertIs(data["production_eligible"], False)
        self.assertIs(data["independent_time_witness"], False)
        self.assertEqual(data["reason"]["code"], data["primary_reason"])
        self.assertEqual(data["policy_pin"], self.options["--policy-sha256"])
        self.assertEqual(data["as_of"], self.options["--as-of"])
        self.assertEqual(data["realm"], self.options["--realm"])
        self.assertRegex(data["primary_reason"], r"^[A-Z][A-Z_]+$")
        if reason is not None:
            self.assertEqual(data["primary_reason"], reason)
        if exit_code == 20:
            self.assertNotIn(data["primary_reason"], ("POLICY_SATISFIED", "ARTIFACT_TEST_MISSING"))
        return result.stdout

    def failure(self, args, code, message):
        result = invoke(*args)
        self.assertEqual(result.returncode, code)
        self.assertEqual(result.stdout, b"")
        lines = {(message + "\n").encode("ascii")}
        if code == 64:
            lines.add(b"USAGE_ERROR (use --help)\n")
        self.assertIn(result.stderr, lines)

    def test_help(self):
        result = invoke("--help")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, b"")
        self.assertIn(b"verify", result.stdout)
        for key in self.options:
            self.assertIn(key.encode(), result.stdout)

    def test_replay_order_and_location_do_not_change_output(self):
        first = self.decision(0, "POLICY_SATISFIED")
        data = json.loads(first)
        self.assertEqual((data["accepted_runs"], data["cases_per_run"]), (1, 3))
        self.assertCountEqual(
            [a["slot"] for a in data["authenticated"]], ["build", "claim", "sbom", "test-01"]
        )
        self.assertTrue(all(a["accepted"] is True for a in data["authenticated"]))
        self.assertEqual(first, self.decision(0, "POLICY_SATISFIED"))
        self.options = dict(reversed(self.options.items()))
        self.copy_example()
        self.assertEqual(first, self.decision(0, "POLICY_SATISFIED"))

    def test_text_decision(self):
        self.options["--format"] = "text"
        result = invoke(*arguments(self.options))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, b"")
        text = result.stdout.decode("utf-8")
        self.assertIn("VERIFIED_UNDER_POLICY", text)
        self.assertIn("POLICY_SATISFIED", text)
        self.assertNotIn(str(PROJECT), text)

    def test_required_options_and_duplicates(self):
        for name, value in self.options.items():
            with self.subTest(missing=name):
                opts = self.options.copy()
                del opts[name]
                self.failure(arguments(opts), 64, "USAGE_ERROR")
            with self.subTest(duplicate=name):
                self.failure([*arguments(self.options), name, value], 64, "USAGE_ERROR")

    def test_unknown_option_and_invalid_arguments_precede_io(self):
        self.options["--case"] = str(self.private_dir() / "absent")
        self.failure([*arguments(self.options), "--unknown", "unused"], 64, "USAGE_ERROR")
        for name, value in (
            ("--as-of", "yesterday"),
            ("--policy-sha256", "abc"),
            ("--format", "yaml"),
            ("--case", "example/../case"),
            ("--review", "./review"),
        ):
            with self.subTest(name=name):
                self.failure(arguments(self.options | {name: value}), 64, "USAGE_ERROR")

    def test_missing_roots_do_not_emit_a_decision_or_disclose_paths(self):
        absent = str(self.private_dir() / "private-missing")
        for key in ("--review", "--case"):
            with self.subTest(root=key):
                self.failure(arguments(self.options | {key: absent}), 70, "READ_ERROR")

    def test_linked_artifact_is_rejected_even_with_matching_bytes(self):
        for kind in ("symbolic", "hard"):
            with self.subTest(kind=kind):
                root = self.copy_example()
                artifact = root / "case" / "artifact.bin"
                saved = root / "saved.bin"
                artifact.rename(saved)
                if kind == "symbolic":
                    artifact.symlink_to("../saved.bin")
                else:
                    artifact.hardlink_to(saved)
                self.decision(20, "UNSAFE_INPUT")

    def test_unknown_file_is_rejected_without_echoing_it(self):
        root = self.copy_example()
        marker = "private-marker"
        (root / "case" / marker).write_text(marker, encoding="ascii")
        raw = self.decision(20, "UNSAFE_INPUT")
        self.assertNotIn(marker.encode(), raw)

    def test_example_rejected_in_local_realm(self):
        self.options["--realm"] = "owned-local"
        self.decision(20, "REALM_MISMATCH")

    def test_expired_example_and_snapshot(self):
        policy = json.loads((CURRENT / "review/policy.json").read_bytes())
        self.options["--as-of"] = policy["valid_until"]
        self.decision(20, "POLICY_EXPIRED")
        trust = json.loads((CURRENT / "review/trust.json").read_bytes())
        age = policy["max_age_s"]["snapshot"]
        stale = datetime.fromisoformat(trust["snapshot_at"]) + timedelta(seconds=age + 1)
        self.assertLess(stale, datetime.fromisoformat(policy["valid_until"]))
        self.options["--as-of"] = stale.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.decision(20, "TRUST_EXPIRED")

    def test_changed_artifact_same_release_and_size(self):
        root = self.copy_example()
        path = root / "case" / "artifact.bin"
        original = path.read_bytes()
        path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        self.decision(20, "ARTIFACT_DIGEST_MISMATCH")

    def test_missing_inventoried_receipt(self):
        root = self.copy_example()
        (root / "case" / RECEIPT).unlink()
        data = json.loads(self.decision(20, "INVENTORY_MEMBER_MISSING"))
        self.assertEqual(data["reason"]["slot"], "test-01")

    def test_policy_pin_covers_original_bytes(self):
        root = self.copy_example()
        policy_path = root / "review" / "policy.json"
        policy_path.write_bytes(policy_path.read_bytes() + b" ")
        self.decision(20, "POLICY_PIN_MISMATCH")

    def test_witness_requirement_is_never_silently_downgraded(self):
        root = self.copy_example()
        policy_path = root / "review" / "policy.json"
        policy = json.loads(policy_path.read_bytes())
        policy["time_basis"] = "witness_required"
        raw = json.dumps(policy, indent=2).encode("utf-8") + b"\n"
        policy_path.write_bytes(raw)
        self.options["--policy-sha256"] = sha256(raw).hexdigest()
        self.decision(20, "WITNESS_MISSING")

    def test_intentional_omission_with_new_reviewer_pin(self):
        root = self.copy_example()
        (root / "case" / RECEIPT).unlink()
        policy_path = root / "review" / "policy.json"
        policy = json.loads(policy_path.read_bytes())
        policy["inventory"] = [r for r in policy["inventory"] if r["slot"] != "test-01"]
        raw = json.dumps(policy, indent=2).encode("utf-8") + b"\n"
        policy_path.write_bytes(raw)
        self.options["--policy-sha256"] = sha256(raw).hexdigest()
        self.decision(10, "ARTIFACT_TEST_MISSING")

    def test_synthetic_policy_is_not_an_owned_review(self):
        root = self.copy_example()
        path = root / "review/policy.json"
        policy = json.loads(path.read_bytes())
        policy["realm"] = "synthetic"
        payload = json.dumps(policy).encode()
        path.write_bytes(payload)
        self.options["--policy-sha256"] = sha256(payload).hexdigest()
        self.decision(20, "REALM_MISMATCH")
