"""Check the fixed producer. Only the positive case launches RowTotals."""

import fcntl
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import stat
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile, ZIP_STORED

from tools import owned_build as owned


EXAMPLES = [("SUM01", ["1", "2"], "3"), ("SUM02", ["0"], "0"), ("SUM03", ["-7", "0", "2"], "-5")]
SOURCE = "3f9f0eda2d9eac115b0589aa59776ac9ffbde61d06380ce156a92fa53918c886"
ARTIFACT = "a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979"


class OwnedBuild(TestCase):
    def test_two_identical_builds_and_three_real_runs(self):
        builds = []
        build = owned._build
        run = subprocess.run
        launches = []

        def record():
            data = build()
            builds.append(data)
            return data

        def inspect(command, **options):
            self.assertEqual(len(builds), 2)
            (fd,) = options["pass_fds"]
            seals = fcntl.fcntl(fd, owned._GET_SEALS)
            self.assertEqual(seals & 0x0F, 0x0F)
            data = os.pread(fd, 667, 0)
            self.assertEqual(sha256(data).hexdigest(), ARTIFACT)
            self.assertEqual(
                command,
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    f"/proc/self/fd/{fd}",
                    *EXAMPLES[len(launches)][1],
                ],
            )
            self.assertEqual(options["env"], {})
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            temp = Path(options["cwd"])
            self.assertEqual(stat.S_IMODE(temp.stat().st_mode) & 0o077, 0)
            self.assertEqual(list(temp.iterdir()), [])
            launches.append(temp)
            return run(command, **options)

        with patch.object(owned, "_build", record), patch.object(subprocess, "run", inspect):
            artifact, source, results = owned.produce()
        self.assertEqual(owned.VERSION, "1.0.0")
        self.assertEqual(owned.CASES, EXAMPLES)
        self.assertEqual((len(source), sha256(source).hexdigest()), (546, SOURCE))
        self.assertEqual((len(artifact), sha256(artifact).hexdigest()), (666, ARTIFACT))
        self.assertEqual(builds, [artifact, artifact])
        self.assertEqual([sha256(b).hexdigest() for b in builds], [ARTIFACT, ARTIFACT])
        self.assertEqual(len(launches), 3)
        self.assertTrue(all(not path.exists() for path in launches))
        with ZipFile(BytesIO(artifact)) as archive:
            self.assertEqual(archive.namelist(), ["__main__.py"])
            entry = archive.getinfo("__main__.py")
            self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
            self.assertEqual(entry.compress_type, ZIP_STORED)
            self.assertEqual(archive.read(entry), source)
        self.assertEqual(
            results,
            [
                dict(id=name, args=args, expected=value, stdout=value, exit_code=0, outcome="PASS")
                for name, args, value in EXAMPLES
            ],
        )

    def test_no_artifact_or_path_argument(self):
        with patch.object(subprocess, "run") as run:
            for value in ("example.pyz", b"synthetic"):
                with self.assertRaises(TypeError):
                    owned.produce(value)
            run.assert_not_called()

    def test_unknown_source_rejected_before_build(self):
        with patch.object(owned, "_SOURCE", b"synthetic"), patch.object(owned, "_build") as build:
            with self.assertRaisesRegex(RuntimeError, "source pin"):
                owned.produce()
            build.assert_not_called()

    def test_nonmatching_or_unapproved_builds_never_launch(self):
        for outputs, message in [([b"a", b"b"], "rebuild"), ([b"a", b"a"], "artifact pin")]:
            with (
                patch.object(owned, "_build", side_effect=outputs),
                patch.object(subprocess, "run") as run,
            ):
                with self.assertRaisesRegex(RuntimeError, message):
                    owned.produce()
                run.assert_not_called()

    def test_incomplete_seals_never_launch(self):
        with patch.object(fcntl, "fcntl", return_value=0), patch.object(subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "file seals"):
                owned.produce()
            run.assert_not_called()

    def test_changed_readback_never_launches(self):
        with patch.object(os, "pread", return_value=b""), patch.object(subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "execution bytes"):
                owned.produce()
            run.assert_not_called()

    def test_fixed_examples_and_exact_observation_rules(self):
        failed = [
            subprocess.CompletedProcess([], 0, b"3\n\n", b""),
            subprocess.CompletedProcess([], 1, b"0\n", b""),
            subprocess.CompletedProcess([], 0, b"-5\n", b"unexpected"),
        ]
        with patch.object(owned, "CASES", []), patch.object(subprocess, "run", side_effect=failed):
            _, _, results = owned.produce()
        self.assertEqual([r["outcome"] for r in results], ["FAIL"] * 3)
        self.assertEqual(results[0]["stdout"], "3\n")
        self.assertEqual(results[1]["exit_code"], 1)
