"""Owned reader boundaries (19, S2, S3). Private copies and simulated observations only."""

from contextlib import chdir
from hashlib import sha256
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from fixattest.contracts import Problem, SIZE_LIMIT, SMALL
from fixattest import reader


PROJECT = Path(__file__).resolve().parents[1]
CURRENT = Path("examples/current")
RECEIPT = "test-01.dsse.json"


def observed(info, **changes):
    """Change the reported metadata without changing the stored object."""
    fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
    return SimpleNamespace(**(fields | changes))


class ReaderContract(TestCase):
    def test_root_grammar(self):
        for name in (
            "review",
            "case",
            "examples/current/case",
            "examples/current/review",
            "a.B-1/_2",
            "a/.private",
            "xyz/..valid",
        ):
            self.assertTrue(reader.valid_root(name), name)
        for name in (
            "",
            "/",
            "/case",
            "c/",
            "c//k",
            ".",
            "..",
            "c/.",
            "../c",
            "x/../d",
            "c\\a",
            "c:d",
            "file://case",
            "a b",
            "é",
            "a\x00",
            "a\n",
        ):
            self.assertFalse(reader.valid_root(name), repr(name))


class PrivateObservations(TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir=PROJECT))
        self.enterContext(chdir(tmp))
        self.review = CURRENT / "review"
        self.case = CURRENT / "case"
        self.review.mkdir(parents=True)
        self.case.mkdir()

    def collect(self):
        return reader.collect(str(self.review), str(self.case))

    def test_S2_reference_bytes_and_roles(self):
        members = {
            "policy": self.review / "policy.json",
            "trust": self.review / "trust.json",
            "artifact": self.case / "artifact.bin",
            "claim": self.case / "claim.dsse.json",
            "build": self.case / "build.dsse.json",
            "sbom": self.case / "sbom.dsse.json",
            "test-01": self.case / RECEIPT,
        }
        expected = {}
        for role, name in members.items():
            expected[role] = (PROJECT / name).read_bytes()
            name.write_bytes(expected[role])
        items = self.collect()
        self.assertEqual([item.role for item in items], list(members))
        self.assertEqual(items[2].size, 666)
        self.assertEqual(
            items[2].digest,
            "a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979",
        )
        for item in items:
            raw = expected[item.role]
            self.assertEqual(item.size, len(raw))
            self.assertEqual(item.digest, sha256(raw).hexdigest())
            if item.role == "artifact":
                self.assertIsNone(item.raw)
            else:
                self.assertIs(type(item.raw), bytes)
                self.assertEqual(item.raw, raw)

    def test_slots_do_not_shift_when_a_receipt_is_absent(self):
        # Inventory policy decides whether the absence matters. Never renumber.
        for suffix in ("04", "02"):
            (self.case / f"test-{suffix}.dsse.json").write_bytes(b"receipt")
        self.assertEqual([item.role for item in self.collect()], ["test-02", "test-04"])

    def test_review_rejects_legacy_members(self):
        for name in ("release.json", "plan.json"):
            file = self.review / name
            file.write_bytes(b"{}")
            with self.subTest(name=name), patch.object(os, "read") as read:
                self.rejects("UNSAFE_INPUT")
                read.assert_not_called()
            file.unlink()

    def rejects(self, code):
        with self.assertRaises(Problem) as error:
            self.collect()
        self.assertEqual(error.exception.code, code)

    def test_missing_members_and_unavailable_root(self):
        self.assertEqual(self.collect(), [])
        with self.assertRaises(FileNotFoundError):
            reader.collect(str(self.review), "missing")

    def test_S2_separate_roots(self):
        with self.assertRaises(Problem) as error:
            reader.collect(str(self.review), str(self.review))
        self.assertEqual(error.exception.code, "UNSAFE_INPUT")

    def test_S2_unknown_member_is_never_read(self):
        (self.case / "unexpected").write_bytes(b"synthetic")
        with patch.object(os, "read") as read:
            self.rejects("UNSAFE_INPUT")
            read.assert_not_called()

    def test_S2_nested_directory_at_allowed_name(self):
        (self.case / RECEIPT).mkdir()
        self.rejects("UNSAFE_INPUT")

    def test_S2_links_special_files_and_visible_device_boundary(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        original = os.stat
        for name, metadata in [
            ("examples", {"st_mode": stat.S_IFLNK}),
            ("current", {"st_mode": stat.S_IFLNK}),
            ("review", {"st_mode": stat.S_IFLNK}),
            ("case", {"st_mode": stat.S_IFLNK}),
            (RECEIPT, {"st_mode": stat.S_IFLNK}),
            (RECEIPT, {"st_mode": stat.S_IFIFO}),
            (RECEIPT, {"st_mode": stat.S_IFCHR}),
            (RECEIPT, {"st_nlink": 2}),
            (RECEIPT, {"st_dev": -1}),
        ]:

            def probe(path, **kwargs):
                info = original(path, **kwargs)
                if path == name:
                    self.assertIs(kwargs["follow_symlinks"], False)
                    return observed(info, **metadata)
                return info

            with (
                self.subTest(name=name, change=metadata),
                patch.object(os, "stat", probe),
                patch.object(os, "read") as read,
            ):
                self.rejects("UNSAFE_INPUT")
                read.assert_not_called()

    def test_S2_reads_each_file_once_from_its_directory(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        with patch.object(os, "open", wraps=os.open) as op:
            self.collect()
        self.assertEqual([call.args[0] for call in op.call_args_list].count(RECEIPT), 1)
        for call in op.call_args_list:
            name, flags = call.args[:2]
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertTrue(flags & os.O_NOFOLLOW)
            if name != ".":
                self.assertIsInstance(call.kwargs["dir_fd"], int)
            if name != RECEIPT:
                self.assertTrue(flags & os.O_DIRECTORY)

    def test_19_size_limits_before_read(self):
        for file, limit in (
            (self.case / "artifact.bin", SIZE_LIMIT),
            (self.case / RECEIPT, SMALL),
            (self.case / "sbom.dsse.json", SMALL),
            (self.review / "policy.json", SMALL),
        ):
            with file.open("xb") as stream:
                stream.truncate(limit + 1)
            with self.subTest(name=file.name), patch.object(os, "read") as read:
                self.rejects("LIMIT_EXCEEDED")
                read.assert_not_called()
            file.unlink()

    def test_19_aggregate_budget_excludes_artifact(self):
        slots = ("claim", "build", "sbom", "test-01", "test-02", "test-03")
        files = [self.case / (slot + ".dsse.json") for slot in slots]
        files += [self.review / (name + ".json") for name in ("policy", "trust")]
        for file in files:
            with file.open("xb") as stream:
                stream.truncate(SMALL)
        (self.case / "artifact.bin").write_bytes(b"opaque")
        self.assertEqual(len(self.collect()), 9)
        (self.case / "test-04.dsse.json").write_bytes(b"x")
        self.rejects("LIMIT_EXCEEDED")

    def test_S3_changed_listing(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        original = reader._members
        case_seen = False

        def changed(*args, **kwargs):
            nonlocal case_seen
            names = original(*args, **kwargs)
            if RECEIPT in names:
                if case_seen:
                    return set()
                case_seen = True
            return names

        with patch.object(reader, "_members", changed):
            self.rejects("INPUT_CHANGED")

    def test_S3_changed_file_after_read(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        original = os.fstat
        for field in ("st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"):
            with self.subTest(field=field), patch.object(os, "read", wraps=os.read) as read:

                def changed(fd):
                    info = original(fd)
                    if read.called and stat.S_ISREG(info.st_mode):
                        return observed(info, **{field: getattr(info, field) + 1})
                    return info

                with patch.object(os, "fstat", changed):
                    self.rejects("INPUT_CHANGED")

    def test_S3_file_disappears_after_listing(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        original = os.open

        def missing(name, *args, **kwargs):
            if name == RECEIPT:
                raise FileNotFoundError()
            return original(name, *args, **kwargs)

        with patch.object(os, "open", missing):
            self.rejects("INPUT_CHANGED")

    def test_S3_read_length_disagrees_with_observation(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        for body in (b"short", b"too long"):
            with patch.object(os, "read", side_effect=[body, b""]):
                self.rejects("INPUT_CHANGED")

    def test_read_failure_is_not_missing_evidence(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        with patch.object(os, "read", side_effect=PermissionError()):
            with self.assertRaises(PermissionError):
                self.collect()

    def test_19_streamed_artifact_and_short_reads(self):
        content = b"z" * (SMALL * 2 + 9)
        (self.case / "artifact.bin").write_bytes(content)
        original = os.read

        def short_read(fd, count):
            self.assertLessEqual(count, SMALL)
            return original(fd, min(count, 65_535))

        with patch.object(os, "read", short_read):
            (item,) = self.collect()
        self.assertEqual(item.digest, sha256(content).hexdigest())
        self.assertEqual(item.size, len(content))
        self.assertIsNone(item.raw)

    def test_S2_all_seven_envelopes_and_order(self):
        names = [
            "claim.dsse.json",
            "build.dsse.json",
            "sbom.dsse.json",
            *(f"test-{n:02d}.dsse.json" for n in range(1, 5)),
        ]
        for name in reversed(names):
            (self.case / name).write_bytes(name.encode("ascii"))
        items = self.collect()
        self.assertEqual(
            [i.role for i in items],
            ["claim", "build", "sbom", "test-01", "test-02", "test-03", "test-04"],
        )
        self.assertEqual([i.raw for i in items], [n.encode("ascii") for n in names])
        (self.case / "test-05.dsse.json").write_bytes(b"extra")
        self.rejects("UNSAFE_INPUT")

    def test_S3_descriptor_differs_from_directory_entry(self):
        (self.case / RECEIPT).write_bytes(b"receipt")
        original = os.fstat

        def changed(fd):
            info = original(fd)
            if stat.S_ISREG(info.st_mode):
                return observed(info, st_ino=info.st_ino + 1)
            return info

        with patch.object(os, "fstat", changed), patch.object(os, "read") as read:
            self.rejects("INPUT_CHANGED")
            read.assert_not_called()
