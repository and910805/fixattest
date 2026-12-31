"""Operational failures supersede decisions. No artifact or network actions."""

import contextlib
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch
from fixattest import cli
from fixattest.profile import Invalid

BASE = Path("examples/current")
ARGS = [
    "verify",
    "--case",
    str(BASE / "case"),
    "--review",
    str(BASE / "review"),
    "--realm",
    "owned-example",
    "--as-of",
    (BASE / "AS_OF").read_text().strip(),
    "--format",
    "json",
    "--policy-sha256",
    (BASE / "PIN").read_text().strip(),
]


class OperationTests(unittest.TestCase):
    def action(self, args, code, message):
        with contextlib.redirect_stderr(StringIO()) as err:
            self.assertEqual(cli.main(args), code)
        self.assertEqual(err.getvalue(), message + "\n")

    def test_invalid_flags_before_io(self):
        with patch.object(cli, "evaluate") as evaluate:
            self.action(ARGS[:-1], 64, "USAGE_ERROR (use --help)")
            evaluate.assert_not_called()

    def test_read_error_supersedes_expected_pin_failure(self):
        with (
            patch("fixattest.decision.collect", side_effect=OSError("private details")),
            patch.object(cli, "emit") as emit,
        ):
            self.action([*ARGS[:-1], "0" * 64], 70, "READ_ERROR")
            emit.assert_not_called()

    def test_output_error_supersedes_verified_and_rejected_results(self):
        for pin in (ARGS[-1], "0" * 64):
            with (
                self.subTest(pin=pin),
                patch.object(cli, "emit", side_effect=OSError("private details")),
            ):
                self.action([*ARGS[:-1], pin], 70, "OUTPUT_ERROR")

    def test_jcs_error_no_fallback(self):
        with (
            patch.object(cli, "canonical", side_effect=Invalid("private details")),
            patch.object(cli, "emit") as emit,
        ):
            self.action(ARGS, 70, "OUTPUT_ERROR")
            emit.assert_not_called()

    def test_short_writes_complete(self):
        written = bytearray()

        def short(fd, buf):
            self.assertEqual(fd, 1)
            written.extend(buf[:3])
            return min(len(buf), 3)

        with patch.object(cli.os, "write", side_effect=short):
            cli.emit(b"complete\n")
        self.assertEqual(bytes(written), b"complete\n")
        with patch.object(cli.os, "write", return_value=0):
            self.action(ARGS, 70, "OUTPUT_ERROR")

    def test_no_code_execution_requested_by_evaluator(self):
        with (
            patch("subprocess.Popen", side_effect=AssertionError),
            patch("os.system", side_effect=AssertionError),
            patch.object(cli, "emit") as emit,
        ):
            self.action_no_error()
            self.assertIn(b"VERIFIED_UNDER_POLICY", emit.call_args.args[0])

    def action_no_error(self):
        self.assertEqual(cli.main(ARGS), 0)
