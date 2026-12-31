"""Rebuild only the owned application. Keep diagnostic observations on failure."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tools import make_example
from fixattest.decision import evaluate


class Producer(TestCase):
    def test_regenerate_then_review(self):
        new = make_example.generate()
        base = Path("examples/current")
        for name in ("case/artifact.bin", "source.txt", "observations.json"):
            self.assertEqual(new[name], (base / name).read_bytes())
        self.assertNotEqual(new["review/trust.json"], (base / "review/trust.json").read_bytes())
        self.assertNotIn(b"PRIVATE KEY", b"".join(new.values()))
        with TemporaryDirectory(dir=".") as tmp:
            root = Path(tmp).relative_to(Path.cwd())
            for name, raw in new.items():
                (root / name).parent.mkdir(exist_ok=True)
                (root / name).write_bytes(raw)
            report = evaluate(
                str(root / "review"),
                str(root / "case"),
                "owned-example",
                new["PIN"].decode().strip(),
                new["AS_OF"].decode().strip(),
            )
            self.assertEqual(report["primary_reason"], "POLICY_SATISFIED")

    def test_unfavorable_observations_retained_without_authorizing_a_claim(self):
        with TemporaryDirectory(dir=".") as tmp:
            out = Path(tmp) / "result"
            failed = (b"owned", b"fixed source", [{"id": "SUM01", "outcome": "FAIL"}])
            with (
                patch.object(make_example, "produce", return_value=failed),
                patch.object(make_example.sys, "argv", ["example", str(out)]),
            ):
                with self.assertRaises(SystemExit):
                    make_example.main()
            self.assertEqual(
                json.loads((out / "failed-observations.json").read_bytes())["after_claim"],
                failed[2],
            )
            self.assertFalse((out / "PIN").exists())
            self.assertEqual(list((out / "case").iterdir()), [])
