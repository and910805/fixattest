"""The release manifest contains reviewable text only."""

from pathlib import Path
import unittest
import json
from tools.source_archive import sources
from fixattest import VERSION


class Source(unittest.TestCase):
    def test_source_only(self):
        files = sources()
        self.assertIn("LICENSE", files)
        self.assertIn("NOTICE", files)
        project = json.loads(files["dependencies.spdx.json"])["packages"][0]
        self.assertEqual((project["name"], project["licenseDeclared"]), ("fixattest", "Apache-2.0"))
        for n in files:
            self.assertFalse(
                n.startswith(("legacy/", "examples/", "evidence/", "dist/", "wheels/", ".github/"))
            )
            self.assertFalse(
                n.endswith((".pem", ".key", ".whl", ".pyz", ".bin", ".zip", ".tar.gz"))
            )
        self.assertEqual(
            json.loads(files["dependencies.spdx.json"])["packages"][0]["versionInfo"], VERSION
        )
        self.assertTrue(
            Path("application.lock").read_text().startswith("fixattest==" + VERSION + " ")
        )
