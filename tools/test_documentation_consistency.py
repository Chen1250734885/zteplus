"""Offline checks for documentation consistency."""

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DocumentationConsistency(unittest.TestCase):
    def test_shared_package_size_exception(self):
        for name in ("README.md", "README_EN.md"):
            with self.subTest(name=name):
                lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
                claims = [line for line in lines if "9–30 KiB" in line]
                self.assertTrue(claims)
                for line in claims:
                    self.assertRegex(line, r"(?i)tailscale slim.*3\.65 MiB")
