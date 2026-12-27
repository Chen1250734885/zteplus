"""Offline checks for package size exceptions and the scope of ABI evidence."""

import re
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

    def test_roadmap_matches_offline_abi_samples(self):
        research = (ROOT / "docs/design/KMOD-EXPERIMENT-RESEARCH.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs/ROADMAP.md").read_text(encoding="utf-8")
        self.assertNotIn("必然触发 Kernel Panic", research)
        samples = next(line for line in research.splitlines() if line.startswith("在离线核查"))
        summary = roadmap.split("### 4.1", 1)[1].split("### ", 1)[0]
        pattern = r"`(SR\d{4}(?: \dB\d)?)`"
        expected = set(re.findall(pattern, samples))
        self.assertEqual(len(expected), 7)  # Six archives plus the 6.1.33 control.
        self.assertEqual(set(re.findall(pattern, summary)), expected)
