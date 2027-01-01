#!/usr/bin/env python3
"""docs/CLOUD-AND-PRIVACY.md and vorwatch cloud: fix-commits also reads pull request patches from
patch-diff.githubusercontent.com and looks the advisory's CVE, PYSEC or GHSA ids up at api.osv.dev. Both must be listed."""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FixCommitsHosts(unittest.TestCase):
    def test_code_uses_these_hosts(self):
        with open(os.path.join(ROOT, "bin", "vorwatch-callgraph"), encoding="utf-8") as f:
            code = f.read()
        self.assertIn("https://patch-diff.githubusercontent.com/raw/", code)
        self.assertIn('self.libscan.get("/vulns/" + alias)', code)

    def test_privacy_page_lists_them(self):
        with open(os.path.join(ROOT, "docs", "CLOUD-AND-PRIVACY.md"), encoding="utf-8") as f:
            row = [l for l in f if l.startswith("| `fix-commits` |")]
        self.assertEqual(len(row), 1)
        to = row[0].split("|")[2]
        for host in ("github.com", "patch-diff.githubusercontent.com", "api.osv.dev"):
            self.assertIn(host, to)

    def test_cloud_list_names_them(self):
        with open(os.path.join(ROOT, "bin", "vorwatch-cloud"), encoding="utf-8") as f:
            text = f.read()
        m = re.search(r'"fix-commits": \(False, True, "([^"]+)"', text)
        self.assertTrue(m)
        for host in ("patch-diff.githubusercontent.com", "api.osv.dev"):
            self.assertIn(host, m.group(1))


if __name__ == "__main__":
    unittest.main()
