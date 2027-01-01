#!/usr/bin/env python3
"""round 32, part e: a package with known issues but no upgrade in apt's lists (stale lists, a held package, a release
whose fix needs a subscription) was left out of the report without a word. Stand-ins only: nothing is asked or run."""
import os
import re
import shutil
import subprocess
import unittest

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch"), encoding="utf-8").read()


def function(name):
    return re.search(r"(?ms)^%s\(\) \{.*?^\}\n" % name, SRC).group(0)


@unittest.skipUnless(shutil.which("bash") and os.name == "posix", "needs a POSIX bash")
class Hidden(unittest.TestCase):
    def report(self, upgradable):
        script = "".join(function(n) for n in ("filter_upgradable", "_distinct_ids", "_group_findings", "_apt_fix",
                                               "report_vulnerabilities_text"))
        script += """
VULN_SCAN=true KEV_SCAN=false VULN_CACHE=/nonexistent DIR=/nonexistent
_dpkg_scanned() { :; }; _gate() { :; }; fetch_kev() { :; }; kev_fresh() { :; }; kev_matches() { :; }
scan_vulnerabilities() { printf 'libc6 2.39-1: CVE-2026-136270\\nzlib1g 1.3: CVE-2000-1\\n'; }
apt() { printf '%s\\n' %s; }
report_vulnerabilities_text
""" % ("%s\\n", " ".join("'%s/x 2 amd64'" % p for p in upgradable))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60).stdout

    def test_hidden_package_is_named(self):
        out = self.report(["zlib1g"])
        self.assertIn("no upgrade in apt's lists", out)
        self.assertIn("libc6", out)

    def test_nothing_extra_when_all_are_listed(self):
        self.assertNotIn("no upgrade in apt's lists", self.report(["zlib1g", "libc6"]))


if __name__ == "__main__":
    unittest.main()
