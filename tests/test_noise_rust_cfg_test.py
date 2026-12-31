#!/usr/bin/env python3
"""A password in a Rust #[cfg(test)] module is not ranked HIGH; the same line in program code still is."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

CI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ci")
# joined here so that this file holds no such address itself
LINE = '    let u = "postgres://app:' + 'Xk29fQz81mPw@db.internal.acme.io/shop";\n'
MODULE = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n    " + LINE + "    }\n}\n"


def severities(source):
    with tempfile.TemporaryDirectory() as d:
        repo, out = os.path.join(d, "repo"), os.path.join(d, "out")
        os.makedirs(os.path.join(repo, "src"))
        with open(os.path.join(repo, "src", "db.rs"), "w", newline="\n") as f:
            f.write(source)
        subprocess.run([sys.executable, CI, repo, "--out", out, "--fail-on", "NONE"], capture_output=True, timeout=200)
        with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
            sarif = json.load(f)
    return [r["level"] for run in sarif["runs"] for r in run["results"]]


class RustTestModule(unittest.TestCase):
    def test_program_code_stays_high(self):
        self.assertIn("error", severities("fn connect() {\n" + LINE + "}\n"))

    def test_test_module_is_not_high(self):
        self.assertNotIn("error", severities("fn a() {}\n\n" + MODULE))

    def test_code_after_the_module_stays_high(self):
        self.assertIn("error", severities(MODULE + "\nfn connect() {\n" + LINE + "}\n"))


if __name__ == "__main__":
    unittest.main()
