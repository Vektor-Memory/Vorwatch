#!/usr/bin/env python3
"""A Rust #[cfg(test)] module closed by "} // mod tests" must not make the program code after it count as a test:
before the fix the password in connect() was not reported at all."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

CI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ci")
LINE = '    let u = "postgres://app:' + 'Xk29fQz81mPw@db.internal.acme.io/shop";\n'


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


class T(unittest.TestCase):
    def test_commented_close_keeps_later_code_high(self):
        mod = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert!(true);\n    }\n} // mod tests\n"
        self.assertIn("error", severities(mod + "\nfn connect() {\n" + LINE + "}\n"))

    def test_plain_module_still_test(self):
        mod = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n    " + LINE + "    }\n}\n"
        self.assertNotIn("error", severities("fn a() {}\n\n" + mod))


if __name__ == "__main__":
    unittest.main()
