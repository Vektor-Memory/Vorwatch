#!/usr/bin/env python3
"""many findings in one file with an anchored verdict: filter (run before every alert) read and parsed the source
once per FIND line, and triage scanned every line once per finding. Both took minutes. Synthetic code."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
TRIAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-triage")
ENV = dict(os.environ, http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9")


def run(args, timeout):
    return subprocess.run([sys.executable, "-I", TRIAGE] + args, env=ENV, capture_output=True, text=True, timeout=timeout)


class ManyFindings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        ENV["VORWATCH_DIR"] = self.root

    def make(self, lines):
        src = os.path.join(self.root, "a.py")
        with open(src, "w") as f:
            f.write("\n".join(lines) + "\n")
        scan = os.path.join(self.root, "scan.txt")
        with open(scan, "w") as f:
            f.write("".join("FIND\tcode\tHIGH\t%s:%d\tinput reaches a shell command [cmd]\twhy\tfix\n" % (src, n)
                            for n, line in enumerate(lines, 1) if "os.system" in line))
        dec = os.path.join(self.root, "d.json")
        first = json.loads(run([scan, "--decisions", dec, "--json"], 120).stdout)["findings"][0]["id"]
        self.assertEqual(run(["false-alarm", first, "--reason", "checked", "--decisions", dec, scan], 120).returncode, 0)
        with open(dec) as f:
            self.assertTrue(json.load(f)[0]["anchor"])
        return scan, dec

    def test_filter_reads_each_source_once(self):
        lines = ["import os", ""]
        for i in range(1500):
            lines += ["def f%d(n):" % i, "    os.system('ls ' + n)", ""]
        scan, dec = self.make(lines)
        start = time.time()
        out = run(["filter", scan, "--decisions", dec], 30).stdout
        self.assertEqual(out.count("FIND"), 1499)
        self.assertLess(time.time() - start, 20)

    def test_triage_counts_copies_once_per_file(self):
        lines = ["import os"] + ["x = 1"] * 100000
        for i in range(1, 100000, 25):
            lines[i] = "os.system(x%d)" % i
        scan, dec = self.make(lines)
        start = time.time()
        out = run([scan, "--decisions", dec], 30).stdout
        self.assertIn("3999 problem(s), 1 ignored", out)
        self.assertLess(time.time() - start, 8)


if __name__ == "__main__":
    unittest.main()
