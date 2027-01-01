#!/usr/bin/env python3
"""round 24 (part c): hangs and honesty. Synthetic data, offline.
1. A named pipe or a /dev/zero link given as a file argument (triage import-vex/filter, import-strix, rules --simulate,
   sarif, sarif --with, export, pr-comment) waited for ever or read until memory ran out: refused, non-zero exit.
2. vorwatch jobs called a valid settings file over 1 MB "not valid JSON": the limit is 8 MB, and a bigger file is "too big".
3. status and report printed 0 for an alerts log or known-IP file that could not be read (a pipe hung them): named on stdout.
4. vorwatch rules skipped a device or /dev/stdin given as a log without a word: "could not read" is printed."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VW = os.path.join(ROOT, "bin", "vorwatch")
PROXY = "http://127.0.0.1:9"


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
class R24C(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        os.makedirs(os.path.join(self.d, "home"))
        os.makedirs(os.path.join(self.d, "vw"))
        self.fifo = os.path.join(self.d, "pipe")
        os.mkfifo(self.fifo)
        self.zero = os.path.join(self.d, "zero.json")
        os.symlink("/dev/zero", self.zero)
        self.env = dict(os.environ, HOME=os.path.join(self.d, "home"), VORWATCH_DIR=os.path.join(self.d, "vw"),
                        http_proxy=PROXY, https_proxy=PROXY, HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY)

    def tearDown(self):
        self.tmp.cleanup()

    def run_vw(self, *args, env=None, timeout=25):
        return subprocess.run([VW] + list(args), capture_output=True, text=True, timeout=timeout, cwd=self.d,
                              env=env or self.env, stdin=subprocess.DEVNULL)

    def test_pipe_and_zero_arguments_refused(self):
        cases = [["triage", "import-vex", "X"], ["triage", "filter", "X"], ["import-strix", "X"],
                 ["rules", "--simulate", "X", "nginx"], ["sarif", "X"], ["sarif", "--with", "X"],
                 ["export", "json", "X"], ["pr-comment", "X"]]
        for path in (self.fifo, self.zero):
            for c in cases:
                args = [path if a == "X" else a for a in c]
                with self.subTest(args=args):
                    r = self.run_vw(*args)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("not a plain file", r.stdout + r.stderr)

    def test_jobs_big_valid_file_is_not_invalid(self):
        doc = json.dumps({"jobs": [{"name": "a", "file": "/nonexistent"}]})
        for size, want, not_want in ((1100000, None, "not valid JSON"), (9 * 1024 * 1024, "too big", "not valid JSON")):
            p = os.path.join(self.d, "jobs-%d.json" % size)
            with open(p, "w") as f:
                f.write(doc[:-1] + " " * size + "}")
            os.chmod(p, 0o600)
            r = self.run_vw("jobs", env=dict(self.env, VORWATCH_JOBS_CONFIG=p))
            out = r.stdout + r.stderr
            self.assertNotIn(not_want, out)
            if want:
                self.assertIn(want, out)

    def test_status_and_report_name_unreadable_files(self):
        vw = os.path.join(self.d, "vw")
        os.mkdir(os.path.join(vw, "alerts.log"))                 # a folder: cannot be read even by root
        os.mkfifo(os.path.join(vw, "seen-outbound-ips.txt"))     # a pipe: used to hang both commands
        for cmd in ("status", "report"):
            with self.subTest(cmd=cmd):
                r = self.run_vw(cmd, timeout=40)
                self.assertIn("could not read: %s" % os.path.join(vw, "alerts.log"), r.stdout)
                self.assertIn("could not read: %s" % os.path.join(vw, "seen-outbound-ips.txt"), r.stdout)

    def test_rules_device_log_is_named(self):
        r = self.run_vw("rules", env=dict(self.env, VORWATCH_NGINX_LOG="/dev/stdin", VORWATCH_AUTH_LOG="/dev/zero"))
        self.assertIn("could not read /dev/stdin", r.stdout)
        self.assertIn("could not read /dev/zero", r.stdout)
        self.assertEqual(r.stdout.count("could not read /dev/zero"), 1)


if __name__ == "__main__":
    unittest.main()
