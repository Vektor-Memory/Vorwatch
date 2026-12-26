#!/usr/bin/env python3
"""What a new user meets: fix commands, check --now, the report's permission and next-step blocks. No network."""
import importlib.machinery
import importlib.util
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


h = load("vorwatch-cvehistory")


def find(name, version, vid, fixed):
    return "FIND\tnpm\t%s\t%s\t%s\tHIGH\t%s\t/srv/shop/package-lock.json\t" % (name, version, vid, fixed)


class Fix(unittest.TestCase):
    def test_one_command_at_the_highest_version(self):
        with tempfile.TemporaryDirectory() as d:
            h.record(d, "libs", [find("lodash", "4.17.15", "GHSA-a", "4.18.0"), find("lodash", "4.17.15", "GHSA-b", "4.17.19"),
                                 find("minimist", "1.2.0", "GHSA-c", "0.2.4,1.2.6")], "2099-01-01", False, False, ["/srv"], None)
            out = io.StringIO()
            with redirect_stdout(out):
                h.main(["fix", d])
            commands = [x for x in out.getvalue().splitlines() if x.startswith("npm ")]
            self.assertEqual(sorted(commands), ["npm install lodash@4.18.0", "npm install minimist@1.2.6"])
            self.assertIn("GHSA-a GHSA-b", out.getvalue())

    def test_release_lines(self):
        self.assertEqual(h.fixed_for("0.2.0", "0.2.4,1.2.6"), "0.2.4")
        self.assertEqual(h.fixed_for("2.0.0", "0.2.4,1.2.6"), "")
        self.assertEqual(h.fixed_for("1.0", "1.3.0"), "1.3.0")


class Parallel(unittest.TestCase):
    def test_details_are_fetched_once_each_and_capped(self):
        lib = load("vorwatch-libscan")
        asked = []

        def get(path, timeout=20):
            asked.append(path)
            if path.endswith("/bad"):
                raise OSError("no")
            return {"id": path}

        lib.get, lib.MAX_DETAIL = get, 10
        cache = {"old": {}}
        lib.fetch_details(cache, [("npm", "a", "1", "x", ["old", "bad"] + ["v%d" % i for i in range(20)]),
                                  ("npm", "b", "1", "x", ["v1"])])
        self.assertEqual(len(cache), 11)   # the one held and MAX_DETAIL new ones
        self.assertEqual(len(asked), len(set(asked)))


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "the vorwatch script runs on Linux")
class Script(unittest.TestCase):
    def run_it(self, d, *args):
        env = dict(os.environ, VORWATCH_DIR=d, HOME=d, VORWATCH_CONFIG=os.path.join(d, "none.conf"), VORWATCH_OFFLINE="true")
        return subprocess.run(["bash", os.path.join(BIN, "vorwatch")] + list(args), env=env, capture_output=True,
                              text=True, timeout=120)

    def test_report_lists_files_and_next_steps(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "perms-state.txt"), "w") as f:
                f.write("/opt/tools/backup.sh\n")
            with open(os.path.join(d, "app-findings.txt"), "w") as f:
                f.write("HIGH APP-WATCH: secrets - /x: y\n      why it matters: z\n      how to fix: w\n      tried: -\n")
            out = self.run_it(d, "report").stdout
            self.assertIn("world-writable or ownerless: /opt/tools/backup.sh (chmod o-w", out)
            self.assertIn("Open now: 1 application, 0 library (critical or high), 1 server settings and files.", out)
            self.assertIn("sudo vorwatch check --now", out)

    def test_check_refuses_an_unknown_option(self):
        with tempfile.TemporaryDirectory() as d:
            got = self.run_it(d, "check", "--later")
            self.assertEqual(got.returncode, 2)
            self.assertIn("--now", got.stderr)


if __name__ == "__main__":
    unittest.main()
