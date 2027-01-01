"""round 26 micro fixes; synthetic values only, offline"""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r26", os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


class Redaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cloud, mcp = load("vorwatch-cloud"), load("vorwatch-mcp")
        cls.all = [cloud.redact_secrets, cloud.redact, load("vorwatch-gcommon").redact, mcp.clean]

    def test_scheme_name_kept(self):
        for f in self.all:
            for t in ("uses basic authentication here", "uses basic authentication.", "bearer authentication"):
                self.assertEqual(f(t), t)
            if f != self.all[1]:
                self.assertNotIn("QWxhZGRpbjpvcGVu", f("sent basic QWxhZGRpbjpvcGVu"))

    def test_zero_width(self):
        for f in self.all:
            for t in ("token=abcd\u200bEfgh1234ijkl", "TOKEN=abc\u200bEfgh1234"):
                self.assertNotIn("Efgh", f(t))

    def test_block_mark_one_line(self):
        for f in self.all:
            for t in ("password_name: | hunter2xyz", "db_password: |- hunter2xyz", "token: > hunter2xyz"):
                self.assertNotIn("hunter2", f(t))

    def test_fast(self):
        for t in ("password: |" + " " * 80000 + "a b", "a\u200b" * 40000, "\u200b" * 80000, "basic " * 13000,
                  "password" * 10000 + ": | "):
            start = time.process_time()      # CPU time: a busy machine does not count
            self.all[0](t)
            self.assertLess(time.process_time() - start, 1, t[:20])


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "needs bash")
class Report(unittest.TestCase):
    def test_counts_and_cap(self):
        with tempfile.TemporaryDirectory() as d:
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(os.path.join(d, "alerts.log"), "w") as f:
                f.write("[%s] ALERT: %sthreat blocklist\n" % (now, "a " * 20000))
                f.write("[2000-01-01 00:00:00] ALERT: old\n")
                f.write(("[%s] ALERT: FILE-WATCH: x changed\n" % now) * 30000)
            env = dict(os.environ, VORWATCH_DIR=d, VORWATCH_CONFIG=os.devnull)
            for rng, total in (("all", 30002), ("7d", 30001), ("24h", 30001)):
                start = time.time()
                out = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "report", "--range", rng], env=env,
                                     capture_output=True, text=True, timeout=120).stdout
                self.assertLess(time.time() - start, 30)
                self.assertRegex(out, r"Total alerts logged: +%d\b" % total)
                self.assertIn("threat blocklist", out)
                self.assertLess(max(map(len, out.split("\n"))), 9000)


@unittest.skipIf(not shutil.which("git"), "needs git")
class Submodule(unittest.TestCase):
    def test_absent_is_not_checked(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + list(a),
                                      check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "a")
            git("update-index", "--add", "--cacheinfo", "160000," + git("rev-parse", "HEAD") + ",sub")
            git("commit", "-q", "-m", "b")
            for there in (False, True):
                if there:
                    os.mkdir(os.path.join(d, "sub"))
                env = dict(os.environ, VORWATCH_DIR=d, VORWATCH_CONFIG=os.devnull)
                r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ci"), d, "--since", "HEAD~1", "--out",
                                    os.path.join(d, "out")], env=env, capture_output=True, text=True, timeout=300)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("submodule sub is not checked out", r.stdout)


if __name__ == "__main__":
    unittest.main()
