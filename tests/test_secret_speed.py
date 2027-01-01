"""Shortcuts in the secret search change its speed, never its answer."""
import importlib.machinery
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_loader = importlib.machinery.SourceFileLoader("s2", os.path.join(ROOT, "bin", "vorwatch-secrets2"))
s2 = importlib.util.module_from_spec(importlib.util.spec_from_loader("s2", _loader))
_loader.exec_module(s2)

AZ = "q7Rk2ZtVw9LmX4bNc8HsJ1dPf6GyA3uEoT5iBv0W"
KEYS = {"AWS access key": "AKIA" + AZ.upper()[:16], "GitHub token": "gho_" + AZ[:36], "GitLab token": "glpat-" + AZ[:20],
        "Slack token": "xoxb-" + AZ[:20], "payment live secret key": "rk_live_" + AZ[:24], "AI provider key": "sk-" + AZ[:36],
        "Google API key": "AIza" + AZ[:35], "password in a URL": "redis://u1:" + AZ[:12] + "@db.corp.net/0",
        "private key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + AZ + AZ + "\n-----END RSA " + "PRIVATE KEY-----"}


class Same(unittest.TestCase):
    def test_hinted_lines(self):
        lines = ["", "x = 1", "PassWord=a token key", "\u0130 secret", "db:5432:app:me:pw", "plain", "a://b", "", "\r", "KEY"]
        text = "\n".join(lines * 3)
        want = [n for n, x in enumerate(text.split("\n"), 1) if any(w in x.lower() for w in s2.HINTS) or s2.PGPASS_HINT.search(x)]
        self.assertEqual(s2.hinted(text), want)
        self.assertEqual(s2.hinted(""), [])
        want = [n for n, x in enumerate(text.split("\n"), 1) if s2.PAIR_HINT.search(x)]
        self.assertLessEqual(set(want), set(s2.hinted(text, s2.PAIR_WORDS)))
        for word in ("passw", "passph", "pwd", "x_pw", "secret", "nonce", "session", "cookie", "client", "sign", "salt", "cred", "auth"):
            self.assertTrue(s2.PAIR_HINT.search(word.upper()) and s2.hinted(word.upper(), s2.PAIR_WORDS), word)

    def test_every_first_pass_format_is_still_found(self):
        seen = set()
        for kind, rx in s2.shapes():
            for name, value in KEYS.items():
                if rx.search(value):
                    self.assertIn(kind, {k for k, _ in s2._appscan[0].shape_matches("a\n" + value)}, name)
                    seen.add(kind)
        self.assertEqual(seen - {"hard-coded secret"}, set(s2._appscan[0].SHAPE_NEEDS))

    def test_the_same_member_in_two_archives(self):
        data = ("t = '" + KEYS["GitHub token"] + "'\n").encode()
        with tempfile.TemporaryDirectory() as d:
            run = s2.vwp.Run()
            for name in ("a-1.tgz", "a-2.tgz"):
                path = os.path.join(d, name)
                with tarfile.open(path, "w:gz") as box:
                    info = tarfile.TarInfo("package/x.js")
                    info.size = len(data)
                    box.addfile(info, io.BytesIO(data))
                s2.archive(run, d, path)
        self.assertEqual(sorted(f[2].replace("\\", "/").rsplit("/", 3)[-2].split("/")[-1] for f in run.finds if "GitHub" in f[3]),
                         ["a-1.tgz!package", "a-2.tgz!package"])

    def test_workers_change_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".npm", "_cacache"))
            for i in range(90):
                with open(os.path.join(d, "f%02d.py" % i), "w") as f:
                    f.write("# %d\nx = 1\n" % i + ("token = '%s%02d'\n" % (KEYS["GitHub token"][:-2], i) if i % 3 == 0 else "")
                            + ("db_password = 'Vq8#rT2%02dzLm9w'\n" % i if i % 5 == 0 else ""))
            for name in ("b-1.tgz", "b-2.tgz"):
                with tarfile.open(os.path.join(d, name), "w:gz") as box:
                    for i in range(0, 60, 2):
                        box.add(os.path.join(d, "f%02d.py" % i), "package/f%02d.py" % i)
            shutil.copy(os.path.join(d, "f00.py"), os.path.join(d, ".npm", "_cacache", "aa.py"))
            out = {}
            for jobs in ("1", "3"):
                for flag in ((), ("--all",)):
                    env = dict(os.environ, VORWATCH_PAR_ROOTS=d, VORWATCH_APP_JOBS=jobs, VORWATCH_DIR=d)
                    done = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-secrets2"), *flag], env=env,
                                          capture_output=True, text=True, timeout=120)
                    out[jobs, flag] = done.stdout
                    self.assertEqual(done.stderr, "")
        for flag in ((), ("--all",)):
            self.assertEqual(out["1", flag], out["3", flag])
            self.assertIn("f05.py", out["1", flag])
            for name in ("b-1.tgz!package/f06.py", "b-2.tgz!package/f06.py"):
                self.assertIn(name, out["1", flag])
            self.assertNotIn("_cacache", out["1", flag])
        self.assertIn("f03.py", out["1", ("--all",)])

    def test_a_failed_worker_loses_no_file(self):
        class Broken:
            def submit(self, *a):
                raise RuntimeError

            def shutdown(self, **k):
                pass
        got = []
        w = s2.Workers()
        w.pool = Broken()
        for i in range(5):
            name = "a%d.py" % i
            w.add(lambda result, name=name: got.append((name, result[0])), s2.searched, name, "db_password = 'Vq8#rT2kzLm9w'\n", False)
        w.finish()
        self.assertEqual([p for p, hits in got if hits], ["a%d.py" % i for i in range(5)])


if __name__ == "__main__":
    unittest.main()
