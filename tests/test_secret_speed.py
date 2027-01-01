"""Shortcuts in the secret search change its speed, never its answer."""
import importlib.machinery
import importlib.util
import io
import os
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


if __name__ == "__main__":
    unittest.main()
