#!/usr/bin/env python3
"""round 21 (part a): what the round 20 fixes left open. Synthetic, offline; every value is made up here.

1. vorwatch-notify-chat and -notify-more keep a short word the 4000-character cut goes through out of the message
   (round 20), but judged words before control characters were made spaces: a control character between a long run
   and a key joined them into one long "word", which was kept; the run then folded to "[long value]" and the first
   characters of the key were sent.
2. vorwatch-ci --changed read every file of a submodule that was added or moved (round 20), but not of a submodule
   inside it: that one was a folder name again, skipped without a word, and the gate passed.
"""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
NET = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
       "HTTPS_PROXY": "http://127.0.0.1:9", "no_proxy": "localhost,127.0.0.1,::1", "NO_PROXY": "localhost,127.0.0.1,::1"}


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r21a", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def env_for(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env.update(NET, HOME=home)
    return env


class CutJoinedByControl(unittest.TestCase):
    KEY = "ghp_" + "Zq7Lw2Xr9Kd4Mn8Pb3Vt6Yc1Hs5Jf0Ga2Qe"     # a made-up token shape

    def test_no_part_of_the_key_is_sent(self):
        for name in ("vorwatch-notify-chat", "vorwatch-notify-more"):
            mod = load(name)
            for sep in ("\x00", "\x01", "\x1b", "\x7f", "\x9b", "\u2028", " ", ";", "|"):
                for cut in (8, 14, 19):
                    line = "ALERT " + "a" * (4000 - cut - 7) + sep + self.KEY
                    self.assertEqual(line[4000 - cut:4000], self.KEY[:cut])
                    out = mod.clean(line)
                    with self.subTest(name=name, sep=repr(sep), cut=cut):
                        self.assertNotIn(self.KEY[4:cut], out)

    def test_short_lines_are_kept(self):
        for name in ("vorwatch-notify-chat", "vorwatch-notify-more"):
            out = load(name).clean("ALERT: New listening port 8080\x01by nginx")
            self.assertIn("New listening port 8080 by nginx", out)


class NestedSubmodule(unittest.TestCase):
    BAD = "import os\nfrom flask import request\ndef f():\n    os.system('ls ' + request.args['d'])\n"

    def run_ci(self, d, top, *more):
        return subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), top, "--fail-on", "HIGH",
                               "--out", os.path.join(d, "out"), "--changed"] + list(more), env=env_for(d),
                              capture_output=True, text=True, timeout=300)

    def make(self, d, nested_bad):
        g = ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "protocol.file.allow=always"]
        env = env_for(d)

        def repo(p, text):
            os.mkdir(p)
            subprocess.run(g + ["init", "-q", p], check=True, env=env)
            with open(os.path.join(p, "a.py"), "w") as f:
                f.write(text)
            subprocess.run(g + ["-C", p, "add", "-A"], check=True, env=env)
            subprocess.run(g + ["-C", p, "commit", "-qm", "1"], check=True, env=env)
        inner, mid, top = (os.path.join(d, n) for n in ("inner", "mid", "top"))
        repo(inner, self.BAD if nested_bad else "y = 3\n")
        repo(mid, "y = 2\n")
        subprocess.run(g + ["-C", mid, "submodule", "add", "-q", inner, "inner"], check=True, env=env, capture_output=True)
        subprocess.run(g + ["-C", mid, "commit", "-qm", "sub"], check=True, env=env)
        repo(top, "x = 1\n")
        subprocess.run(g + ["-C", top, "submodule", "add", "-q", mid, "mid"], check=True, env=env, capture_output=True)
        subprocess.run(g + ["-C", top, "submodule", "update", "-q", "--init", "--recursive"], check=True, env=env,
                       capture_output=True)
        subprocess.run(g + ["-C", top, "commit", "-qm", "sub"], check=True, env=env)
        return top

    def test_nested_submodule_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_ci(d, self.make(d, True))
            self.assertEqual(r.returncode, 1, r.stdout[-1500:] + r.stderr[-800:])

    def test_safe_nested_submodule_passes(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_ci(d, self.make(d, False))
            self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-800:])


if __name__ == "__main__":
    unittest.main()
