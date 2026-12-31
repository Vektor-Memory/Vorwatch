"""Row G12: Swift (Vapor) and Scala (Play, Akka, http4s), methods on constructed objects. Each case has a safe twin,
run end to end through vorwatch-appscan. Cases: tests/r37_obj_cases.py. python3 tests/test_r37_obj.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r37_obj_cases as C  # noqa: E402

APPSCAN = os.path.join(HERE, "..", "bin", "vorwatch-appscan")
MISSED = set()
FLAGGED = {"swift controller builder redirect"}     # the one-file line rule cannot see that the other file fixes the start


def run_all(cases=C.CASES):
    top = tempfile.mkdtemp(prefix="vorwatch-r37-")
    dirs = {}
    for name, (bad, good) in cases.items():
        for kind, files in (("bad", bad), ("good", good)):
            d = os.path.join(top, re.sub(r"\W+", "_", name), kind)
            for fn, code in files.items():
                os.makedirs(os.path.dirname(os.path.join(d, fn)), exist_ok=True)
                with open(os.path.join(d, fn), "w", encoding="utf-8") as f:
                    f.write(code)
            dirs[d] = (name, kind)
    env = dict(os.environ, VORWATCH_OFFLINE="true", VORWATCH_APP_DIRS=" ".join(dirs), VORWATCH_WEB_ROOTS="none",
               VORWATCH_ADMIN_URLS="none", VORWATCH_SHOW_EXTRA_TIER="")
    out = {}
    for tier, extra in (("default", []), ("extra", ["--extra-tier"])):
        text = subprocess.run([sys.executable, "-I", "-B", APPSCAN] + extra, env=env, capture_output=True, text=True,
                              timeout=900, cwd=top).stdout
        got = {}
        for line in text.split("\n"):
            p = line.split("\t")
            if len(p) > 4 and p[0] == "FIND" and p[1] == "code":
                f = p[3].rsplit(":", 1)[0]
                for d, key in dirs.items():
                    if f.startswith(d + os.sep):
                        got.setdefault(key, []).append(p[4])
        out[tier] = got
    return out


SPEED = """
import sys, time, importlib.machinery, importlib.util
sys.dont_write_bytecode = True
l = importlib.machinery.SourceFileLoader("s", sys.argv[1])
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("s", l)); l.exec_module(m)
for s in ('if (!a) "x" ' + " " * 20000 + "else", "if (!" + "a" * 20000, "if (!a) " * 3000, "if(!a)A" + " \\n" * 10000):
    t = time.time(); m.NEGATED_IF.sub("", s); assert time.time() - t < 1
head = 'class C {\\n  def h = Action { request =>\\n    val f = request.getQueryString("f").get\\n    '
assert m.scan_text(head + 'if (!ready(x)) ""\\n    else Source.fromFile(f).mkString\\n  }\\n}')
assert not m.scan_text(head + 'if (!Set("a").contains(f)) ""\\n    else Source.fromFile(f).mkString\\n  }\\n}')
"""


class NegatedIf(unittest.TestCase):
    def test_guard_and_speed(self):
        r = subprocess.run([sys.executable, "-I", "-B", "-c", SPEED, os.path.join(HERE, "..", "bin", "vorwatch-scalaflow")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)


class Objects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.got = run_all()

    def test_flawed_found(self):
        missed = {n for n in C.CASES if not self.got["default"].get((n, "bad"))}
        self.assertEqual(missed, MISSED)

    def test_twins_quiet(self):
        flagged = {n for n in C.CASES if self.got["default"].get((n, "good"))}
        self.assertEqual(flagged, FLAGGED)


if __name__ == "__main__":
    unittest.main()
