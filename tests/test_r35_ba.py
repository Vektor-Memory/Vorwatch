"""Recall on code the rules were not written from: synthetic Python and Java cases, each with a safe twin, run through
vorwatch-appscan as a user would (default tier and extra tier). The cases are in tests/r35_cases.py; HELD was written
before the engines were changed for this round, DEV is what the changes were made from. python3 tests/test_r35_ba.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r35_cases as C  # noqa: E402

APPSCAN = os.path.join(HERE, "..", "bin", "vorwatch-appscan")
# known gaps, kept so that a change in either direction is seen
MISSED = {"java supplier lambda exec"}                        # a lambda kept in a variable and called later is not followed
FLAGGED = {"py namedtuple field",                             # collections.namedtuple fields are not told apart
           "py lxml resolve entities"}                        # the twin also echoes the parsed request body: an honest finding


def run_all():
    top = tempfile.mkdtemp(prefix="vorwatch-r35-")
    dirs = {}
    for half, cases in (("held", C.HELD), ("dev", C.DEV)):
        for name, (lang, _, bad, good) in cases.items():
            for kind, code in (("bad", bad), ("good", good)):
                d = os.path.join(top, half, re.sub(r"\W+", "_", name), kind)
                os.makedirs(d)
                fn = "a.py" if lang == "py" else ("C.java" if "class C " in code else "S.java")
                with open(os.path.join(d, fn), "w", encoding="utf-8") as f:
                    f.write(code)
                dirs[d] = (name, kind)
    env = dict(os.environ, VORWATCH_OFFLINE="true", VORWATCH_APP_DIRS=" ".join(dirs), VORWATCH_WEB_ROOTS="none",
               VORWATCH_ADMIN_URLS="none", VORWATCH_SHOW_EXTRA_TIER="",
               VORWATCH_APP_TIMEOUT="800", VORWATCH_TAINT_SECONDS="600")   # recall, not speed: a busy machine must not cut it
    out = {}
    for tier, extra in (("default", []), ("extra", ["--extra-tier"])):
        text = subprocess.run([sys.executable, "-I", "-B", APPSCAN] + extra, env=env, capture_output=True, text=True,
                              timeout=900, cwd=top).stdout
        got = {}
        for line in text.split("\n"):
            p = line.split("\t")
            if len(p) > 4 and p[0] == "FIND" and p[1] == "code":
                got.setdefault(dirs.get(os.path.dirname(p[3].rsplit(":", 1)[0])), []).append(p[4])
        out[tier] = got
    return out


class Recall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.found = run_all()

    def test_vulnerable_cases_reported(self):
        for tier in ("default", "extra"):
            for name in list(C.HELD) + list(C.DEV):
                with self.subTest(name=name, tier=tier):
                    self.assertEqual(bool(self.found[tier].get((name, "bad"))), name not in MISSED)

    def test_safe_twins_quiet_in_default_tier(self):
        for name in list(C.HELD) + list(C.DEV):
            with self.subTest(name=name):
                got = self.found["default"].get((name, "good"), [])
                self.assertEqual(bool(got), name in FLAGGED, got)

    def test_cut_short_is_said(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            env = dict(os.environ, VORWATCH_OFFLINE="true", VORWATCH_APP_DIRS=d, VORWATCH_WEB_ROOTS="none",
                       VORWATCH_ADMIN_URLS="none", VORWATCH_TAINT_SECONDS="0")
            out = subprocess.run([sys.executable, "-I", "-B", APPSCAN], env=env, capture_output=True, text=True,
                                 timeout=600, cwd=d).stdout
        self.assertIn("ERR\tcode\tthe cross-file pass stopped early: cross-file pass skipped, no time left", out)


if __name__ == "__main__":
    unittest.main()
