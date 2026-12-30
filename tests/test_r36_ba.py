"""Rows 33 and G10, round 36: recall on code the rules were not written from. 43 held-out pairs (written and frozen
before the engines were changed, scored once at the end) and 21 dev pairs, in Python (Django, FastAPI, Flask), Java
(Spring, Jakarta servlet and JAX-RS, Javalin), PHP (Laravel, Symfony, Slim, plain) and JS/TS (Express, Koa, Next pages and
app routes), each with a safe twin, run end to end through vorwatch-appscan in the default and extra tiers.
Cases: tests/r36_cases.py. python3 tests/test_r36_ba.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r36_cases as C  # noqa: E402

APPSCAN = os.path.join(HERE, "..", "bin", "vorwatch-appscan")
HELD_OUT = set(C.HELD)
MISSED = {"ts next app route nosql"}                     # held: request.json() in a Next app route is not taken as input
FLAGGED = {                                              # safe twins still reported in the default tier (all also before)
    "py decorator wrapped route pickle",                 # held: str(json.loads(body)) returned as HTML: honest-ish xss
    "py lxml xxe parser",                                # held: doc.tag of the parsed body returned
    "php symfony request cmd",                           # held: shell_exec output echoed into a Response
    "php class property sql",                            # held: an in_array guard in a constructor ternary is not taken
    "php array build curl ssrf",                         # held: one array key holds input, another is fixed: keys not told apart
    "py two files sql",                                  # dev: a query result returned as HTML
    "php array then sink",                               # dev: the same array-key gap
}


def run_all():
    top = tempfile.mkdtemp(prefix="vorwatch-r36-")
    dirs = {}
    for half, cases in (("held", C.HELD), ("dev", C.DEV)):
        for name, (lang, bad, good) in cases.items():
            for kind, files in (("bad", bad), ("good", good)):
                d = os.path.join(top, half, re.sub(r"\W+", "_", name), kind)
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


class Recall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.found = run_all()

    def test_vulnerable_cases_reported(self):
        for tier in ("default", "extra"):
            for name in list(C.HELD) + list(C.DEV):
                with self.subTest(name=name, tier=tier, held=name in HELD_OUT):
                    self.assertEqual(bool(self.found[tier].get((name, "bad"))), name not in MISSED)

    def test_safe_twins_quiet_in_default_tier(self):
        for name in list(C.HELD) + list(C.DEV):
            with self.subTest(name=name, held=name in HELD_OUT):
                got = self.found["default"].get((name, "good"), [])
                self.assertEqual(bool(got), name in FLAGGED, got)


if __name__ == "__main__":
    unittest.main()
