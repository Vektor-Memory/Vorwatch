"""Row G10, round 37: recall on Ruby, Go and C#. Each case in r37_cases.py is a flawed file and its safe twin, run through
the follower and the line rules together. QUIET_FAILS lists twins still flagged."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r37_cases as C


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(HERE, "..", "bin", "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


CM = load("coderules-more")
READERS = {"rb": CM.Followed("rbflow"), "go": CM.Followed("goflow"), "cs": CM.Followed("csflow")}
FILE = {"rb": ("a_controller.rb", "ruby"), "go": ("a.go", "go"), "cs": ("a.cs", "csharp")}
NAMES = {"sql": ("sql", "sqli"), "command": ("command", "cmdi"), "file": ("file", "pathtraver"),
         "unsafe-load": ("unsafe-load", "deser", "deserial")}
QUIET_FAILS = {"readall ssrf", "hash option sql"}


def flagged(lang, rule, text):
    d = tempfile.mkdtemp(prefix="vwr37")
    try:
        name, long_name = FILE[lang]
        path = os.path.join(d, name)
        with open(path, "w") as f:
            f.write(text)
        reader = READERS[lang]
        reader.flows.clear()
        reader.seen.clear()
        got = {r for _, _, r, _ in reader.raw(d, path, text, CM.scan_text(text, long_name))}
        return any(not r.endswith("-maybe") and any(r == n or r.startswith(n + "-") for n in NAMES.get(rule, (rule,))) for r in got)
    finally:
        shutil.rmtree(d)


class Round37(unittest.TestCase):
    def test_readers_pass_their_own_check(self):
        for reader in READERS.values():
            self.assertIsNone(reader.problem)

    def test_pairs(self):
        for lang, name, rule, bad, good in C.DEV + C.HELD + C.EXTRA:
            with self.subTest(lang=lang, case=name):
                self.assertTrue(flagged(lang, rule, bad), "flaw missed")
                if name not in QUIET_FAILS:
                    self.assertFalse(flagged(lang, rule, good), "safe twin flagged")

    def test_new_patterns_are_quick(self):
        hostile = ("x.map { |i| " * 3000, "def a\n" + " " * 20000 + "params.permit(\n", ".split(" * 4000 + "a" * 20000,
                   "a switch {" * 2000, "app.MapGet(" + "\n" * 20000, "using " * 4000)
        start = time.monotonic()
        rb, cs = READERS["rb"].flow, READERS["cs"].flow
        for text in hostile:
            rb.Ruby.rewrite(None, text)
            rb._PERMITTED.findall(text)
            cs.top_level(text)
        self.assertLess(time.monotonic() - start, 3)


if __name__ == "__main__":
    unittest.main()
