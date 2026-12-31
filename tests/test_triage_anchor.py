#!/usr/bin/env python3
"""a saved verdict follows its statement and function, and never silences another or a copied finding. Synthetic code."""
import contextlib
import datetime
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwt_anchor", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"
CALL = "    os.system('ls ' + name)\n"
PY = "import os\n\ndef run(name):\n" + CALL + "\ndef other():\n    return 1\n"
JSCALL = "    cp.exec('ls ' + name);\n"
JS = ("const cp = require('child_process');\n\nfunction run(name) {\n  if (name) {\n" + JSCALL + "  }\n}\n\n"
      "function other() {\n  return '}';\n}\n")


class Anchors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.verdicts = os.path.join(self.root, "decisions.json")

    def scan(self, name, text, mark):
        """write the source and a scan with one finding on every line holding mark"""
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        with open(os.path.join(self.root, "scan.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("".join("FIND\tcode\tHIGH\t%s:%d\t%s\twhy\tfix\n" % (path, n, WHAT)
                            for n, line in enumerate(text.split("\n"), 1) if mark in line))
        return os.path.join(self.root, "scan.txt")

    def listed(self, scan, base=None):
        finds = t.vwg.read_inputs([scan])[0]
        out = t.triage(finds, base=self.root if base is None else base, decisions_file=self.verdicts)[0]
        return sorted(out, key=lambda e: e["line"])

    def aside(self, scan):
        return [bool(e["ignored"]) for e in self.listed(scan)]

    def judge(self, scan, which=0):
        t.false_alarm(self.listed(scan)[which]["id"], "checked", [scan], self.verdicts, base=self.root)

    def saved(self):
        with open(self.verdicts, encoding="utf-8") as f:
            return json.load(f)

    def cases(self, name, src, mark):
        """judge the one finding of src afresh; returns: new source -> which findings are set aside"""
        if os.path.exists(self.verdicts):
            os.remove(self.verdicts)
        self.judge(self.scan(name, src, mark))
        self.assertTrue(self.saved()[0]["anchor"])
        return lambda text: self.aside(self.scan(name, text, mark))

    def test_edits_elsewhere_keep_the_verdict(self):
        for name, src, mark, comment, a, b in (("a.py", PY, "os.system", "#", "return 1", "return 2"),
                                               ("a.js", JS, "cp.exec", "//", "return '}';", "return '{{';")):
            check = self.cases(name, src, mark)
            self.assertEqual(check("%s a new header\n\n" % comment + src.replace(a, b)), [True], name)

    def test_a_changed_statement_or_function_brings_it_back(self):
        for name, src, mark, old, new in (
                ("a.py", PY, "os.system", "'ls '", "'rm '"),
                ("a.py", PY, "os.system", "def run(name):\n", "def run(name):\n    name = input()\n"),
                ("a.js", JS, "cp.exec", "'ls '", "'ls  '"),
                ("a.js", JS, "cp.exec", "  if (name) {", "  name = req.query.n;\n  if (name) {")):
            check = self.cases(name, src, mark)
            self.assertEqual(check(src.replace(old, new)), [False], new)

    def test_a_different_finding_on_the_old_line_is_not_silenced(self):
        check = self.cases("a.py", PY, "os.system")
        moved = PY.replace("import os\n\n", "import os\n\ndef bad(x):\n    os.system(x)\n\n")
        self.assertEqual(check(moved), [False, True])

    def test_a_copy_is_not_silenced(self):
        in_js = "function run2(name) {\n  if (name) {\n" + JSCALL + "  }\n}\n"
        for name, src, mark, copy in (("a.py", PY, "os.system", PY + "\ndef run2(name):\n" + CALL),
                                      ("a.py", PY, "os.system", PY + "\nclass C:\n    def run(name):\n    " + CALL),
                                      ("a.js", JS, "cp.exec", JS + in_js)):
            check = self.cases(name, src, mark)
            self.assertEqual(check(copy), [True, False], copy)
        for name, src, mark, call in (("a.py", PY, "os.system", CALL), ("a.js", JS, "cp.exec", JSCALL)):
            check = self.cases(name, src, mark)   # two alike in one function: neither can be told to be the judged one
            self.assertEqual(check(src.replace(call, call * 2)), [False, False], name)

    def test_a_copy_in_another_file_is_not_silenced(self):
        self.cases("a.py", PY, "os.system")
        self.assertEqual(self.aside(self.scan("b.py", PY, "os.system")), [False])

    def test_a_verdict_on_one_of_two_alike_stays_on_that_one(self):
        src = PY.replace(CALL, CALL * 2)
        self.judge(self.scan("a.py", src, "os.system"), 1)
        self.assertEqual(self.aside(self.scan("a.py", "# x\n" + src, "os.system")), [False, True])

    def test_code_outside_functions_and_other_files(self):
        src = "import os\nos.system(os.environ['X'])\n\ndef f():\n    return 1\n"
        check = self.cases("a.py", src, "os.system(")
        self.assertEqual(check(src.replace("return 1", "return 22")), [True])
        self.assertEqual(check(src.replace("import os\n", "import os\nX = input()\n")), [False])
        check = self.cases("run.sh", 'a=1\neval "$X"\n', "eval")
        self.assertEqual(check('a=1\neval "$X"\n\n'), [True])
        self.assertEqual(check('a=2\neval "$X"\n'), [False])

    def test_verdicts_saved_without_an_anchor_still_work(self):
        scan = self.scan("a.py", PY, "os.system")
        t.add_decision({"id": self.listed(scan)[0]["id"], "state": "false_positive", "detail": "old"}, self.verdicts)
        self.assertEqual(self.aside(scan), [True])

    def test_ignore_filter_and_review_follow_the_anchor(self):
        scan = self.scan("a.py", PY, "os.system")
        ident = self.listed(scan, base="")[0]["id"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(t.main(["ignore", ident, "--days", "5", "--reason", "r",
                                     "--decisions", self.verdicts, scan]), 0)
        self.assertTrue(self.saved()[0]["anchor"])
        moved = self.scan("a.py", "\n" + PY, "os.system")
        self.assertNotIn("FIND", t.set_aside(moved, self.verdicts))
        with open(moved, encoding="utf-8") as f:
            finds = t.vwg.parse_lines(f.read())[0]   # what vorwatch-review hands to decide()
        self.assertTrue(t.decide(t.read_decisions(self.verdicts, []), finds, datetime.date.today())[0])

    def test_an_unreadable_source_brings_it_back(self):
        scan = self.scan("a.py", PY, "os.system")
        self.judge(scan)
        os.remove(os.path.join(self.root, "a.py"))
        self.assertEqual(self.aside(scan), [False])


if __name__ == "__main__":
    unittest.main()
