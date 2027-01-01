#!/usr/bin/env python3
"""qa-03: the annotation of the class around a method (@RestController, @Controller("/x")) was not part of the
anchor in brace languages, though Python keeps class decorators. Synthetic code."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

_l = importlib.machinery.SourceFileLoader("vwt_r40_qa_03", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"



class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def scan(self, name, text, mark):
        path = os.path.join(self.root, name)
        with open(path, "w") as f:
            f.write(text)
        scan = os.path.join(self.root, "scan.txt")
        with open(scan, "w") as f:
            f.write("".join("FIND\tcode\tHIGH\t%s:%d\t%s\twhy\tfix\n" % (path, n, WHAT)
                            for n, line in enumerate(text.split("\n"), 1) if mark in line))
        return scan

    def check(self, name, src, mark, old, new):
        dec = os.path.join(self.root, name + ".json")
        scan = self.scan(name, src, mark)
        t.false_alarm(t.triage(t.vwg.read_inputs([scan])[0], base=self.root)[0][0]["id"], "checked", [scan], dec,
                      base=self.root)
        def aside(text):
            out = t.triage(t.vwg.read_inputs([self.scan(name, text, mark)])[0], base=self.root, decisions_file=dec)[0]
            return [bool(e["ignored"]) for e in out]
        self.assertEqual(aside("// a new header\n\n" + src), [True], name)
        self.assertEqual(aside(src.replace(old, new)), [False], (name, new))


class Enclosing(Base):
    def test_java_class_annotation(self):
        src = "@Internal\nclass A {\n    public void run(String n) {\n        Runtime.getRuntime().exec(n);\n    }\n}\n"
        self.check("A.java", src, "exec(", "@Internal", "@RestController")

    def test_ts_class_decorator_argument(self):
        src = '@Controller("/x")\nexport class C {\n  run(n: string) {\n    exec(n);\n  }\n}\n'
        self.check("c.ts", src, "exec(", '"/x"', '"/admin"')


if __name__ == "__main__":
    unittest.main()
