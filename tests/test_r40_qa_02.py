#!/usr/bin/env python3
"""qa-02: a comment or blank line between an annotation and the function it marks hid the annotation from the
anchor, so a verdict outlived @Internal -> @GetMapping. Synthetic code."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

_l = importlib.machinery.SourceFileLoader("vwt_r40_qa_02", os.path.join(BIN, "vorwatch-triage"))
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


class Gap(Base):
    def test_comment_between(self):
        src = ("class A {\n    @Internal\n    // why it is internal\n    public void run(String n) {\n"
               "        Runtime.getRuntime().exec(n);\n    }\n}\n")
        self.check("A.java", src, "exec(", "@Internal", '@GetMapping("/r")')

    def test_blank_line_between(self):
        src = "class A {\n    [Internal]\n\n    public void Run(string n) {\n        Process.Start(n);\n    }\n}\n"
        self.check("A.cs", src, "Process.Start", "[Internal]", '[HttpGet("/r")]')

    def test_rust_attribute_then_comment(self):
        src = '#[internal]\n// c\n#[allow(x)]\nfn run(n: &str) {\n    Command::new(n).spawn();\n}\n'
        self.check("a.rs", src, "spawn", "#[internal]", '#[get("/r")]')


if __name__ == "__main__":
    unittest.main()
