#!/usr/bin/env python3
"""a verdict on a statement in a brace-language function ends when its parameter list (over several lines) or the
annotation above it changes, as a Python verdict does for a default value or decorator. Synthetic code."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwt_r39_pa_03", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"
JS = "const cp = require('child_process');\n\nfunction run(\n  name = 'safe'\n) {\n  cp.exec('ls ' + name);\n}\n"
JAVA = ("class A {\n    @Internal\n    public void run(String name) {\n        Runtime.getRuntime().exec(\"ls \" + name);\n"
        "    }\n\n    public void other() {\n        return;\n    }\n}\n")
KT = ("class A {\n    @Internal(\n        level = 1\n    )\n    fun run(\n        name: String = \"safe\",\n    ) {\n"
      "        Runtime.getRuntime().exec(\"ls \" + name)\n    }\n}\n")
RS = "#[internal]\nfn run(\n    name: &str,\n) {\n    Command::new(\"sh\").arg(name).spawn();\n}\n"


class Headers(unittest.TestCase):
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

    def aside(self, scan, dec):
        out = t.triage(t.vwg.read_inputs([scan])[0], base=self.root, decisions_file=dec)[0]
        return [bool(e["ignored"]) for e in out]

    def check(self, name, src, mark, old, new):
        dec = os.path.join(self.root, name + ".json")
        scan = self.scan(name, src, mark)
        t.false_alarm(t.triage(t.vwg.read_inputs([scan])[0], base=self.root)[0][0]["id"], "checked", [scan], dec,
                      base=self.root)
        self.assertEqual(self.aside(self.scan(name, "// a new header\n\n" + src, mark), dec), [True], name)
        self.assertEqual(self.aside(self.scan(name, src.replace(old, new), mark), dec), [False], (name, new))

    def test_parameters_over_several_lines(self):
        self.check("a.js", JS, "cp.exec", "'safe'", "process.argv[2]")
        self.check("A.kt", KT, "exec(", '"safe"', 'call.parameters["n"]!!')
        self.check("a.rs", RS, "spawn", "name: &str", "name: &str, _req: HttpRequest")

    def test_annotations_above(self):
        self.check("A.java", JAVA, "exec(", "@Internal", '@GetMapping("/run")')
        self.check("A.kt", KT, "exec(", "level = 1", "level = 0")
        self.check("a.rs", RS, "spawn", "#[internal]", '#[get("/run")]')

    def test_the_function_before_is_not_part_of_it(self):
        dec = os.path.join(self.root, "b.json")
        scan = self.scan("A.java", JAVA, "exec(")
        t.false_alarm(t.triage(t.vwg.read_inputs([scan])[0], base=self.root)[0][0]["id"], "checked", [scan], dec,
                      base=self.root)
        self.assertEqual(self.aside(self.scan("A.java", JAVA.replace("return;", "return ;\n        x();"), "exec("), dec),
                         [True])


if __name__ == "__main__":
    unittest.main()
