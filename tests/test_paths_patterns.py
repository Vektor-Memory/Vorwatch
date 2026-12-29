"""Path sinks and archive entry names (CodeQL js/path-injection, js/zipslip), partial escaping and slow regular
expressions: a vulnerable and a safe case for each."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("jsflow_paths", os.path.join(BIN, "vorwatch-jsflow"))
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow_paths", _l))
_l.exec_module(jf)

HEAD = ("const fs = require('fs'); const path = require('path'); const send = require('send'); const resolve = require('resolve');\n"
        "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  %s\n});\n")


def found(rule, text):
    return [d for r, d, _ in jf.check_file("a.js", text) if r == rule]


def sure(rule, text):
    return [d for d in found(rule, text) if not d.endswith("?")]


class Paths(unittest.TestCase):
    def test_sinks(self):
        for bad, good in (("fs.existsSync(v);", "fs.existsSync(path.basename(v));"),
                          ("fs.exists(v, done);", "fs.exists('/etc/app', done);"),
                          ("fs.lstat(v, done);", "fs.lstat(path.basename(v), done);"),
                          ("send(req, v).pipe(res);", "send(req, v, {root: '/srv'}).pipe(res);"),
                          ("require(v);", "require('./x');"),
                          ("resolve.sync(v);", "resolve.sync('x');"),
                          ("res.sendfile(v);", "res.sendfile(path.basename(v));")):
            with self.subTest(bad):
                self.assertTrue(sure("pathtraver", HEAD % bad))
                self.assertFalse(found("pathtraver", HEAD % good))

    def test_archive_entry_names(self):
        unzip = ("const unzipper = require('unzipper'); const path = require('path'); const fs = require('fs');\n"
                 "s.pipe(unzipper.Parse()).on('entry', function (entry) {\n  entry.pipe(fs.createWriteStream(path.join(dir, %s)));\n});\n")
        self.assertTrue(sure("pathtraver", unzip % "entry.path"))
        self.assertFalse(found("pathtraver", unzip % "path.basename(entry.path)"))
        zipped = ("const AdmZip = require('adm-zip'); const path = require('path'); const fs = require('fs');\n"
                  "for (const e of zip.getEntries()) { fs.writeFileSync(path.join(out, %s), e.getData()); }\n")
        self.assertTrue(sure("pathtraver", zipped % "e.entryName"))
        self.assertFalse(found("pathtraver", zipped % "path.basename(e.entryName)"))


class Escaping(unittest.TestCase):
    def test_first_one_only(self):
        for bad, good in (("s.replace(\"'\", \"\\\\'\")", "s.replace(/'/g, \"\\\\'\")"),
                          ("s.replace('<', '&lt;')", "s.replaceAll('<', '&lt;')"),
                          ("p.replace('../', '')", "p.replace(/\\.\\.\\//g, '')")):
            with self.subTest(bad):
                self.assertTrue(sure("escaping", "x = %s;\n" % bad))
                self.assertFalse(sure("escaping", "x = %s;\n" % good))

    def test_weaker_forms_are_extra(self):
        for code in ("s.replace('\\n', '<br>')", "s.replace(/\"/g, '\\\\\"')"):
            with self.subTest(code):
                self.assertTrue(found("escaping", "x = %s;\n" % code))
                self.assertFalse(sure("escaping", "x = %s;\n" % code))

    def test_long_chains_end_quickly(self):
        start = time.perf_counter()
        list(jf.check_file("a.js", "x = s" + "\n.replace('<', '&lt;')" * 4000 + ";\n"))
        list(jf.check_file("a.js", "x = s.replace(/a/g, 'b');\n" * 4000))
        self.assertLess(time.perf_counter() - start, 30)

    def test_ordinary_replaces(self):
        for code in ("s.replace('{name}', name)", "s.replace('[', '').replace(']', '')", "s.replace(/^\"/, '')",
                     "s.replace(/\\\\/g, '\\\\\\\\').replace(/\"/g, '\\\\\"')", "s.replace('.js', '.ts')", "s.replace('\\n', '')"):
            with self.subTest(code):
                self.assertFalse(found("escaping", "x = %s;\n" % code))


class SlowExpressions(unittest.TestCase):
    def test_kinds(self):
        for src in (r"^(a+)+$", r"(\d+\.?)+x", r"^(\w|\d)*$", r"(a|aa)*b", r"^([^<]*)*<"):
            with self.subTest(src):
                self.assertEqual(jf.slow_regex(src), "exponential")
        for src in (r"\s+$", r"^\s*(.*?)\s*$"):
            with self.subTest(src):
                self.assertEqual(jf.slow_regex(src), "polynomial")
        for src in (r"^\d+$", r"^([a-z0-9]+[-.])*[a-z0-9]+$", r"^(a+)+", r"^(?:\\.|[^\\])*$", r"abc+d?", r"^\d+\.\d+$"):
            with self.subTest(src):
                self.assertIsNone(jf.slow_regex(src))

    def test_slow_expressions_are_extra_tier(self):
        for text in ("const r = /^(a+)+$/;\n", "const r = new RegExp('^(a+)+$');\n"):
            self.assertTrue(found("redos", text))
            self.assertFalse(sure("redos", text))
        self.assertTrue(found("redos", "s = t.replace(/\\s+$/, '');\n"))
        self.assertFalse(sure("redos", "s = t.replace(/\\s+$/, '');\n"))

    def test_time_bound(self):
        hard = "(" + "|".join("[a-z]{1,16}x?" for _ in range(8)) + ")*(\\w+\\s?)*(\\w+\\s?)*$"
        text = "".join("const r%d = /%s/;\n" % (i, hard) for i in range(200))
        start = time.perf_counter()
        list(jf.check_file("a.js", text))
        self.assertLess(time.perf_counter() - start, 20)


if __name__ == "__main__":
    unittest.main()
