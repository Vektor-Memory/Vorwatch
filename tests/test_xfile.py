"""vorwatch-xfile: vulnerable and safe multi-file samples. python3 tests/test_xfile.py"""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-xfile")
_l = importlib.machinery.SourceFileLoader("xfile", PATH)
xfile = importlib.util.module_from_spec(importlib.util.spec_from_loader("xfile", _l))
_l.exec_module(xfile)

CP = "const cp=require('child_process');\n"
APP = "const express=require('express'); const app=express();\n"


def js(helper_import, body):
    return CP + helper_import + APP + "app.get('/x',(req,res)=>{ %s });\n" % body


def view(imp, call):
    return "from flask import request\n%s\ndef v():\n    %s\n" % (imp, call)


SINK = "import os\ndef run(c):\n    os.system('ls '+c)\n"
SAFE = "import subprocess\ndef run(c):\n    subprocess.run(['ls', c])\n"
CALL = "run(request.args['c'])"


def cases(sink):
    return {
        "star": {"a.py": view("from pkg import run", CALL), "pkg/__init__.py": "from .m import *\n", "pkg/m.py": sink},
        "src": {"app/a.py": view("from mylib.m import run", CALL), "src/mylib/__init__.py": "", "src/mylib/m.py": sink},
        "alias": {"a.py": view("import lib\nf = lib.run", "f(request.args['c'])"), "lib.py": sink},
    }


def helper(value):
    return {"a.js": js("const {getName}=require('./lib');\n", "cp.exec('ls '+getName(req))"),
            "lib.js": "exports.getName=function(req){ return %s };\n" % value}


class CrossFile(unittest.TestCase):
    def run_on(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                p = os.path.join(d, name)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w") as f:
                    f.write(text)
            found, problems, _ = xfile.scan(d, 30)
            return [(os.path.basename(p), rule) for p, _, rule, _ in found], problems

    def test_python_vulnerable(self):
        for name, files in cases(SINK).items():
            with self.subTest(name):
                self.assertIn("injection", [r for _, r in self.run_on(files)[0]])

    def test_python_safe(self):
        for name, files in cases(SAFE).items():
            with self.subTest(name):
                self.assertEqual(self.run_on(files)[0], [])

    def test_js_helper_returns_request(self):
        self.assertIn(("a.js", "injection"), self.run_on(helper("req.query.n"))[0])

    def test_js_helper_returns_constant(self):
        self.assertEqual(self.run_on(helper("'fixed'"))[0], [])

    def test_time_limit_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w") as f:
                f.write("1\n")
            self.assertTrue(xfile.scan(d, -1)[1])


if __name__ == "__main__":
    unittest.main()
