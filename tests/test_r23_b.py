#!/usr/bin/env python3
"""round 23 (part b): the code gate at e325628. Synthetic, offline.
1. Crash: a JavaScript file that ends right after "= await" or "= new" (a half-written file in a pull request) made
   vorwatch-jsflow raise IndexError; vorwatch-ci --fail-on HIGH then exited 2 ("the check crashed") on safe code.
2. Regression from round 21: the Python BASE = Path(...) helper rule worked out the module's path constants again for
   every call followed and put all of them in each function's values. A module with many path constants and helpers
   hit the 5 s per-file limit: exit 3 where 3fb1bf9 gave 0 (3000 constants, 1500 helpers: 2.7 s at 3fb1bf9, 5.5 s at
   e325628). Now once per module, and only the names the function uses. Tested by count, not by time."""
import ast
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def env_for(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env["HOME"] = home
    return env


def gate(files):
    """(exit code, output) of vorwatch-ci --fail-on HIGH on one folder holding files {name: text}"""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.mkdir(src)
        for name, text in files.items():
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                            "--out", os.path.join(d, "o")], env=env_for(d), capture_output=True, text=True,
                           errors="replace", timeout=300)
        return r.returncode, r.stdout + r.stderr


def load(name):
    path = os.path.join(BIN, name)
    spec = importlib.util.spec_from_loader(name.replace("-", "_"), importlib.machinery.SourceFileLoader(name.replace("-", "_"), path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HALF = ["function f(req) {\n  const u = await", "function f(req) {\n  const u = new",
        "async function f(req) {\n  x.y = await", "const g = async (req, res) => {\n  const user = await"]


class JsEndsAtAwait(unittest.TestCase):
    def test_jsflow_no_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, text in enumerate(HALF):
                for ext in (".js", ".ts"):
                    p = os.path.join(d, "h%d%s" % (i, ext))
                    with open(p, "w") as f:
                        f.write(text)
                    paths.append(p)
            for p in paths:
                r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-jsflow"), p], env=env_for(d),
                                   capture_output=True, text=True, errors="replace", timeout=60)
                self.assertNotIn("Traceback", r.stdout + r.stderr, p)

    def test_gate_safe_half_file(self):
        code, out = gate({"half.js": HALF[3]})
        self.assertEqual(code, 0, out[-1500:])
        self.assertNotIn("crashed", out)

    def test_gate_flaw_beside_half_file(self):
        bad = ("const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\n"
               "app.get('/p', (req, res) => {\n  exec('ping ' + req.query.h);\n  res.send('ok');\n});\n")
        code, out = gate({"half.js": HALF[3], "bad.js": bad})
        self.assertEqual(code, 1, out[-1500:])


def many_paths(n, k, f):
    s = "from pathlib import Path\nfrom flask import Flask, request\napp = Flask(__name__)\n"
    s += "".join("P%d = Path('/srv/%d')\n" % (i, i) for i in range(k))
    s += "".join("C%d = %d\n" % (i, i) for i in range(n - k))
    s += "".join("def h%d(n):\n    if n:\n        n = n + 'a'\n    return n.upper()\n" % i for i in range(f))
    return s + "@app.route('/r')\ndef r():\n    v = request.args['n']\n" + "".join("    h%d(v)\n" % i for i in range(f)) + "    return 'ok'\n"


class PathConstants(unittest.TestCase):
    def test_path_names_only_used(self):
        cr = load("vorwatch-coderules")
        tree = ast.parse("from pathlib import Path\nA = Path('/a')\nB = A / 'b'\nC = 3\n"
                         "def f(n):\n    return (B / n).read_text()\ndef g(n):\n    def inner():\n        return A / n\n    return inner()\n")
        paths = cr.path_constants(tree.body)
        self.assertEqual(paths, {"A", "B"})
        f, g = tree.body[-2], tree.body[-1]
        self.assertEqual(set(cr.path_names(paths, f)), {"B"})
        self.assertEqual(set(cr.path_names(paths, g)), {"A"})
        self.assertEqual(tuple(cr.path_names(frozenset(), f)), ())

    def test_taint_once_per_module(self):
        taint, cr = load("vorwatch-taint"), load("vorwatch-coderules")
        calls, real = [], cr.path_constants
        cr.path_constants = lambda body: calls.append(1) or real(body)
        taint.load_coderules = lambda path=None: cr
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write(many_paths(200, 100, 60))
            taint.scan(d, None, 60, direct=True)
        # 60 helpers followed from the route: once per module, not once per call (it was 61)
        self.assertLessEqual(len(calls), 3, "path_constants run %d times for one module" % len(calls))

    def test_helper_still_found(self):
        bad = ("from pathlib import Path\nfrom flask import Flask, request\napp = Flask(__name__)\nBASE = Path('/srv')\n"
               "OTHER = Path('/x')\ndef h(n):\n    return (BASE / n).read_text()\n"
               "@app.route('/r')\ndef r():\n    return h(request.args['n'])\n")
        code, out = gate({"app.py": bad})
        self.assertEqual(code, 1, out[-1500:])


if __name__ == "__main__":
    unittest.main()
