#!/usr/bin/env python3
"""Round 14: the "calls not followed:" line, and live-run records behind parity rows. Offline, made-up code only.

- a call elsewhere that hands request input to other arguments of the same function no longer hides the line
  (Python, JavaScript across files, Go, Ruby), so the gate does not pass on a deep flaw with nothing said
- Java says the line too
- PHP: a call written on the same line as the function's "{" is followed (it was not, and nothing was said)
- JavaScript: an import path longer than 200 characters is followed
- the line reaches vorwatch-triage.json, the SARIF file and the pull request comment
- a parity row that rests on parity/records/live-runs.json drops when the record is missing, has another date,
  ran on files that changed since, or claims an arrival with no evidence that can be looked up
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
BIN = os.path.join(ROOT, "bin")
LINE = "calls not followed: "


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


def write(root, files):
    for name, text in files.items():
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)


def env():
    e = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        e[k] = "http://127.0.0.1:9"
    e["no_proxy"] = e["NO_PROXY"] = "localhost,127.0.0.1"
    return e


def ci(files):
    """(exit code, the lines that start with the warning, triage json, sarif json)"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=600, env=env())
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            triage = json.load(f)
        with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
            sarif = json.load(f)
        return p.returncode, [x for x in p.stdout.split("\n") if x.startswith(LINE)], triage, sarif


# ---------------------------------------------------------------- projects

def py(n, shallow):
    """input reaches deep(a, b)'s b only past the depth; another route hands input to a only"""
    t = "from flask import Flask, request\nimport os\napp = Flask(__name__)\n"
    t += "".join("def s%d(v):\n    return s%d(v)\n" % (i, i + 1) for i in range(n - 1))
    t += "def s%d(v):\n    return deep('x', v)\n" % (n - 1)
    t += "def deep(a, b):\n    print(a)\n    os.system('ping ' + b)\n"
    t += "@app.route('/x')\ndef x():\n    deep(request.args['q'], 'x')\n    return 'ok'\n" if shallow else ""
    t += "@app.route('/y')\ndef y():\n    return s0(request.args['h'])\n"
    return {"app.py": t}


def rb(n, shallow):
    t = "class UController < ApplicationController\n  def index\n" + ("    deep(params[:q], 'x')\n" if shallow else "")
    t += "    step0(params[:h])\n  end\n"
    t += "".join("  def step%d(x)\n    step%d(x)\n  end\n" % (i, i + 1) for i in range(n - 1))
    t += "  def step%d(x)\n    deep('x', x)\n  end\n" % (n - 1)
    t += "  def deep(a, b)\n    logger.info(a)\n    User.where(\"a = '#{b}'\")\n  end\nend\n"
    return {"app/controllers/u_controller.rb": t}


def go(n, shallow):
    t = "package api\nimport \"os\"\nfunc h(c *gin.Context) {\n" + ("\tdeep(c.Query(\"q\"), \"x\")\n" if shallow else "")
    t += "\tstep0(c.Query(\"f\"))\n}\n"
    t += "".join("func step%d(x string) {\n\tstep%d(x)\n}\n" % (i, i + 1) for i in range(n - 1))
    t += "func step%d(x string) {\n\tdeep(\"x\", x)\n}\n" % (n - 1)
    t += "func deep(a string, b string) {\n\tprintln(a)\n\texec.Command(\"sh\", \"-c\", b).Run()\n}\n"
    return {"api/a.go": t}


def jsx(n, shallow):
    fs = {"m%d.js" % i: "const n = require('./m%d');\nexports.f = (x) => n.f(x);\n" % (i + 1) for i in range(n)}
    fs["m%d.js" % n] = "const d = require('./deep');\nexports.f = (x) => d.deep('x', x);\n"
    fs["deep.js"] = ("const { Pool } = require('pg');\nconst pool = new Pool();\n"
                     "exports.deep = (a, b) => { console.log(a); return pool.query('SELECT * FROM u WHERE id = ' + b); };\n")
    fs["app.js"] = ("const express = require('express');\nconst m = require('./m0');\nconst d = require('./deep');\nconst app = express();\n"
                    + ("app.get('/x', (req, res) => { d.deep(req.query.q, 'x'); res.send('ok') });\n" if shallow else "")
                    + "app.get('/a', (req, res) => { res.send(m.f(req.query.h)) });\n")
    return fs


def java(n):
    t = ("import javax.servlet.http.*;\npublic class A extends HttpServlet {\n"
         "  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {\n    step0(req.getParameter(\"h\"));\n  }\n")
    t += "".join("  void step%d(String x) throws Exception { step%d(x); }\n" % (i, i + 1) for i in range(n))
    t += "  void step%d(String x) throws Exception { Runtime.getRuntime().exec(\"ping \" + x); }\n}\n" % n
    return {"src/A.java": t}


def script_long(n, size):
    name = lambda i: "m%d%s" % (i, "L" * size if i else "")
    files = {name(i) + ".js": "const n = require('./%s');\nexports.f = (x) => n.f(x);\n" % name(i + 1) for i in range(n)}
    files[name(n) + ".js"] = ("const { Pool } = require('pg');\nconst pool = new Pool();\n"
                              "exports.f = (x) => pool.query('SELECT * FROM u WHERE id = ' + x);\n")
    files["app.js"] = ("const express = require('express');\nconst m = require('./m0');\nconst app = express();\n"
                       "app.get('/a', (req, res) => { res.send(m.f(req.query.h)) });\n")
    return files


class Warning(unittest.TestCase):
    def test_a_call_with_other_arguments_does_not_hide_the_line(self):
        for name, make, n in (("Python", py, 5), ("Ruby", rb, 3), ("Go", go, 3), ("JavaScript", jsx, 2)):
            with self.subTest(name):
                rc, said, _, _ = ci(make(n, True))
                self.assertEqual(len(said), 1, (name, rc, said))
                rc2, said2, _, _ = ci(make(n, False))
                self.assertEqual((rc, len(said)), (rc2, len(said2)), name)

    def test_within_reach_still_fails_and_says_nothing(self):
        for name, make in (("Python", py), ("Ruby", rb), ("Go", go)):
            with self.subTest(name):
                rc, said, _, _ = ci(make(2, True))
                self.assertEqual((rc, said), (1, []), name)

    def test_java_says_the_line(self):
        rc, said, triage, _ = ci(java(6))
        self.assertEqual(len(said), 1, said)
        self.assertIn("java", said[0])
        rc, said, _, _ = ci(java(1))
        self.assertEqual((rc, said), (1, []))

    def test_safe_input_says_nothing(self):
        t = "from flask import Flask, request\nimport os\napp = Flask(__name__)\n"
        t += "".join("def s%d(v):\n    return s%d(v)\n" % (i, i + 1) for i in range(7))
        t += "def s7(v):\n    os.system('ping ' + str(v))\n@app.route('/a')\ndef a():\n    return s0(int(request.args['h']))\n"
        self.assertEqual(ci({"app.py": t})[1], [])

    def test_line_reaches_json_sarif_and_comment(self):
        rc, said, triage, sarif = ci(go(4, False))
        self.assertEqual(len(said), 1)
        self.assertEqual(triage.get("calls_not_followed"), said)
        notes = [n["message"]["text"] for n in sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]]
        self.assertIn(said[0], notes)
        vci = load("vwci", os.path.join(BIN, "vorwatch-ci"))
        text = vci.comment_text(vci.vwg.load("vorwatch-appscan"), [], False, "", [], [LINE + "go, x (first: a` [l](http://x) in b.go)"])
        self.assertIn("deeper than the scan follows", text)
        self.assertNotIn("a` ", text)
        self.assertIn("`" + LINE, text)


class Php(unittest.TestCase):
    def found(self, files):
        pf = load("pf14", os.path.join(BIN, "vorwatch-phpflow"))
        with tempfile.TemporaryDirectory() as root:
            write(root, files)
            flow = pf.Flow(pf.Project(root))
            out = set()
            for base, _, names in os.walk(root):
                for n in names:
                    p = os.path.join(base, n)
                    with open(p, encoding="utf-8") as f:
                        out |= {r for r, _, _ in flow.scan_file(p, f.read())}
            return out

    def test_call_on_the_line_of_the_brace(self):
        body = ("<?php\nclass C extends Controller {\n public function show(Request $request) { $this->s0($request->input('h')); }\n"
                " private function s0($x) { system('ping ' . $x); }\n}\n")
        self.assertIn("command", self.found({"app/Http/Controllers/C.php": body}))

    def test_one_line_function_before_its_caller(self):
        body = "<?php\nfunction a($x){ system('ping ' . $x); }\na($_GET['h']);\n"
        self.assertIn("command", self.found({"public/index.php": body}))

    def test_escaped_value_stays_clean(self):
        body = "<?php\nfunction a($x){ system('ping ' . escapeshellarg($x)); }\na($_GET['h']);\n"
        self.assertNotIn("command", self.found({"public/index.php": body}))


class LongImport(unittest.TestCase):
    def test_long_import_path_is_followed(self):
        rc, said, _, _ = ci(script_long(1, 220))
        self.assertEqual(rc, 1)


class Records(unittest.TestCase):
    """live_saved on a throwaway git repository: no network"""

    def setUp(self):
        self.sb = load("sb14", os.path.join(ROOT, "parity", "scoreboard.py"))
        self.dir = tempfile.mkdtemp()
        self.saved = self.sb.ROOT, self.sb.ROWS, self.sb.LIVE_FILES
        write(self.dir, {"bin/x": "one\n", "parity/records/.keep": ""})
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "a")
        self.commit = subprocess.run(["git", "-C", self.dir, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.sb.ROOT = self.dir
        self.sb.ROWS = [("Z1", "z", self.sb.G, "run on 2026-01-02 (parity/records)", [], None),
                        ("Z2", "z", self.sb.G, "sent on 2026-01-02 (parity/records); both arrived", [], None)]
        self.sb.LIVE_FILES = {"Z1": ["bin/x"], "Z2": ["bin/x"]}

    def tearDown(self):
        self.sb.ROOT, self.sb.ROWS, self.sb.LIVE_FILES = self.saved
        for folder, _, names in os.walk(self.dir):   # Windows: git's objects are read-only and rmtree stops on them
            for name in names:
                os.chmod(os.path.join(folder, name), 0o600)
        shutil.rmtree(self.dir)

    def git(self, *args):
        subprocess.run(["git", "-C", self.dir] + list(args), check=True, capture_output=True,
                       env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                                # dated like the record: a record dated before its commit does not hold up (round 17)
                                GIT_COMMITTER_DATE="2026-01-02T12:00:00+0000", GIT_AUTHOR_DATE="2026-01-02T12:00:00+0000"))

    def record(self, rows):
        write(self.dir, {"parity/records/live-runs.json": json.dumps({"rows": rows})})

    def good(self, **more):
        return dict({"date": "2026-01-02", "code": self.commit, "seen": ["a"], "limits": ["b"]}, **more)

    def grade(self, rid):
        try:
            return "green", self.sb.live_saved(rid)(None)
        except self.sb.Narrow as e:
            return "basic", str(e)
        except self.sb.Unsupported as e:   # a record that does not hold up: partial (round 17)
            return "partial", str(e)

    def test_record_that_holds(self):
        self.record({"Z1": self.good()})
        self.assertEqual(self.grade("Z1")[0], "green")

    def test_missing_record_drops_the_row(self):
        self.assertEqual(self.grade("Z1")[0], "partial")
        self.record({})
        self.assertEqual(self.grade("Z1")[0], "partial")

    def test_other_date_drops_the_row(self):
        self.record({"Z1": self.good(date="2026-01-03")})
        self.assertEqual(self.grade("Z1")[0], "partial")

    def test_empty_seen_drops_the_row(self):
        self.record({"Z1": self.good(seen=[])})
        self.assertEqual(self.grade("Z1")[0], "partial")

    def test_unknown_commit_drops_the_row(self):
        self.record({"Z1": self.good(code="abcdef1")})
        self.assertEqual(self.grade("Z1")[0], "partial")

    def test_changed_file_drops_the_row(self):
        self.record({"Z1": self.good()})
        write(self.dir, {"bin/x": "two\n"})
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "b")
        grade, why = self.grade("Z1")
        self.assertEqual(grade, "basic")
        self.assertIn("bin/x changed", why)

    def test_arrival_needs_evidence(self):
        self.record({"Z2": self.good(seen=["the owner confirmed that both arrived"])})
        self.assertEqual(self.grade("Z2")[0], "partial")
        self.record({"Z2": self.good(evidence=["mail queue id 4F1A2B; Slack message ts 1700000000.000100"])})
        self.assertEqual(self.grade("Z2")[0], "partial")   # free text is someone's word (round 17)
        self.record({"Z2": self.good(evidence=[{"kind": "message-id", "value": "4F1A2B"},
                                               {"kind": "message-id", "value": "1700000000.000100"}])})
        self.assertEqual(self.grade("Z2")[0], "green")

    def test_rows_that_cite_the_record_are_checked(self):
        rows = {r[0]: r for r in self.saved[1]}
        for rid in ("G19", "G21", "G25", "10", "18", "23", "24"):
            live = rows[rid][5]
            self.assertTrue(live is not None and "live_saved" in getattr(live, "__qualname__", ""), rid)


if __name__ == "__main__":
    unittest.main()
