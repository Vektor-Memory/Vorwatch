"""Metamorphic tests: a rewrite that does not change what a small program does must not change what vorwatch-ci says
about it (the rules and levels reported, and the exit code). Samples are made up, each flawed one with a safe twin.
KNOWN lists the rewrites that still change the answer."""
import concurrent.futures
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
CI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ci")

# language: file, comment mark, string join, names to rename, unused code, text before, text after,
#   {flawed/safe: (body, body moved into a helper)}
# @S marks a literal that the "split" rewrite cuts in two
LANGS = {
    "python": ("app.py", "#", " + ", ["uid", "db", "cur"], "def _unused(a):\n    if False:\n        return a + 1\n    return 0\n",
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/u')\ndef user():\n    uid = request.args.get('id')\n    db = sqlite3.connect('a.db')\n    cur = db.cursor()\n", "    return str(cur.fetchall())\n",
        {"flawed": ("    cur.execute(@S'SELECT name FROM users WHERE id = ' + uid)\n",
                    "def run(c, v):\n    c.execute(@S'SELECT name FROM users WHERE id = ' + v)\n", "    run(cur, uid)\n"),
         "safe": ("    cur.execute(@S'SELECT name FROM users WHERE id = ?', (uid,))\n",
                  "def run(c, v):\n    c.execute(@S'SELECT name FROM users WHERE id = ?', (v,))\n", "    run(cur, uid)\n")}),
    "javascript": ("app.js", "//", " + ", ["host", "app"], "function unused(a) {\n  if (false) { return a + 1; }\n  return 0;\n}\n",
        "const express = require('express');\nconst { exec, execFile } = require('child_process');\nconst app = express();\napp.get('/p', (req, res) => {\n  const host = req.query.host;\n", "});\n",
        {"flawed": ("  exec(@S'ping -c 1 ' + host, (e, out) => res.send(out));\n",
                    "function run(h, res) {\n  exec(@S'ping -c 1 ' + h, (e, out) => res.send(out));\n}\n", "  run(host, res);\n"),
         "safe": ("  execFile(@S'ping', ['-c', '1', host], (e, out) => res.send(out));\n",
                  "function run(h, res) {\n  execFile(@S'ping', ['-c', '1', h], (e, out) => res.send(out));\n}\n", "  run(host, res);\n")}),
    "java": ("App.java", "//", " + ", ["uid", "con"], "  static int unused(int a) {\n    if (false) { return a + 1; }\n    return 0;\n  }\n",
        "import java.sql.*;\nimport javax.servlet.http.*;\npublic class App extends HttpServlet {\n  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {\n    String uid = req.getParameter(\"id\");\n    Connection con = DriverManager.getConnection(\"jdbc:h2:mem:a\");\n", "  }\n}\n",
        {"flawed": ("    con.createStatement().executeQuery(@S\"SELECT name FROM users WHERE id = \" + uid);\n",
                    "  static void run(Connection c, String v) throws Exception {\n    c.createStatement().executeQuery(@S\"SELECT name FROM users WHERE id = \" + v);\n  }\n", "    run(con, uid);\n"),
         "safe": ("    PreparedStatement p = con.prepareStatement(@S\"SELECT name FROM users WHERE id = ?\");\n    p.setString(1, uid);\n    p.executeQuery();\n",
                  "  static void run(Connection c, String v) throws Exception {\n    PreparedStatement p = c.prepareStatement(@S\"SELECT name FROM users WHERE id = ?\");\n    p.setString(1, v);\n    p.executeQuery();\n  }\n", "    run(con, uid);\n")}),
    "php": ("app.php", "//", " . ", ["host", "out"], "function unused($a) {\n    if (false) { return $a + 1; }\n    return 0;\n}\n",
        "<?php\n$host = $_GET['host'];\n", "echo $out;\n",
        {"flawed": ("$out = shell_exec(@S'ping -c 1 ' . $host);\n",
                    "function run($h) {\n    return shell_exec(@S'ping -c 1 ' . $h);\n}\n", "$out = run($host);\n"),
         "safe": ("$out = shell_exec(@S'ping -c 1 ' . escapeshellarg($host));\n",
                  "function run($h) {\n    return shell_exec(@S'ping -c 1 ' . escapeshellarg($h));\n}\n", "$out = run($host);\n")}),
    "go": ("app.go", "//", " + ", ["uid", "db"], "func unused(a int) int {\n\tif false {\n\t\treturn a + 1\n\t}\n\treturn 0\n}\n",
        "package main\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nfunc user(db *sql.DB, w http.ResponseWriter, r *http.Request) {\n\tuid := r.URL.Query().Get(\"id\")\n", "}\n",
        {"flawed": ("\tdb.Query(@S\"SELECT name FROM users WHERE id = \" + uid)\n",
                    "func run(d *sql.DB, v string) {\n\td.Query(@S\"SELECT name FROM users WHERE id = \" + v)\n}\n", "\trun(db, uid)\n"),
         "safe": ("\tdb.Query(@S\"SELECT name FROM users WHERE id = ?\", uid)\n",
                  "func run(d *sql.DB, v string) {\n\td.Query(@S\"SELECT name FROM users WHERE id = ?\", v)\n}\n", "\trun(db, uid)\n")}),
    "ruby": ("app_controller.rb", "#", " + ", ["host", "out"], "  def unused(a)\n    return a + 1 if false\n    0\n  end\n",
        "class PingController < ApplicationController\n  def show\n    host = params[:host]\n", "    render plain: out\n  end\nend\n",
        {"flawed": ("    out = `ping -c 1 #{host}`\n", "  def run(h)\n    `ping -c 1 #{h}`\n  end\n", "    out = run(host)\n"),
         "safe": ("    out = IO.popen([@S'ping', '-c', '1', host]).read\n",
                  "  def run(h)\n    IO.popen([@S'ping', '-c', '1', h]).read\n  end\n", "    out = run(host)\n")}),
    "csharp": ("App.cs", "//", " + ", ["uid", "con"], "    static int Unused(int a) {\n        if (false) { return a + 1; }\n        return 0;\n    }\n",
        "using System.Data.SqlClient;\nusing Microsoft.AspNetCore.Mvc;\npublic class UserController : Controller {\n    public void Get(SqlConnection con) {\n        string uid = Request.Query[\"id\"];\n", "    }\n}\n",
        {"flawed": ("        new SqlCommand(@S\"SELECT name FROM users WHERE id = \" + uid, con).ExecuteReader();\n",
                    "    static void Run(SqlConnection c, string v) {\n        new SqlCommand(@S\"SELECT name FROM users WHERE id = \" + v, c).ExecuteReader();\n    }\n", "        Run(con, uid);\n"),
         "safe": ("        var cmd = new SqlCommand(@S\"SELECT name FROM users WHERE id = @id\", con);\n        cmd.Parameters.AddWithValue(\"@id\", uid);\n        cmd.ExecuteReader();\n",
                  "    static void Run(SqlConnection c, string v) {\n        var cmd = new SqlCommand(@S\"SELECT name FROM users WHERE id = @id\", c);\n        cmd.Parameters.AddWithValue(\"@id\", v);\n        cmd.ExecuteReader();\n    }\n", "        Run(con, uid);\n")}),
    "c": ("app.c", "//", " ", ["name", "buf"], "static int unused(int a) {\n    if (0) { return a + 1; }\n    return 0;\n}\n",
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\nint main(int argc, char **argv) {\n    char buf[64];\n    char *name = argc > 1 ? argv[1] : \"\";\n", "    puts(buf);\n    return 0;\n}\n",
        {"flawed": ("    strcpy(buf, name);\n    system(buf);\n",
                    "static void run(char *d, const char *s) {\n    strcpy(d, s);\n    system(d);\n}\n", "    run(buf, name);\n"),
         "safe": ("    snprintf(buf, sizeof buf, @S\"user: %s\", name);\n",
                  "static void run(char *d, size_t n, const char *s) {\n    snprintf(d, n, @S\"user: %s\", s);\n}\n", "    run(buf, sizeof buf, name);\n")}),
}
REWRITES = ("rename", "comments", "dead", "wrap", "split")
NOTHING_TO_SPLIT = {("c", "flawed", "split"), ("ruby", "flawed", "split")}
KNOWN = {
    # found (see Wrapped), but by the follower, whose C wording and so rule IDs differ from the line rules'
    ("c", "flawed", "wrap"),
}


def split(text, join):
    """cut each marked literal after two characters: 'abcd' -> 'ab' + 'cd'"""
    return re.sub(r"@S(['\"])(..)", lambda m: m.group(1) + m.group(2) + m.group(1) + join + m.group(1), text)


def program(lang, kind, rewrite):
    _, mark, join, names, unused, head, tail, bodies = LANGS[lang]
    body, helper, call = bodies[kind]
    if rewrite == "wrap":
        # the helper goes where the language allows a function: before the entry point
        at = {"python": "@app.route", "javascript": "app.get", "java": "  public void doGet", "php": "$host =",
              "go": "func user", "ruby": "  def show", "csharp": "    public void Get", "c": "int main"}[lang]
        head = head.replace(at, helper + "\n" + at, 1)
        body = call
    if rewrite == "dead":
        if lang in ("java", "ruby", "csharp"):   # inside the class
            end = tail.rstrip("\n").rsplit("\n", 1)[0] + "\n"
            tail = end + unused + tail[len(end):]
        else:
            tail += "\n" + unused
    text = head + body + tail
    text = split(text, join) if rewrite == "split" else text.replace("@S", "")
    if rewrite == "rename":
        for n in names:
            # not the parameter name inside a request lookup, which is part of what the program does
            text = re.sub(r"(?<![\w'\"@:.\[])%s\b" % n, "zz_%s2" % n, text)
    if rewrite == "comments":
        note = "%s note: never eval(input) or strcpy here; password = 'x'; SELECT * FROM t" % mark
        lines = text.split("\n")
        first = 1 if lang == "php" else 0
        text = "\n".join(lines[:first] + [x for line in lines[first:] for x in (note, line)])
    return text


def scan(lang, kind, rewrite):
    d = tempfile.mkdtemp(prefix="vwmeta")
    try:
        src, out = os.path.join(d, "src"), os.path.join(d, "out")
        os.makedirs(src)
        with open(os.path.join(src, LANGS[lang][0]), "w", encoding="utf-8", newline="\n") as f:
            f.write(program(lang, kind, rewrite))
        env = dict(os.environ, VORWATCH_DATA=os.path.join(d, "data"), VORWATCH_OFFLINE="true")
        r = subprocess.run([sys.executable, CI, src, "--out", out, "--fail-on", "LOW"], env=env, capture_output=True,
                           text=True, errors="replace", timeout=600)
        with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
            found = sorted({(x["ruleId"], x.get("level", "")) for run in json.load(f)["runs"] for x in run.get("results", [])})
        return found, r.returncode
    finally:
        shutil.rmtree(d, ignore_errors=True)


class Metamorphic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = [(l, k, w) for l in LANGS for k in ("flawed", "safe") for w in (None,) + REWRITES]
        with concurrent.futures.ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as ex:
            cls.got = dict(zip(keys, ex.map(lambda key: scan(*key), keys)))

    def test_samples_mean_something(self):
        for lang in LANGS:
            with self.subTest(lang):
                flawed, safe = self.got[lang, "flawed", None], self.got[lang, "safe", None]
                self.assertEqual(flawed[1], 1, flawed)
                self.assertNotEqual(flawed[0], safe[0])

    def test_rewrites(self):
        for (lang, kind, rewrite), got in self.got.items():
            if rewrite is None:
                continue
            with self.subTest(lang=lang, kind=kind, rewrite=rewrite):
                if (lang, kind, rewrite) not in NOTHING_TO_SPLIT:
                    self.assertNotEqual(program(lang, kind, rewrite), program(lang, kind, None))
                if (lang, kind, rewrite) in KNOWN:
                    self.assertNotEqual(got, self.got[lang, kind, None], "fixed: take it out of KNOWN")
                else:
                    self.assertEqual(got, self.got[lang, kind, None])


def cflow():
    loader = importlib.machinery.SourceFileLoader("vwmeta_cflow", os.path.join(os.path.dirname(CI), "vorwatch-cflow"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


class Wrapped(unittest.TestCase):
    """what each of the three former weaknesses must now say"""

    def test_c_argv_through_a_helper(self):
        flow = cflow()
        def rules(body, main="int main(int argc, char **argv)"):
            text = "#include <stdlib.h>\n#include <stdio.h>\nstatic void run(const char *s) {\n%s}\n%s {\n    run(argv[1]);\n    return 0;\n}\n" % (body, main)
            d = tempfile.mkdtemp(prefix="vwmeta")
            try:
                return {r for r, _, _ in flow.scan_file(os.path.join(d, "a.c"), d, text)}
            finally:
                shutil.rmtree(d, ignore_errors=True)
        self.assertIn("command", rules("    system(s);\n"))
        self.assertIn("command", rules("    system(s);\n", "int main(int argc, char *argv[])"))
        self.assertNotIn("command", rules('    puts(s);\n    system("ls");\n'))
        self.assertEqual(rules('    FILE *f = fopen(s, "r");\n    if (f) fclose(f);\n'), set())   # opening the named file is the job
        self.assertNotIn("command", rules("    system(s);\n", "int start(int argc, char **argv)"))

    def test_python_said_once_and_javascript_keeps_its_id(self):
        for lang in ("python", "javascript"):
            found = scan(lang, "flawed", "wrap")
            self.assertEqual(len(found[0]), 1, found)
            self.assertEqual(found, scan(lang, "flawed", None))
            self.assertEqual(scan(lang, "safe", "wrap"), scan(lang, "safe", None))


if __name__ == "__main__":
    unittest.main()
