#!/usr/bin/env python3
"""false-alarm and missed-pattern fixes: each clean shape stays quiet, its risky twin is still reported"""
import importlib.machinery, importlib.util, os, sys

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.dont_write_bytecode = True


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", ""), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


go, rb, php, py, app = [load("vorwatch-" + n) for n in ("goflow", "rbflow", "phpflow", "coderules", "appscan")]


def rules(module, text):
    return {r for r, _ in module.scan_text(text)}


def python(text):
    return {r for r, _, _ in py.check_file("a.py", text)}


GO = 'package a\nimport (\n\t"encoding/json"\n\t"net/http"\n)\n'
assert "xss-maybe" not in rules(go, 'package a\nimport "io"\nfunc f(w io.Writer, n string) {\n\tw.Write([]byte(n))\n}\n')
assert "xss-maybe" not in rules(go, GO + "func f(w http.ResponseWriter, v any) {\n\tb, _ := json.Marshal(v)\n\tw.Write(b)\n}\n")
assert "xss-maybe" in rules(go, GO + "func f(w http.ResponseWriter, v string) {\n\tw.Write([]byte(v))\n}\n")
assert "xss-maybe" in rules(go, 'package a\nimport "io"\nfunc f(w io.Writer, n string) {\n\tw.Write([]byte("<b>"))\n\tw.Write([]byte(n))\n}\n')
assert not rules(rb, "def f(h, keys)\n  h.select! { |k, _| keys.include?(k) }\nend\n")
assert "sql" not in str(rules(rb, "def f(r)\n  r.sum + offset\nend\n"))
assert not rules(php, "<?php function f($r) {\n$this->prepare($objPage);\n}")
assert rules(php, "<?php function f($t) {\n$this->db->prepare($t);\n}")
assert "redirect" in rules(php, "<?php function f() {\n$u = $this->request->headers->get('referer');\nreturn new RedirectResponse($u);\n}")

assert app.secret_severity("private key", "tests/certs/a.key") == "LOW"
assert app.secret_severity("hard-coded secret", "docs/a.rst") == "LOW"
assert app.secret_severity("private key", "deploy/a.key") == "HIGH"
assert app.secret_severity("AWS access key", "tests/a.py") == "HIGH"

SQL = "from sqlalchemy import text\n"
assert "sqli-maybe" in python(SQL + "def f(c, s):\n    c.execute(text(f'set search_path to {s}'))\n")
assert "sqli-maybe" not in python(SQL + "T = 'x'\ndef f(c):\n    c.execute(text(f'select * from {T}'))\n")
REMOTE = "import os, requests\ndef f(u, d):\n    n = requests.get(u).json()['name']\n    open(os.path.join(d, %s), 'wb')\n"
assert "pathtraver-maybe" in python(REMOTE % "n")
assert "pathtraver-maybe" not in python(REMOTE % "os.path.basename(n)")
print("ok")
