"""Weak forms of rules are in the extra tier, the traced form of the same rule stays in the default tier, and only the
default tier fails the gate. Each case is a pair: weak (listed as extra) and its traced twin (default)."""
import importlib.machinery
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:600])


PLAIN = "Hq7" + "vT2mXz9" + "Lr4"
SCORED = "Vb7" + "qLx92" + "TzRm" + "Pw4Kc" + "Hd81Ns"
FILES = {
    "go/weak.go": 'package a\nfunc f(db *sql.DB, name string) {\n\tdb.Query("SELECT 1 FROM t WHERE n = \'" + name + "\'")\n}\n',
    "go/traced.go": 'package a\nfunc g(w http.ResponseWriter, r *http.Request) {\n\tdb.Query("SELECT 1 FROM t WHERE n = \'" + r.FormValue("n") + "\'")\n}\n',
    "php/weak.php": '<?php\nfunction f($db, string $n) {\n\t$db->query("SELECT 1 FROM t WHERE n = \'$n\'");\n}\n',
    "php/traced.php": '<?php\n$n = $_GET["n"];\n$db->query("SELECT 1 FROM t WHERE n = \'$n\'");\n',
    "php/getter.php": '<?php\n$n = $request->getParam("n");\n$db->query("SELECT 1 FROM t WHERE n = \'$n\'");\n',
    "rb/weak.rb": "class T\n  def f(name)\n    User.where(\"name = '#{name}'\")\n  end\nend\n",
    "rb/traced_controller.rb": "class TController < ApplicationController\n  def a\n    User.where(\"name = '#{params[:n]}'\")\n  end\nend\n",
    "py/app.py": 'from flask import Flask, request\nfrom helper import load, page\napp = Flask(__name__)\n\n\n'
                 '@app.route("/a")\ndef a():\n    return load(request.args["n"])\n\n\n'
                 '@app.route("/b")\ndef b():\n    return page(q=request.args["n"])\n\n\n'
                 '@app.route("/c")\ndef c():\n    return open("/srv/d/" + request.args["n"]).read()\n\n\n'
                 '@app.route("/d")\ndef d():\n    return "<p>" + request.args["n"] + "</p>"\n',
    "py/helper.py": 'from other import dress\n\n\ndef load(n):\n    return open("/srv/d/" + n).read()\n\n\n'
                    'def page(**kw):\n    return dress("<p>", **kw)\n',
    "db/upgrade.sql": "SET @sql = 'DELETE FROM [t] WHERE [Id] = ' + @id\nEXEC sp_executesql @sql\n",
    "testing/run.py": 'password = "%s"\n' % PLAIN,
    "App.Core.Test/a.py": 'password = "%s"\n' % PLAIN,
    "src/latest/run.py": 'password = "%s"\n' % PLAIN,
    "web/.env": "PORT=5000\nNODE_ENV=production\nAPI_URL=http://localhost:1\n",
    "api/.env": "PORT=5000\nDB_PASSWORD=%s\n" % PLAIN,
    "conf/scored.yml": 'cookie: "%s"\n' % SCORED,
}


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def ci(files, *more):
    """(exit code, findings) of the CI scan of these files"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        os.makedirs(os.path.join(root, ".git"))
        with open(os.path.join(root, ".git", "index"), "wb") as f:       # a version 2 index with these names
            f.write(struct.pack(">4sII", b"DIRC", 2, len(files)))
            for rel in sorted(files):
                raw = rel.encode()
                f.write((b"\0" * 60 + struct.pack(">H", len(raw)) + raw).ljust((62 + len(raw) + 8) // 8 * 8, b"\0"))
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"] + list(more),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        try:
            with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
                return p.returncode, json.load(f)["findings"], p.stdout
        except OSError:
            return p.returncode, [], p.stdout + p.stderr


code, found, said = ci(FILES)


def tiers(path, line, word):
    return {e["tier"] for e in found if e["path"].replace("\\", "/").endswith(path) and e["line"] == line and word in e["what"]}


for name, path, line, word, want in (
        ("Go: SQL from a parameter", "go/weak.go", 3, "sql", "extra"),
        ("Go: SQL from a request", "go/traced.go", 3, "sql", "default"),
        ("PHP: SQL from a parameter", "php/weak.php", 3, "sql", "extra"),
        ("PHP: SQL from a request", "php/traced.php", 3, "sql", "default"),
        ("PHP: SQL from a request object's getter", "php/getter.php", 3, "sql", "default"),
        ("Ruby: SQL from a parameter", "rb/weak.rb", 3, "sql", "extra"),
        ("Ruby: SQL from a request", "rb/traced_controller.rb", 3, "sql", "default"),
        ("Python: a file path in a helper", "py/app.py", 8, "file", "extra"),
        ("Python: a page made in a helper", "py/app.py", 13, "", "extra"),
        ("Python: a page made from a request", "py/app.py", 23, "HTML", "default"),
        ("Python: a file path from a request", "py/app.py", 18, "file", "default"),
        ("SQL: text joined in a database script", "db/upgrade.sql", 1, "sql", "extra"),
        ("a password in a testing folder", "testing/run.py", 1, "hard-coded", "extra"),
        ("a password in a .Test folder", "App.Core.Test/a.py", 1, "hard-coded", "extra"),
        ("a password in the program", "src/latest/run.py", 1, "hard-coded", "default"),
        ("a value only local scoring calls a secret", "conf/scored.yml", 1, "secret", "extra")):
    got = tiers(path, line, word)
    report("%s: %s tier" % (name, want), got == {want}, (got, [(e["path"], e["line"], e["tier"], e["what"]) for e in found]))

cic = load("vorwatch-cicheck")
for name, text, want in (("ports and addresses", FILES["web/.env"], False), ("a password", FILES["api/.env"], True),
                         ("a password in an address", "URL=mysql://a:%s@db/x\n" % PLAIN, True), ("a long mixed value", "A=%sAb1\n" % (PLAIN * 2), True),
                         ("an empty password", "DB_PASSWORD=\nPORT=1\n", False), ("a file that could not be read", None, True)):
    report("environment file, %s: %s" % (name, want), cic.may_hold_secret(text) == want)
for name, want in (("web/.env", "extra"), ("api/.env", "default")):
    got = {e["tier"] for e in found if "environment file" in e["what"] and e["path"].replace("\\", "/").endswith(name)}
    report("committed %s: %s tier" % (name, want), got == {want}, (got, [(e["path"], e["what"]) for e in found]))
report("a traced high finding fails the gate", code == 1, (code, said[-500:]))
weak = {k: v for k, v in FILES.items() if "weak" in k or "scored" in k}
code, found, said = ci(weak)
report("extra-tier findings alone do not fail the gate", code in (0, 3) and found, (code, said[-500:]))
report("they are counted in the output", "in the extra tier" in said, said[-500:])
code, found, said = ci(weak, "--extra-tier")
report("with --extra-tier they count for the gate at their own severity",
       (code == 1) == any(e["sev"] in ("HIGH", "CRITICAL") for e in found), (code, [(e["sev"], e["what"]) for e in found]))

PIN = {".github/workflows/a.yml": "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@%s\n"}
for ref, want in (("v4", [("LOW", "default")]), ("0" * 40, [])):
    files = {k: v % ref for k, v in PIN.items()}
    code, found, said = ci(files)
    got = [(e["sev"], e["tier"]) for e in found if "pinned to a tag" in e["what"]]
    report("a GitHub action at %s: %s" % (ref[:4], want), got == want, found)
    report("  the HIGH gate passes", code in (0, 3), (code, said[-500:]))
    code, found, said = ci(files, "--fail-on", "LOW")
    report("  the LOW gate %s" % ("fails" if want else "passes"), (code == 1) == bool(want), (code, said[-500:]))

for tag in ("go-sql-maybe", "php-sql-maybe", "ruby-sql-maybe", "python-file-call-maybe"):
    p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-explain"), tag], capture_output=True, text=True, timeout=60)
    report("explain knows " + tag, p.returncode == 0 and "Fixed:" in p.stdout, p.stderr)

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
