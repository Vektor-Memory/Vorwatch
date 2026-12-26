"""Round 10 noise fixes found on real libraries (oauthlib, pdf-lib, nodemon, express). Each false alarm is checked
gone, and the true find next to it is checked kept. Planted values are built here from pieces; none is real."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []
V = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


s2, vwp, appscan, dc = load("vorwatch-secrets2"), load("vorwatch-pcommon"), load("vorwatch-appscan"), load("vorwatch-dataclass")

# 1. a TypeScript type is not a password: "password: Uint8Array" (pdf-lib crypto.ts, 21 alarms)
ts = "function f(\n    password: Uint8Array,\n    ownerPassword: Uint8Array | undefined,\n) {}\n"
report("type annotation not scored", not s2.scored_lines("src/crypto.ts", ts.split("\n")))
report("quoted literal still found in ts", bool(s2.find("a.ts", "const cfg = { password: \"%s\" }\n" % V)))
report("unquoted yaml value still found", bool(s2.find("a.yml", "  db_password: %s\n" % V)))

# 2. docstrings and doc comments quote examples: lines found, a value written in code is not one of them
py = 'def f():\n    """Example::\n\n        "access_token":"%s",\n    """\n    token = "%s"\n' % (V, V)
docs = vwp.doc_lines("a.py", py)
report("python docstring lines", 4 in docs and 6 not in docs)
js = "const g = 'lib/**/*.js';\nconst k = 'x';\n/**\n * token: abc\n */\nfoo();\n"
docs = vwp.doc_lines("a.js", js)
report("jsdoc lines, glob in a string is not a comment", docs == {3, 4, 5})
report("broken python gives none", vwp.doc_lines("a.py", "def (:\n") == set())
t = time.time()
for text in ("x/**" * 300000 + "*/", "/** */" * 300000, "/**\n" * 300000 + "*/", " " * 1000000 + "/** */"):
    vwp.doc_lines("a.js", text)
report("doc comment search stays linear (%.1fs)" % (time.time() - t), time.time() - t < 5)

# secrets2 ranks a docstring guess LOW; the same value in code stays as it was
class Run:
    def __init__(self):
        self.finds = []

    def find(self, *a):
        self.finds.append(a)


def ranked(text, line):
    run = Run()
    s2.report(run, "/r/pkg/params.py", "pkg/params.py", text, [(line, s2.GUESS)], set())
    return run.finds[0][1]


report("docstring guess ranked LOW", ranked(py, 4) == "LOW")
report("code guess not lowered", ranked(py, 6) == "MEDIUM")

# 3. vorwatch ci: an RFC example in a docstring is LOW extra tier; a hard-coded value in code stays HIGH
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "pkg"))
    with open(os.path.join(d, "pkg", "params.py"), "w") as f:
        f.write('def parse():\n    """\n    {"access_token":"%s"}\n    """\n\napi_key = "%s"\n' % (V, V))
    ci = load("vorwatch-ci")
    out, problem = ci.repo_secrets(d, os.path.join(d, "out"))
    rows = [l.split("\t") for l in out.split("\n") if l.startswith("FIND")]
    doc = [r for r in rows if r[3].endswith(":3")]
    code = [r for r in rows if r[3].endswith(":6")]
    report("ci docstring example LOW extra", bool(doc) and doc[0][2] == "LOW" and "extra tier" in "\t".join(doc[0]))
    report("ci code value still HIGH", code and code[0][2] == "HIGH")

# 4. a setting about a secret is not the secret: TOKEN_TYPE, CREDENTIALS_FILE
report("setting names", not any(appscan.secret_env(n) for n in ("OAUTHLIB_STRICT_TOKEN_TYPE", "OAUTHLIB_RELAX_TOKEN_SCOPE", "LP_CREDENTIALS_FILE")))
report("secret names kept", all(appscan.secret_env(n) for n in ("JWT_SECRET", "API_KEY", "DB_PASSWORD", "GITHUB_TOKEN", "SECRET_KEY_BASE")))

# 5. try: from secrets import X / except ImportError: from random import ... as X keeps the secrets name
cr = load("vorwatch-coderules")
import ast
tree = ast.parse("try:\n    from secrets import randbits\nexcept ImportError:\n    from random import getrandbits as randbits\n"
                 "from random import random\n")
_, aliases, _ = cr.module_of(tree)
report("fallback import does not replace the first", aliases.get("randbits") == "secrets.randbits" and aliases.get("random") == "random.random")

# 6. jsflow: "kill " + child.pid is a number, a parameter put into a command is still found, request data too
with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "k.js")
    with open(p, "w") as f:
        f.write("const exec = require('child_process').exec;\nfunction a(child) {\n  exec('kill ' + child.pid);\n}\n"
                "function b(signal) {\n  exec('kill -' + signal);\n}\nconst app = require('express')();\n"
                "app.get('/k', (req, res) => {\n  exec('kill ' + req.query.pid);\n});\n")
    out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-jsflow"), p], capture_output=True, text=True, timeout=120).stdout
    lines = {l.split("\t")[2].rsplit(":", 1)[1] for l in out.split("\n") if l.startswith("FIND")}
    report("pid not shell text", "3" not in lines)
    report("parameter in command kept", "6" in lines)
    report("request pid kept", "10" in lines)

# 7. a package manifest's author list is not personal data; a data export still is
with tempfile.TemporaryDirectory() as d:
    people = ["p%d@corp%d.io" % (i, i) for i in range(8)]
    with open(os.path.join(d, "package.json"), "w") as f:
        f.write('{"name": "x", "contributors": [%s]}' % ", ".join('{"email": "%s"}' % e for e in people))
    with open(os.path.join(d, "users.json"), "w") as f:
        f.write("[%s]" % ", ".join('{"email": "%s"}' % e for e in people))
    found, _, _ = dc.scan([d])
    names = {os.path.basename(p) for p, *_ in found}
    report("manifest contributors not data", "package.json" not in names)
    report("data export still found", "users.json" in names)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
