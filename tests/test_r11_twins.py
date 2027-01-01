"""Round 11 outside test: risky twins of the false-alarm fixes. Each quiet shape keeps its quiet; the twin that only looks
like it must still be reported. Planted values are built here from pieces; none is real."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
V = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok, got=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)))
    if not ok:
        failed.append(name)


vwp, app, py, s2, dc = [load(n) for n in ("vorwatch-pcommon", "vorwatch-appscan", "vorwatch-coderules", "vorwatch-secrets2",
                                           "vorwatch-dataclass")]

# ---- doc comments: code that shares the line is not part of the comment
report("python docstring line is doc", 2 in vwp.doc_lines("a.py", 'def f():\n    """token: %s"""\n    return 1\n' % V))
report("python docstring then code on the same line is code", 1 not in vwp.doc_lines("a.py", '"""S."""; api_key = "%s"\n' % V))
report("python code then docstring-like string on the same line is code",
       1 not in vwp.doc_lines("a.py", 'x = 1; """api_key = %s"""\n' % V))
report("js doc comment is doc", 2 in vwp.doc_lines("a.js", "/**\n * token %s\n */\nmodule.exports = 1;\n" % V))
report("js doc comment then code on its last line is code",
       1 not in vwp.doc_lines("a.js", '/** @type {string} */ const password = "%s";\n' % V))
report("js doc comment closing line followed by a line comment is doc", 3 in vwp.doc_lines("a.js", "/**\n * x %s\n */ // y\n" % V))

# ---- hard-coded secret with a type annotation or a fallback after an environment lookup
SHAPE = dict(app.KEY_SHAPES)["hard-coded secret"]
for text in ('export const password: string = "%s";' % V, 'val password: String = "%s"' % V, 'password: str = "%s"' % V,
             'password: process.env.DB_PASS || "%s",' % V, 'password = os.environ.get("DB_PASSWORD", "%s")' % V,
             'const api_key = process.env.API_KEY ?? "%s";' % V, 'password = os.getenv("PW") or "%s"' % V,
             'password = "%s"' % V):
    report("hard-coded secret found: " + text.replace(V, "<v>"), bool(SHAPE.search(text)))
for text in ("password: string;", "password: process.env.DB_PASS,", 'password: string = ""', "password: Uint8Array,",
             'password: process.env.X || "changeme1234567"'):
    report("no hard-coded secret: " + text, not SHAPE.search(text))

# ---- a translation table's label is short words; one long run of letters is a pass phrase
report("label: Password", s2.is_label('password: "Password"'))
report("label: Mot de passe", s2.is_label('password: "Mot de passe"'))
report("not a label: one long word", not s2.is_label('smtp_password: "Bluewhalesingsloudly"'))

# ---- Python: an import after the try replaces the name again
FLOW = {r for r, _, _ in py.py_flows("try:\n    from secrets import randbits\nexcept ImportError:\n    pass\n"
                                     "from random import getrandbits as randbits\ndef make_token():\n    token = randbits(128)\n    return token\n")}
report("random imported after the try is still random", "weakrand" in FLOW, FLOW)
FLOW = {r for r, _, _ in py.py_flows("try:\n    from secrets import randbits\nexcept ImportError:\n    from random import getrandbits as randbits\n"
                                     "def make_token():\n    token = randbits(128)\n    return token\n")}
report("random only as the fallback stays quiet", "weakrand" not in FLOW, FLOW)


def scan(tool, name, text):
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, name)
        with open(path, "w") as f:
            f.write(text)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, tool), path], capture_output=True, text=True, timeout=120)
        return r.stdout


# ---- JavaScript: a process id of a process handle is a number; a message's pid is whatever was sent
WS = "const { exec } = require('child_process');\nconst io = require('socket.io')(3000);\n"
out = scan("vorwatch-jsflow", "a.js", WS + "io.on('connection', (s) => { s.on('stop', (m) => { exec('kill ' + m.pid); }); });\n")
report("message pid reaches a shell", ":3\t" in out and "shell" in out, out)
out = scan("vorwatch-jsflow", "a.js", "const { exec } = require('child_process');\nprocess.on('message', (m) => { exec('kill ' + m.pid); });\n")
report("ipc message pid reaches a shell", "shell" in out, out)
out = scan("vorwatch-jsflow", "a.js", "const { exec } = require('child_process');\nfunction stop(child) { exec('kill ' + child.pid); }\n"
           "function stop2(o) { exec('kill ' + o.proc.pid); }\nmodule.exports = { stop, stop2 };\n")
report("a child's pid stays quiet", "shell" not in out, out)
P = "const params = new URLSearchParams(window.location.search);\nconst next = params.get('next');\n"
out = scan("vorwatch-jsflow", "a.js", P + "const u = new URL(window.location.href);\nObject.assign(u, { host: next });\nwindow.location.href = u.href;\n")
report("own address changed by Object.assign is a redirect", "redirect" in out, out)
out = scan("vorwatch-jsflow", "a.js", P + "const u = new URL(window.location.href);\nu.searchParams.set('a', '1');\nwindow.location.href = u.href;\n")
report("own address with a new query stays quiet", "redirect" not in out, out)

# ---- PHP: ldap_escape only cleans a filter with the filter flag, and with no wildcard left; a limited preg_replace cleans nothing
PHP = "<?php\n$c = ldap_connect('x');\n$u = $_GET['u'];\n"
for text, want in (("ldap_escape($u, '', LDAP_ESCAPE_FILTER)", False), ("ldap_escape($u)", False),
                   ("ldap_escape($u, null, LDAP_ESCAPE_FILTER | LDAP_ESCAPE_DN)", False), ("ldap_escape($u, '', LDAP_ESCAPE_DN)", True),
                   ("ldap_escape($u, '*', LDAP_ESCAPE_FILTER)", True), ("preg_replace('/[*()\\\\\\\\]/', '', $u, 1)", True),
                   ("preg_replace('/[*()\\\\\\\\]/', '', $u)", False)):
    out = scan("vorwatch-phpflow", "a.php", PHP + "ldap_search($c, 'dc=x', '(uid=' . %s . ')');\n" % text)
    report("ldap filter with %s %s" % (text, "reported" if want else "quiet"), ("ldapi" in out) == want, out)
out = scan("vorwatch-phpflow", "a.php", "<?php\n$x = new DOMXPath($d);\n$u = preg_replace('/[\\'\"]/', '', $_GET['u'], 1);\n"
           "$x->query('//u[@n=\"' . $u . '\"]');\n")
report("xpath after a limited preg_replace reported", "xpathi" in out, out)

# ---- data: a file named like a manifest that holds records is data
with tempfile.TemporaryDirectory() as t:
    rows = [{"name": "P%d" % i, "email": "p.walker%d@kestrelmailbox.com.au" % i} for i in range(40)]
    a, b = os.path.join(t, "app.json"), os.path.join(t, "package.json")
    with open(a, "w") as f:
        json.dump({"customers": rows}, f)
    with open(b, "w") as f:
        json.dump({"name": "x", "version": "1.0.0", "contributors": rows}, f)
    report("records in app.json are data", not dc.a_manifest(a, "app.json"))
    report("package.json with a name and a version is a manifest", dc.a_manifest(b, "package.json"))

# ---- end to end: a hard-coded secret after a one-line doc comment is a default-tier finding
with tempfile.TemporaryDirectory() as t:
    with open(os.path.join(t, "cfg.js"), "w") as f:
        f.write('/** @type {string} */ const password = "%s";\nmodule.exports = password;\n' % V)
    with open(os.path.join(t, "cfg.ts"), "w") as f:
        f.write('export const password: string = "%s";\n' % V)
    env = dict(os.environ, HOME=t, VORWATCH_OFFLINE="true", VORWATCH_DIR=os.path.join(t, "data"),
               VORWATCH_CONFIG=os.path.join(t, "none.conf"), http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9")
    r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "ci", "."], cwd=t, env=env, capture_output=True, text=True, timeout=300)
    report("ci: secret after a doc comment is HIGH", "HIGH looks like it contains hard-coded secret  cfg.js:1" in r.stdout,
           r.stdout[-800:].replace(V, "<v>"))
    report("ci: typed secret is HIGH", "HIGH looks like it contains hard-coded secret  cfg.ts:1" in r.stdout, r.stdout[-800:].replace(V, "<v>"))
    report("ci: value never printed", V not in r.stdout + r.stderr)

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
print("all passed")
