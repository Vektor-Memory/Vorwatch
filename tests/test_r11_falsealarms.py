"""Round 11 false alarms, found by judging findings on real web applications. Each quiet shape has a risky twin that must
still be reported. Planted values are built here from pieces; none is real."""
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


py, go, js, conf, risk, s2 = [load("vorwatch-" + n) for n in ("coderules", "goflow", "jsflow", "confscan", "deprisk", "secrets2")]


def pair(name, rule, scan, clean, risky):
    got = scan(clean)
    report(name + ": quiet", rule not in got, got)
    got = scan(risky)
    report(name + ": risky twin reported", rule in got, got)


# ---- Python
def python(text):
    return {r for r, _, _ in py.py_flows(text)}


DJ = "from django.shortcuts import redirect\nfrom django.conf import settings\nfrom shop.lib import find_order\nimport json\ndef v(request):\n"
pair("session holds a looked-up record", "trustbound", python,
     DJ + "    o = find_order(request, 1)\n    request.session['o'] = (token(), str(o.code))\n",
     DJ + "    request.session['o'] = ('x', str(request.GET['o']).strip())\n")
pair("session holds what json.loads made of input", "trustbound", python,
     DJ + "    request.session['o'] = find_order(request.GET['o'])\n", DJ + "    request.session['o'] = json.loads(request.GET['o'])\n")
pair("redirect after the project's own allow-list check", "redirect", python,
     DJ + "    u = request.GET.get('next')\n    if u and _allow_redirect(u):\n        return redirect(u)\n",
     DJ + "    u = request.GET.get('next')\n    if u and is_valid_url(u):\n        return redirect(u)\n")
pair("redirect past a failed allow-list check", "redirect", python,
     DJ + "    u = request.GET.get('next')\n    if not is_safe_redirect(u):\n        return None\n    return redirect(u)\n",
     DJ + "    u = request.GET.get('next')\n    if not is_safe_redirect(u):\n        return redirect(u)\n    return None\n")
pair("redirect to an address from the settings", "redirect", python,
     DJ + "    return redirect(settings.PAY_URL + '?' + request.GET['q'])\n", DJ + "    return redirect(settings.PAY_URL + request.GET['q'])\n")
pair("the same in an f-string", "redirect", python,
     DJ + "    return redirect(f\"{settings.PAY_URL}/x/{request.GET['q']}\")\n", DJ + "    return redirect(f\"{settings.PAY_URL}{request.GET['q']}\")\n")
FL = "import io\nfrom flask import Flask, request, redirect, url_for, send_file\napp = Flask(__name__)\n@app.route('/s')\ndef s():\n    q = request.args['q']\n"
pair("Flask url_for with a query", "redirect", python, FL + "    return redirect(url_for('.s') + '?' + q)\n", FL + "    return redirect(q + url_for('.s'))\n")
pair("a redirect is not a page", "xss", python, FL + "    return redirect(q)\n", FL + "    return '<b>' + q\n")
pair("send_file of content in memory", "pathtraver", python, FL + "    return send_file(io.BytesIO(q))\n", FL + "    return send_file(q)\n")


def hash_tier(text):
    line = next(i for i, l in enumerate(text.split("\n"), 1) if "sha1(" in l or "md5" in l and "Sum" in l)
    return {py.tier("a.go" if "Sum" in text else "a.py", line, "weak hash (MD5 or SHA-1) is used", text.split("\n"))}


H = "def limit_login(email):\n    data = (email + settings.SECRET_KEY).encode()\n    h = hashlib.sha1(data).hexdigest()\n"
pair("a digest that only names a rate limit bucket", "default", hash_tier, H + "    return TokenBucket.authorize(f\"em-{h}\", 10, 3600)\n",
     H + "    if h == given:\n        return TokenBucket.authorize(f\"em-{h}\", 10, 3600)\n")
pair("a digest that is a token", "default", hash_tier, H + "    return cache.get(f\"u-{h}\")\n", H + "    return f\"u-{h}\"\n")
pair("Go digest of a file name", "default", hash_tier, "func name(p string) string {\n\treturn fmt.Sprintf(\"%x\", md5.Sum([]byte(p)))\n}\n",
     "func token(password string) string {\n\treturn fmt.Sprintf(\"%x\", md5.Sum([]byte(password)))\n}\n")


def tls_tier(text):
    line = next(i for i, l in enumerate(text.split("\n"), 1) if "InsecureSkipVerify" in l)
    return {py.tier("a.go", line, "certificate checking is turned off [go-tls]", text.split("\n"))}


pair("certificate checks off by the operator's switch", "default", tls_tier,
     "func c() {\n\tif opts.ignoreTLSErrors {\n\t\tt.TLS = &tls.Config{\n\t\t\tInsecureSkipVerify: true,\n\t\t}\n\t}\n}\n",
     "func c() {\n\tif err != nil {\n\t\tt.TLS = &tls.Config{\n\t\t\tInsecureSkipVerify: true,\n\t\t}\n\t}\n}\n")
pair("certificate checks off after an unrelated switch", "default", tls_tier,
     "func c() {\n\tif cfg.SkipVerify {\n\t\tt.TLS = &tls.Config{InsecureSkipVerify: true}\n\t}\n}\n",
     "func c() {\n\tif cfg.SkipVerify {\n\t\tlog()\n\t}\n\tt.TLS = &tls.Config{InsecureSkipVerify: true}\n}\n")
# a hit inside another file's function carries this file's line
with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "helper.py"), "w") as f:
        f.write("import requests\n" + "\n" * 60 + "class C:\n    def go(self, u):\n        x = str(u)\n        return requests.get(x)\n\ndef go(u):\n    x = str(u)\n    return requests.get(x)\n")
    for call in ("C().go(request.args['u'])", "go(request.args['u'])"):
        text = "from flask import request\nfrom helper import C, go\ndef v():\n    return %s\n" % call
        got = {(r, n) for r, _, n in py.py_flows(text, os.path.join(d, "a.py"))}
        report("the line of a followed call: " + call, ("ssrf", 4) in got and all(n < 5 for _, n in got), got)


# ---- Go
def golang(text):
    return {r for r, _ in go.scan_text(text)}


B = ("package a\nimport (\n\t\"fmt\"\n\t\"strconv\"\n\t\"strings\"\n)\ntype q struct {\n\tdb *sql.DB\n\tconditions []string\n\targs []any\n}\n"
     "func (b *q) User(id int64) *q {\n\tb.conditions = append(b.conditions, \"id = $\"+strconv.Itoa(len(b.args)+1))\n\tb.args = append(b.args, id)\n\treturn b\n}\n"
     "func (b *q) Tag(t string) *q {\n\tb.conditions = append(b.conditions, fmt.Sprintf(\"tag = $%d\", len(b.args)+1))\n\treturn b\n}\n"
     "func (b *q) where() string {\n\treturn strings.Join(b.conditions, \" AND \")\n}\n"
     "func (b *q) Run() {\n\ts := fmt.Sprintf(\"SELECT 1 FROM t WHERE %s\", b.where())\n\tb.db.Query(s, b.args...)\n}\n")
report("a query builder that only holds its own text: quiet", "sql" not in golang(B), golang(B))
for why, more in (("a caller's text is appended", "func (b *q) Raw(c string) {\n\tb.conditions = append(b.conditions, c)\n}\n"),
                  ("a caller's text is formatted in", "func (b *q) Raw(c string) {\n\tb.conditions = append(b.conditions, fmt.Sprintf(\"name = '%s'\", c))\n}\n"),
                  ("a caller's text follows on the next line", "func (b *q) Raw(c string) {\n\tb.conditions = append(b.conditions, \"n = \" +\n\t\tc)\n}\n"),
                  ("a value joined over two lines", "func (b *q) Raw(c string) {\n\tb.conditions[0] = c\n}\n"),
                  ("set from outside the type", "func raw(x *q, c string) {\n\tx.conditions = append(x.conditions, c)\n}\n"),
                  ("given when it is made", "func made(c []string) *q {\n\treturn &q{conditions: c}\n}\n"),
                  ("given by position", "func made(c []string) *q {\n\treturn &q{nil, c, nil}\n}\n"),
                  ("its address is handed out", "func (b *q) Raw() {\n\tfill(&b.conditions)\n}\n")):
    # not traced to a request: the extra tier
    report("a query builder, %s: listed" % why, golang(B + more) & {"sql", "sql-maybe"}, golang(B + more))
pair("a group of web routes", "sql", golang, "package a\nfunc f(r *R, t string) {\n\tr.mux.Group(t+\"/\", need())\n}\n",
     "package a\nfunc f(db *R, r *http.Request) {\n\tdb.Group(\"a, \" + r.FormValue(\"t\"))\n}\n")
pair("template.HTML of a value not traced to a request", "xss", golang,
     "package a\nfunc icon(n string) template.HTML {\n\treturn template.HTML(\"<i class=\" + n + \">\")\n}\n",
     "package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tx := template.HTML(\"<i class=\" + r.FormValue(\"n\") + \">\")\n\tuse(x)\n}\n")


# ---- JavaScript
def script(text):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a.js")
        return {row[0] for row in js.check_project(path, text, js.Linked(path, d))}


pair("the page's address with another query", "redirect", script,
     "function f(v) {\n  var url = new URL(window.location.href);\n  url.searchParams.set('a', v);\n  window.location.href = url.toString();\n}\n",
     "function f() {\n  var url = new URL(new URLSearchParams(location.search).get('next'));\n  window.location.href = url.toString();\n}\n")
pair("the page's address with another host", "redirect", script,
     "function f() {\n  const u = new URL(location.href);\n  u.hash = '';\n  location.href = u;\n}\n",
     "function f() {\n  const u = location.hash.slice(1);\n  location.href = u;\n}\n")
pair("staying on the page as the fallback", "redirect", script,
     "function f() {\n  const a = document.querySelector('#x');\n  window.location.href = a.dataset.next || window.location.href;\n}\n",
     "function f() {\n  window.location.href = new URLSearchParams(location.search).get('next') || window.location.href;\n}\n")


# ---- Dockerfiles, package names
def docker(text):
    return {k for k, _ in conf.dockerfile(text)}


pair("a base image that is not root", "df-root", docker, "FROM gcr.io/distroless/base:nonroot\nCMD [\"/a\"]\n", "FROM gcr.io/distroless/base:latest\nCMD [\"/a\"]\n")
pair("the user set in an earlier stage", "df-root", docker, "FROM alpine:3 AS base\nUSER app\nFROM base\nCMD [\"/a\"]\n",
     "FROM alpine:3 AS base\nUSER app\nFROM alpine:3\nCOPY --from=base /a /a\nCMD [\"/a\"]\n")
RPM = "FROM rockylinux:9\nRUN dnf install -y rpm-build\n"
pair("an image that builds a package", "df-root", docker, RPM + "CMD [\"/src/build.sh\"]\n", RPM + "EXPOSE 80\nCMD [\"/src/build.sh\"]\n")
pair("an image that builds, then serves", "df-root", docker, RPM, RPM + "CMD [\"/usr/bin/server\"]\n")
report("a package build image stays in the extra tier", "df-root-build" in docker(RPM) and "df-root-build" in conf.iac.EXTRA)
report("psycopg is a real package", risk.squat("PyPI", "psycopg") is None and risk.squat("PyPI", "psycopgg2") == "psycopg2")

# ---- secrets
TEXTS = ["Save your changes now", "Delete this feed", "Log in to continue", "The page was not found"] * 6


def catalog(value, texts=TEXTS):
    rows = {"text.%d" % i: t for i, t in enumerate(texts)}
    rows["form.user.password"] = value
    return {k for _, k in s2.find("locale/tr.json", json.dumps(rows, indent=2, ensure_ascii=False))}


for value in ("Parola", "Fever-salasana", "\u015eifre"):
    report("a label in a table of translations: %a" % value, not catalog(value), catalog(value))
report("a value with digits in the same table: reported", catalog(V))
report("a word that is no label in the same table: reported", catalog("hunterhunter"))
report("the same word in a settings file: reported", catalog("Parola", ["a%d" % i for i in range(24)]))

with tempfile.TemporaryDirectory() as d:
    token = "ghp_" + "aB3dE5gH7j" * 3 + "K9mN2p"
    files = {"src/a.py": "db_password = '%s'\n" % V, "tests/test_a.py": "db_password = '%s'\n" % V, "docs/a.md": "db_password = '%s'\n" % V,
             "app.1": ".TH APP 1\ndb_password = \"%s\"\n" % V, "tests/test_b.py": "x = '%s'\n" % ("npm_" + "a1B2c3D4e5F6" * 3)}
    for name, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    env = dict(os.environ, VORWATCH_PAR_ROOTS=d, PYTHONUTF8="1")
    out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-secrets2")], capture_output=True, text=True, env=env).stdout
    rows = {os.path.relpath(l.split("\t")[3].rsplit(":", 1)[0], d).replace("\\", "/"): "extra tier" in l
            for l in out.splitlines() if l.startswith("FIND") and l.split("\t")[3].startswith(d)}
    # a guess that local scoring is very sure of is listed there too (ranked LOW); the value here is a random one
    report("sure guesses in tests, documents and man pages, code and a provider's token: listed",
           rows == {"src/a.py": False, "tests/test_a.py": False, "docs/a.md": False, "app.1": False, "tests/test_b.py": False}, rows)
    report("and never above LOW in tests, documents and man pages",
           all(l.split("\t")[2] == "LOW" for l in out.splitlines() if l.startswith("FIND") and l.split("\t")[3].startswith(d)
               and "src" not in l.split("\t")[3][len(d):] and "test_b" not in l), out.count("LOW"))

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
