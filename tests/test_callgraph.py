"""vorwatch-callgraph through vorwatch-reach: call paths into installed libraries. Invented packages, no network."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vw_reach", os.path.join(BIN, "vorwatch-reach"))
reach = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(reach)
bad = []


def put(root, files):
    for name, text in files.items():
        path = os.path.join(root, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def run(eco, app, libs, symbols=(), patch=None, version="1.0", name="zorblib"):
    """libs: {package: {file: text}}; returns (label, detail)"""
    with tempfile.TemporaryDirectory() as root:
        root = os.path.realpath(root)
        put(root, {"p/" + k: v for k, v in app.items()})
        manifest = os.path.join(root, "p", "requirements.txt" if eco == "PyPI" else "package-lock.json")
        put(root, {"p/" + os.path.basename(manifest): "{}" if eco == "npm" else ""})
        if eco == "PyPI":
            site = "p/venv/lib/python3.11/site-packages/"
            put(root, {"p/venv/pyvenv.cfg": ""})
            for lib, files in libs.items():
                put(root, {site + k: v for k, v in files.items()})
                put(root, {site + "%s-1.0.dist-info/RECORD" % lib: "".join("%s,,\n" % k for k in files)})
        else:
            for lib, files in libs.items():
                put(root, {"p/node_modules/%s/%s" % (lib, k): v for k, v in files.items()})
                if "package.json" not in files:
                    put(root, {"p/node_modules/%s/package.json" % lib: json.dumps({"version": "1.0", "main": "index.js"})})
        adv = {"affected": [{"package": {"name": name}, "ecosystem_specific": {"affected_functions": list(symbols)}}], "references": []}
        os.environ["VORWATCH_FIX_DIR"] = os.path.join(root, "fixes")
        os.environ["VORWATCH_CLOUD_CONF"] = os.path.join(root, "no.conf")
        if patch is not None:
            adv["references"] = [{"type": "WEB", "url": "https://github.com/zorb/zorblib/commit/abcdef1234567"}]
            if patch:
                put(root, {"fixes/zorb-zorblib-abcdef1234567.patch": patch})
        return reach.label([(eco, name, version, "X", manifest)], {"X": adv}, {}, reach.call_graphs())[0][4:]


def check(what, got, label, *parts):
    if got[0] != label or any(p not in got[1] for p in parts):
        bad.append("%s: %r" % (what, got))


LIB = {"zorblib/__init__.py": "from .core import load, C\nfrom .core import *\n",
       "zorblib/core.py": "import re\nLIMIT = re.compile('a+')\n\n\ndef load(x):\n    return _inner(x)\n\n\ndef _inner(x):\n    return boom(x)\n\n\n"
                          "def boom(x):\n    y = x\n    return LIMIT.match(y)\n\n\ndef fine(x):\n    return x\n\n\n"
                          "class Base:\n    def go(self):\n        return self.hook()\n\n    def hook(self):\n        return 1\n\n\n"
                          "class C(Base):\n    def __init__(self):\n        self.n = 1\n\n    def hook(self):\n        return boom(1)\n\n    def quiet(self):\n        return 2\n"}
P = lambda text, sym=("boom",), libs=None, **kw: run("PyPI", {"a.py": text}, dict({"zorblib": LIB}, **(libs or {})), sym, **kw)

check("py through inner functions", P("import zorblib\ndef f(x):\n    return zorblib.load(x)\n"), "called",
      "a.py:f > zorblib/core.py:load > zorblib/core.py:_inner > zorblib/core.py:boom")
check("py alias and re-export", P("from zorblib import load as l\nl(1)\n"), "called", "a.py > ")
check("py method through a base class", P("from zorblib import C\nc = C()\nc.go()\n"), "called", "C.hook")
check("py other function", P("import zorblib\nzorblib.fine(1)\n"), "imported", "no call path found")
check("py other method", P("from zorblib import C\ndef f():\n    c = C()\n    return c.quiet()\n"), "imported", "no call path found")
check("py unknown owner", P("import zorblib\ndef f(c):\n    return c.go()\n"), "imported", "possible call path")
check("py handed over", P("import zorblib\nrun(zorblib.load)\n"), "imported", "possible call path")
check("py attribute of self", P("from zorblib import C\nclass A:\n    def __init__(self):\n        self.c = C()\n    def f(self):\n        return self.c.go()\n"), "called")
check("py annotation", P("from zorblib import C\ndef f(c: C):\n    c.go()\n"), "called")
check("py factory", P("from zorblib import C\ndef make():\n    return C()\ndef f():\n    make().go()\n"), "called")
check("py with", P("import zorblib\nclass M:\n    def __enter__(self):\n        return zorblib.load(1)\n    def __exit__(self, *a):\n        pass\n"), "called")
check("py module handed over", P("import zorblib\nrun(zorblib)\n"), "imported", "possible call path")
check("py subclass of the app", P("from zorblib import C\nclass D(C):\n    def go(self):\n        return super().go()\ndef f():\n    D().go()\n"), "called")
check("py base class alone", P("from zorblib.core import Base\nBase().go()\n"), "imported", "possible call path")
check("py hidden by a local name", P("import zorblib\ndef f(zorblib):\n    zorblib.fine2(1)\n"), "imported", "no call path found")
MID = {"midlib": {"midlib/__init__.py": "import zorblib\ndef use(x):\n    return zorblib.load(x)\ndef skip(x):\n    return zorblib.fine(x)\n"}}
check("py through another package", P("import midlib\nmidlib.use(1)\n", libs=MID), "called", "midlib/__init__.py:use > zorblib")
check("py another package, other function", P("import midlib\nmidlib.skip(1)\n", libs=MID), "not seen", "no call path found")
check("py not used at all", P("import os\n"), "not seen", "no call path found")
check("py relative imports", run("PyPI", {"app/__init__.py": "", "app/v.py": "from . import u\ndef f():\n    u.g()\n", "app/u.py": "from zorblib import load\ndef g():\n    load(1)\n"},
                                 {"zorblib": LIB}, ["boom"]), "called")
check("py missing package is not a no", P("import zorblib, notthere\nzorblib.fine(1)\n"), "imported", "call path unknown", "notthere")
check("py wrong version", P("import zorblib\nzorblib.fine(1)\n", version="2.0"), "imported", "version 1.0 is installed")
check("py name not in the library", P("import zorblib\nzorblib.fine(1)\n", sym=("gone",)), "imported", "no function of that name")
check("py broken own file", run("PyPI", {"a.py": "import zorblib\nzorblib.fine(1)\n", "b.py": "def (:\n"}, {"zorblib": LIB}, ["boom"]), "imported", "unknown")

HEAD = "diff --git a/src/zorblib/core.py b/src/zorblib/core.py\n--- a/src/zorblib/core.py\n+++ b/src/zorblib/core.py\n"
FIX = HEAD + "@@ -13,3 +13,4 @@ def _inner(x):\n def boom(x):\n     y = x\n+    check(y)\n     return LIMIT.match(y)\n"
check("fix commit, called", P("import zorblib\nzorblib.load(1)\n", (), patch=FIX), "called", "boom (changed by the fix commit)")
check("fix commit, not called", P("import zorblib\nzorblib.fine(1)\n", (), patch=FIX), "imported", "no call path found to zorblib/core.py:boom")
check("fix commit, documentation only", P("import zorblib\nzorblib.fine(1)\n", (), patch=HEAD + "@@ -6,2 +6,2 @@\n def load(x):\n-    return _inner(x)\n+    return _inner(x);\n"),
      "imported", "could be matched")
check("fix commit moved in this version", P("import zorblib\nzorblib.load(1)\n", (), patch=FIX.replace("@@ -13,3 +13,4", "@@ -413,3 +413,4")), "called")
VALUE = HEAD + "@@ -1,3 +1,3 @@\n import re\n-LIMIT = re.compile('a+')\n+LIMIT = re.compile('a')\n \n"
check("fix commit changes a value", P("import zorblib\nzorblib.load(1)\n", (), patch=VALUE), "called", "boom")
check("fix commit changes a value, unused", P("import zorblib\nzorblib.fine(1)\n", (), patch=VALUE), "imported", "no call path found")
OTHER = HEAD + "@@ -90,3 +90,3 @@ def gone(x):\n     a = 1\n-    b = 2\n+    b = 3\n     c = 4\n"
check("fix commit does not match", P("import zorblib\nzorblib.fine(1)\n", (), patch=OTHER), "imported", "could be matched")
check("fix commit that cannot be read", P("import zorblib\nzorblib.fine(1)\n", (), patch=""), "imported", "turn on fix-commits")
check("fix commit only touches tests", P("import zorblib\n", (), patch=FIX.replace("src/zorblib/", "tests/")), "imported", "could be matched")
PART = FIX + HEAD + "@@ -90,2 +90,2 @@ def gone(x):\n     a = 1\n-    b = 2\n+    b = 3\n"
check("fix commit matched in part is not a no", P("import zorblib\nzorblib.fine(1)\n", (), patch=PART), "imported", "part of the fix")

# an advisory that names no commit borrows the one its CVE record names: a path counts, the lack of one does not
class Lib:
    asked = []

    class Cloud:
        on = True

        def allowed(self, name):
            return self.on, ""

    _cloud = Cloud

    def get(self, path):
        self.asked.append(path)
        return {"references": [{"type": "FIX", "url": "https://github.com/zorb/zorblib/commit/abcdef1234567"}]}


helper = reach.call_graphs()
fixes = type(helper.fixes)(Lib())
ADV = {"aliases": ["CVE-2000-0001", "bad id/.."], "references": []}
links, borrowed = fixes.links(ADV)
if not (borrowed and links[0][0] == "zorb-zorblib-abcdef1234567.patch" and Lib.asked == ["/vulns/CVE-2000-0001"]):
    bad.append("borrowed commit: %r %r" % (links, Lib.asked))
own = dict(ADV, references=[{"type": "FIX", "url": "https://github.com/a/b/commit/1234567abcdef"}])
if fixes.links(own)[1] or len(Lib.asked) != 1:
    bad.append("own commit first: %r" % Lib.asked)
SHA = "0123456789abcdef0123456789abcdef01234567"
RANGE = {"affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/zorb/zorblib.git", "events": [{"introduced": "0"}, {"fixed": SHA}]},
                                  {"type": "GIT", "repo": "https://example.com/z/z", "events": [{"fixed": SHA}]},
                                  {"type": "GIT", "repo": "https://github.com/zorb/other", "events": [{"fixed": "../x"}, {"last_affected": SHA}]},
                                  {"type": "ECOSYSTEM", "events": [{"fixed": "1.1"}]}]}, None]}
got, why = fixes.links(RANGE)
if not (why and got == [("zorb-zorblib-%s.patch" % SHA, "https://github.com/zorb/zorblib/commit/%s.patch" % SHA)] and len(Lib.asked) == 1):
    bad.append("commit from a git range: %r %r" % (got, why))
if fixes.links(dict(RANGE, aliases=["CVE-2000-0001"]))[0][0][0] != "zorb-zorblib-abcdef1234567.patch":
    bad.append("a named commit comes before a range")
if fixes.links(dict(RANGE, references=own["references"]))[1]:
    bad.append("own commit before a range")
del Lib.asked[1:]
Lib.Cloud.on = False
if fixes.links(ADV) != ([], False) or len(Lib.asked) != 1:
    bad.append("no lookup with fix-commits off: %r" % Lib.asked)

JL = {"index.js": "'use strict'\nvar inner = require('./lib/inner')\nvar LIMIT = /a+/\nfunction load (x) {\n  return inner(x)\n}\nfunction fine (x) {\n  return x\n}\n"
                  "class C {\n  constructor () { this.a = 1 }\n  go () { return this.hook() }\n  hook () { return load(1) }\n  quiet () { return 2 }\n}\n"
                  "module.exports = { load: load, fine, C }\n",
      "lib/inner.js": "function boom (y) {\n  var z = y\n  return z\n}\nmodule.exports = function inner (x) {\n  return boom(x)\n}\n"}
J = lambda text, sym=("boom",), libs=None, **kw: run("npm", {"a.js": text}, dict({"zorblib": JL}, **(libs or {})), sym, **kw)
check("js through inner functions", J("const z = require('zorblib')\nfunction f (x) { return z.load(x) }\n"), "called",
      "a.js:f > zorblib/index.js:load > zorblib/lib/inner.js:inner > zorblib/lib/inner.js:boom")
check("js named import", J("import { load as l } from 'zorblib'\nl(1)\n"), "called")
check("js destructured", J("const { load } = require('zorblib')\nload(1)\n"), "called")
check("js inline", J("require('zorblib').load(1)\n"), "called")
check("js other function", J("const z = require('zorblib')\nz.fine(1)\n"), "imported", "no call path found")
check("js class", J("const { C } = require('zorblib')\nconst c = new C()\nc.go()\n"), "called", "hook")
check("js other method", J("const { C } = require('zorblib')\nconst c = new C()\nc.quiet()\n"), "imported", "no call path found")
check("js unknown owner", J("const z = require('zorblib')\nfunction f (c) { c.go() }\n"), "imported", "possible call path")
check("js handed over", J("const z = require('zorblib')\nxs.map(z.load)\n"), "imported", "possible call path")
check("js module handed over", J("const z = require('zorblib')\nrun(z)\n"), "imported", "possible call path")
check("js parameter hides the name", J("const { load } = require('zorblib')\nfunction f (load) { load(1) }\n"), "imported", "no call path found")
JM = {"midlib": {"index.js": "const z = require('zorblib')\nexports.use = function (x) { return z.load(x) }\nexports.skip = (x) => z.fine(x)\n"}}
check("js through another package", J("const m = require('midlib')\nm.use(1)\n", libs=JM), "called", "midlib/index.js:use")
check("js another package, other function", J("const m = require('midlib')\nm.skip(1)\n", libs=JM), "not seen", "no call path found")
TSC = {"midlib": {"index.js": "\"use strict\";\nObject.defineProperty(exports, \"__esModule\", { value: true });\nexports.use = void 0;\nconst zorblib_1 = require(\"zorblib\");\n"
                              "const use = (x) => (0, zorblib_1.load)(x);\nexports.use = use;\n"}}
check("js compiled from TypeScript", J("import { use } from 'midlib'\nuse(1)\n", libs=TSC), "called")
WR = {"zorblib": dict(JL, **{"index.js": "var inner = require('./lib/inner')\nvar late = wrap(function (x) { return inner(x) })\n"
                             "function fine (x) { return x }\nvar now = [1].map(function (x) { return x })\nexports.late = late\nexports.fine = fine\n"})}
check("js wrapped function, called", run("npm", {"a.js": "const z = require('zorblib')\nz.late(1)\n"}, WR, ["boom"]), "called", "index.js:late")
check("js wrapped function, not called", run("npm", {"a.js": "const z = require('zorblib')\nz.fine(1)\n"}, WR, ["boom"]), "imported", "possible call path")
NAMED = {"zorblib": {"index.js": "var one = function other (x) { return boom(x) }\nfunction boom (x) { return x }\nvar two = one\n"
                                 "var api = { go: two, stay: function () { return 1 } }\nmodule.exports = api\n"}}
check("js second name and object", run("npm", {"a.js": "const z = require('zorblib')\nz.go(1)\n"}, NAMED, ["boom"]), "called")
check("js run-time name is not a no", run("npm", {"a.js": "const z = require('zorblib')\nz.stay(1)\nq[n](1)\n"}, NAMED, ["boom"]), "imported", "picked at run time")
MW = {"zorblib": dict(JL, **{"index.js": "var inner = require('./lib/inner')\nfunction make (o) { return function (x) { return inner(x) } }\n"
                             "var late = make(1)\nfunction fine (x) { return x }\nexports.late = late\nexports.make = make\nexports.fine = fine\n"})}
check("js function given back by a call", run("npm", {"a.js": "const z = require('zorblib')\napp.use(z.make({}))\n"}, MW, ["boom"]), "called")
check("js function given back and kept", run("npm", {"a.js": "const z = require('zorblib')\nz.late(1)\n"}, MW, ["boom"]), "called")
check("js function given back, other one used", run("npm", {"a.js": "const z = require('zorblib')\nz.fine(1)\n"}, MW, ["boom"]), "imported", "possible call path")
KW = {"zorblib": dict(JL, **{"index.js": "var inner = require('./lib/inner')\nfunction set (x) { return inner(x) }\nfunction fine (x) { return x }\n"
                             "module.exports = { set: set, fine: fine }\n"})}
check("js function named set, not called", run("npm", {"a.js": "const z = require('zorblib')\nz.fine(1)\n"}, KW, ["boom"]), "imported", "no call path found")
check("js function named set, called", run("npm", {"a.js": "const z = require('zorblib')\nz.set(1)\n"}, KW, ["boom"]), "called")
check("js this.set is not the function set", run("npm", {"a.js": "const z = require('zorblib')\nclass A { f () { return this.set(1) } }\n"}, KW, ["boom"]),
      "imported", "possible call path")
check("js missing package is not a no", J("const z = require('zorblib')\nrequire('notthere')\nz.fine(1)\n"), "imported", "notthere")
check("js wrong version", J("const z = require('zorblib')\nz.fine(1)\n", version="2.0"), "imported", "version 1.0 is installed")
ESM = {"zorblib": {"package.json": json.dumps({"version": "1.0", "exports": {".": {"import": "./m.mjs"}, "./sub": "./s.js"}}),
                   "m.mjs": "export * from './deep.mjs'\nexport { boom as other } from './deep.mjs'\n",
                   "deep.mjs": "export const boom = (x) => x\nexport default function () { return boom(1) }\n", "s.js": "module.exports = function () {}\n"}}
check("js exports map and star", run("npm", {"a.ts": "import { boom } from 'zorblib'\nboom(1)\n"}, ESM, ["boom"]), "called")
check("js renamed export", run("npm", {"a.ts": "import { other } from 'zorblib'\nother(1)\n"}, ESM, ["boom"]), "called")
check("js subpath", run("npm", {"a.ts": "import s from 'zorblib/sub'\ns(1)\n"}, ESM, ["boom"]), "imported", "no call path found")
JFIX = ("diff --git a/lib/inner.js b/lib/inner.js\n--- a/lib/inner.js\n+++ b/lib/inner.js\n@@ -1,4 +1,4 @@\n function boom (y) {\n"
        "-  var z = y\n+  var z = String(y)\n   return z\n }\n")
check("js fix commit, called", J("const z = require('zorblib')\nz.load(1)\n", (), patch=JFIX), "called", "changed by the fix commit")
TWO = dict(JL, **{"boom.js": "module.exports = boom\nfunction boom (y) {\n  var z = y\n  return z\n}\n"})
check("js the same function in another file", run("npm", {"a.js": "require('zorblib/boom')(1)\n"}, {"zorblib": TWO}, [], patch=JFIX), "called", "zorblib/boom.js:boom")
check("js fix commit, not called", J("const z = require('zorblib')\nz.fine(1)\n", (), patch=JFIX), "imported", "no call path found")

# the fix is in TypeScript and the package ships only what was built from it
def ts(path, body):
    return "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n%s" % (path, path, path, path, body)


BUILT = {"zorblib": {"index.js": "const { mergeAll } = require('./dist/pax')\nexports.load = function (a, b) { return mergeAll(a, b) }\nexports.fine = function (x) { return x }\n",
                     "dist/pax.js": "class Pax {}\nfunction mergeAll (header, extended) {\n  const merged = Object.assign({}, header)\n"
                                    "  for (const key of Object.keys(extended)) {\n    merged[key] = extended[key]\n  }\n  return merged\n}\nexports.mergeAll = mergeAll\n"}}
TSFIX = ts("src/pax.ts", "@@ -40,5 +40,6 @@ export class Pax {\n   const merged: Header = Object.assign({}, header)\n"
                         "   for (const key of Object.keys(extended)) {\n-    merged[key] = extended[key]\n+    if (safe(key)) merged[key] = extended[key]\n   }\n   return merged\n")
B = lambda text: run("npm", {"a.js": text}, BUILT, [], patch=TSFIX)
check("ts fix in a built file, called", B("const z = require('zorblib')\nz.load({}, {})\n"), "called", "dist/pax.js:mergeAll")
check("ts fix in a built file, not called is not a no", B("const z = require('zorblib')\nz.fine(1)\n"), "imported",
      "no call path found to zorblib/dist/pax.js:mergeAll", "part of the fix")

# a fix that also changes a source file of another language cannot be ruled out
CFIX = FIX + "diff --git a/src/zorb.c b/src/zorb.c\n--- a/src/zorb.c\n+++ b/src/zorb.c\n@@ -1,2 +1,2 @@\n-int a = 1;\n+int a = 2;\n int b;\n"
check("fix commit also changes C", P("import zorblib\nzorblib.fine(1)\n", (), patch=CFIX), "imported", "no call path found", "part of the fix")

# a package only the virtual environment lists belongs to the project around it
with tempfile.TemporaryDirectory() as root:
    root = os.path.realpath(root)
    site = root + "/p/venv/lib/python3.11/site-packages/"
    put(root, {"p/a.py": "import zorblib\nzorblib.load(1)\n", "p/venv/pyvenv.cfg": ""})
    put(site, dict(LIB, **{"zorblib-1.0.dist-info/RECORD": "".join("%s,,\n" % k for k in LIB), "zorblib-1.0.dist-info/METADATA": ""}))
    adv = {"affected": [{"package": {"name": "zorblib"}, "ecosystem_specific": {"affected_functions": ["boom"]}}]}
    for where, label in ((site + "zorblib-1.0.dist-info/METADATA", "called"), (root + "/other/site-packages/zorblib-1.0.dist-info/METADATA", "unknown")):
        got = reach.label([("PyPI", "zorblib", "1.0", "X", where)], {"X": adv}, {}, reach.call_graphs())[0][4:]
        check("installed copy", got, label)

# links: only GitHub commits and pull requests are ever turned into an address
cg = reach.call_graphs()
links = sys.modules[type(cg).__module__].fix_links if type(cg).__module__ in sys.modules else type(cg).answer.__globals__["fix_links"]
got = links({"references": [{"url": u} for u in ("https://github.com/a/b/commit/abcdef1", "https://github.com/a/b/pull/3", "https://evil.example/a/b/commit/abcdef1",
                                                 "https://github.com/a/b/commit/../../x", "https://github.com/a/b/commit/zz")]})
if got != [("a-b-abcdef1.patch", "https://github.com/a/b/commit/abcdef1.patch")]:
    bad.append("links: %r" % got)

# hostile and large input ends in time and with an answer
deep = "x = " + "(" * 3000 + ")" * 3000 + "\n"
for what, files in (("deep nesting", {"a.py": "import zorblib\n", "b.py": deep}),
                    ("import circle", {"a.py": "import b\nfrom b import *\nimport zorblib\n", "b.py": "from a import *\nx = y\ny = x\n"}),
                    ("class circle", {"a.py": "import zorblib\nclass A(B):\n    pass\nclass B(A):\n    def f(self):\n        return self.f().f()\n"}),
                    ("many calls", {"a.py": "import zorblib\n" + "".join("def f%d(x):\n    return f%d(x).a.b.c(x)\n" % (i, i + 1) for i in range(4000))})):
    start = time.time()
    got = run("PyPI", files, {"zorblib": LIB}, ["boom"])
    if got[0] == "called" or time.time() - start > 20:
        bad.append("%s: %r in %.1fs" % (what, got, time.time() - start))
for what, text in (("js brackets", "require('zorblib');" + "(" * 50000), ("js chain", "require('zorblib');a" + ".b()" * 20000),
                   ("js functions", "require('zorblib');" + "function f(){" * 3000 + "}" * 3000)):
    start = time.time()
    got = run("npm", {"a.js": text}, {"zorblib": JL}, ["boom"])
    if got[0] == "called" or time.time() - start > 20:
        bad.append("%s: %r in %.1fs" % (what, got, time.time() - start))

print("\n".join(bad) or "call graph: all passed")
sys.exit(1 if bad else 0)
