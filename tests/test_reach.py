"""vorwatch-reach and vorwatch-gobin; no network"""
import importlib.machinery
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


reach, gobin = load("vorwatch-reach"), load("vorwatch-gobin")
bad = []


def check(what, got, want):
    if got != want:
        bad.append("%s: %r != %r" % (what, got, want))


root = tempfile.mkdtemp()


def put(path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(text if isinstance(text, bytes) else text.encode())
    return full


def one(eco, name, manifest, advisory=None):
    return reach.label([(eco, name, "1", "X", manifest)], {"X": advisory} if advisory else {}, {})[0][4:]


py = put("py/requirements.txt", "pyyaml==1\n")
put("py/app.py", "import yaml\nfrom flask import x\n")
check("py mapped", one("PyPI", "PyYAML", py)[0], "imported")
check("py absent", one("PyPI", "requests", py)[0], "not seen")
put("py/broken.py", "def (:\n")
check("py unread", one("PyPI", "requests", py)[0], "unknown")

js = put("js/package-lock.json", "{}")
put("js/a.js", "const x = require('lodash/merge')\nimport y from '@a/b'\n// require('left-pad')\n")
put("js/node_modules/q/i.js", "require('minimist')")
check("js sub", one("npm", "lodash", js)[0], "imported")
check("js scoped", one("npm", "@a/b", js)[0], "imported")
check("js comment", one("npm", "left-pad", js)[0], "not seen")
check("js deps skipped", one("npm", "minimist", js)[0], "not seen")

go = put("go/go.mod", "module m\n")
put("go/main.go", 'package main\nimport (\n  t "golang.org/x/text/language"\n)\nfunc main() { t.Parse("") }\n')


def adv(path, symbols):
    return {"affected": [{"package": {"name": "golang.org/x/text"},
                          "ecosystem_specific": {"imports": [{"path": path, "symbols": symbols}]}}]}


check("go func", one("Go", "golang.org/x/text", go, adv("golang.org/x/text/language", ["Parse"])),
      ("imported", "affected function seen: Parse"))
check("go no func", one("Go", "golang.org/x/text", go, adv("golang.org/x/text/language", ["Make"]))[1][:30],
      "affected functions not seen: g")
check("go other pkg", one("Go", "golang.org/x/text", go, adv("golang.org/x/text/unicode", []))[0], "not seen")

rb = put("rb/Gemfile.lock", "")
put("rb/a.rb", "require 'net/http'\nrequire 'nokogiri'\n")
check("ruby", one("RubyGems", "nokogiri", rb)[0], "imported")
jv = put("jv/pom.xml", "<project/>")
put("jv/A.java", "import com.google.common.base.Joiner;\n")
check("java table", one("Maven", "com.google.guava:guava", jv)[0], "imported")
check("java unclear", one("Maven", "org.x:y", jv)[0], "unknown")
check("no code", one("npm", "a", put("e/package-lock.json", "{}"))[0], "unknown")
check("not a manifest", one("npm", "a", put("o/thing", ""))[0], "unknown")

info = b"x" * 16 + b"path\tm\nmod\tm\t(devel)\t\ndep\texample.com/a\tv1.2.3\th1:x\n" + b"y" * 16
blob = gobin.image.GO_MAGIC + bytes([8, 2]) + b"\0" * 16 + bytes([8]) + b"go1.21.0" + bytes([len(info)]) + info
exe = put("bin/tool.exe", b"MZ" + b"\0" * 2000 + blob + b"\0" * 100)
check("gobin", sorted(gobin.collect([exe], [])), [("Go", "example.com/a", "1.2.3"), ("Go", "stdlib", "1.21.0")])

out, sys.stdin = io.StringIO(), io.StringIO("FIND\tnpm\tlodash\t1\tX\tHIGH\t2\t%s\t\n" % js)
reach.libscan.ROOTS = [root]
with redirect_stdout(out):
    reach.main()
rows = out.getvalue().splitlines()
check("kept", rows[0].startswith("FIND\tnpm\tlodash"), True)
check("labelled", rows[1].split("\t")[5], "imported")

# OSV.dev not reached: both commands must say so with exit 2, never 0
def piped(text):
    r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-reach")], input=text, capture_output=True, text=True)
    return r.returncode


check("reach exit, OSV down", piped("ERR\tOSV.dev could not be reached (x)\n"), 2)
check("reach exit, no input", piped(""), 2)
check("reach exit, clean scan", piped("OK\tself-test\nOK\tcomplete\n"), 0)
dead = dict(os.environ, **{k: "http://127.0.0.1:9" for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")})
dead.update(no_proxy="", NO_PROXY="")
r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-gobin"), exe], env=dead, capture_output=True, text=True)
check("gobin exit, OSV down", (r.returncode, "could not be reached" in r.stdout), (2, True))

shutil.rmtree(root)
print("\n".join(bad) or "reach: all passed")
sys.exit(1 if bad else 0)
