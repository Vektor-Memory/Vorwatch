"""Review fixes for the 0.17.0 secret joins and flow guards. Planted values are built from pieces."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def report(name, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


s2, deep, rules = load("vorwatch-secrets2"), load("vorwatch-deepsecrets"), load("vorwatch-coderules")
php, go = load("vorwatch-phpflow"), load("vorwatch-goflow")

# 1. a long run of spaces after a plus sign
at = time.time()
s2.find("a.js", 'x = "a" +\n"b";\ny = "c" +' + " " * 24000 + "z\n")
report("spaces after a plus sign do not slow the join", time.time() - at < 1.5)


def listed(path, text):
    run = deep.Run(False)
    run.search(path, text, {})
    return [f["kind"] for f in run.findings]


# 2. a split provider key that only the first pass has a shape for
for name, key in (("payment live secret key", "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"), ("AWS access key", "AKIA" + "Q7RF2LM9XTZ4CD8E"),
                  ("GitHub token", "gh" + "p_" + "a1B2c3D4" * 4 + "e5F6")):
    report("a split %s is listed by deepsecrets" % name, listed("a.py", 'v = "%s" + "%s"\n' % (key[:12], key[12:])) == [name])
    report("...and under the same name beside a secret name", listed("a.py", 'STRIPE_SECRET = "%s" + "%s"\n' % (key[:12], key[12:])) == [name])

# 3. minified scripts in deepsecrets
report("a long random string in a minified script is not listed without --all",
       listed("v.min.js", 'var c={h:"%s"};\n' % ("q7Rf+Lm2x9Tz/Ab4Cd8E" + "f1Gh6Jk3Mn5Pq0St2UvW")) == [])
report("no guess by name in a minified script", listed("v.min.js", 'var password="%s";\n' % ("k9Tq2mZp" + "7Lw4Xc8r")) == [])

# 4. Go: the download header of one branch says nothing about the write after it
GO = 'package main\nimport "net/http"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get("q")\n%s}\n'
branch = '\tif q == "" {\n\t\tw.Header().Set("Content-Disposition", "attachment")\n\t\treturn\n\t}\n\tw.Write([]byte("<p>" + q))\n'
report("a download header in another block does not quiet the write", bool(go.scan_text(GO % branch)))
same = '\tw.Header().Set("Content-Disposition", "attachment")\n\tif q == "" {\n\t\treturn\n\t}\n\tw.Write([]byte("<p>" + q))\n'
report("a download header in the same block still does", not go.scan_text(GO % same))

# 5. PHP: the private-network client must be made on every path
PHP = "<?php\nfunction f($client, $strict) {\n%s  $client->request('GET', $_GET['u']);\n}\n"
made = "$client = new NoPrivateNetworkHttpClient($client);\n"
report("private client, always made", not php.scan_text(PHP % ("  " + made)))
report("private client, made in one branch", bool(php.scan_text(PHP % ("  if ($strict) {\n    " + made + "  }\n"))))
report("private client, commented out", bool(php.scan_text(PHP % ("  // " + made))))

# 6. Python: relative_to that does not stop the request
PY = ("import contextlib\nfrom flask import request\nfrom pathlib import Path\n@app.route('/x')\ndef v():\n"
      "    q = (Path('/srv') / request.args['n']).resolve()\n%s    return open(q).read()\n")


def paths(body):
    return [r for r, _, _ in rules.check_file("a.py", PY % body) if r == "pathtraver"]


report("relative_to still counts", not paths("    q.relative_to('/srv')\n"))
report("relative_to with walk_up is no check", bool(paths("    q.relative_to('/srv', walk_up=True)\n")))
report("relative_to inside suppress is no check", bool(paths("    with contextlib.suppress(ValueError):\n        q.relative_to('/srv')\n")))
sys.exit(1 if failed else 0)
