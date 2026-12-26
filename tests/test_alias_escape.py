#!/usr/bin/env python3
"""Cross-file following stays inside the scanned project: tsconfig/jsconfig aliases, baseUrl, extends, relative
imports and linked folders that lead out of it are not read. Also dictionaries changed after they are made, and
import lines that never reach "from" (each used to be scanned to the end of the file: minutes for 150 KB)."""
import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
LIB = "import cp from 'child_process';\nexport function run(c){ cp.exec('ls '+c); }\n"
A = "const express=require('express');\nconst app=express();\n%s\napp.get('/a',(req,res)=>{ run(req.query.x); });\n"
TS = '{"compilerOptions":{"baseUrl":%s,"paths":%s}}'
PY = "import os\nfrom flask import Flask,request\napp=Flask(__name__)\ndef run(c):\n    os.system('ls '+c)\ndef ok(c):\n    return c\n"

OUT = {   # out/ is beside the project p/, never inside it
    "paths_dotdot": {"p/tsconfig.json": TS % ('"."', '{"@x/*":["../out/*"]}'), "p/src/a.ts": A % "import { run } from '@x/s';"},
    "paths_absolute": {"p/tsconfig.json": TS % ('"."', '{"@x/*":["@OUT@/*"]}'), "p/src/a.ts": A % "import { run } from '@x/s';"},
    "baseurl_dotdot": {"p/tsconfig.json": TS % ('"../out"', "{}"), "p/src/a.ts": A % "import { run } from 's';"},
    "baseurl_absolute": {"p/tsconfig.json": TS % ('"@OUT@"', "{}"), "p/src/a.ts": A % "import { run } from 's';"},
    "extends_outside": {"p/tsconfig.json": '{"extends":"../out/base.json"}', "out/base.json": TS % ('"."', '{"@x/*":["./*"]}'),
                        "p/src/a.ts": A % "import { run } from '@x/s';"},
    "config_above": {"tsconfig.json": TS % ('"."', '{"@x/*":["out/*"]}'), "p/src/a.ts": A % "import { run } from '@x/s';"},
    "linked_folder": {"p/tsconfig.json": TS % ('"."', '{"@x/*":["src/link/*"]}'), "p/src/link": "@LINK@../../out", "p/src/a.ts": A % "import { run } from '@x/s';"},
    "relative": {"p/src/a.ts": A % "import { run } from '../../out/s';"},
    "reexport": {"p/tsconfig.json": TS % ('"."', '{"@x/*":["../out/*"]}'), "p/src/i.ts": "export * from '@x/s';\n",
                 "p/src/a.ts": A % "import { run } from './i';"},
}
INSIDE = {"p/tsconfig.json": TS % ('"."', '{"@x/*":["lib/*"]}'), "p/lib/s.ts": LIB, "p/src/a.ts": A % "import { run } from '@x/s';"}
PYDICT = {   # name: (table, call, expect a finding)
    "item_added": ("H={'o':ok}\nH['r']=run", "H['r'](request.args['x'])", True),
    "update": ("H={'o':ok}\nH.update(r=run)", "H[request.args['k']](request.args['x'])", True),
    "dict_call": ("H=dict(r=run, o=ok)", "H[request.args['k']](request.args['x'])", True),
    "dict_call_safe": ("H=dict(o=ok)", "H[request.args['k']](request.args['x'])", False),
}


def make(d, files):
    for name, text in files.items():
        path = os.path.join(d, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if text.startswith("@LINK@"):
            os.symlink(text[6:], path)
            continue
        with open(path, "w") as f:
            f.write(text.replace("@OUT@", os.path.join(d, "out")))


def finds(tool, folder):
    r = subprocess.run([sys.executable, "-B", os.path.join(BIN, tool), folder], capture_output=True, text=True, timeout=120)
    if "Traceback" in r.stderr:
        sys.exit(r.stderr)
    return [l for l in r.stdout.splitlines() if l.startswith("FIND") and "not shown to come from a request" not in l]


def project_rows(folder):
    """what the application scan sees: jsflow.check_project with the project as its root"""
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("jsflow_t", os.path.join(BIN, "vorwatch-jsflow"))
    js = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(js)
    rows = []
    for d, _, names in os.walk(folder):
        for n in names:
            if n.endswith(js.EXTS):
                p = os.path.join(d, n)
                with open(p) as f:
                    rows += [w for _, _, _, w in js.check_project(p, f.read(), js.Linked(p, folder))]
    return rows


bad = []
for name, files in OUT.items():
    with tempfile.TemporaryDirectory() as d:
        make(d, dict(files, **{"out/s.ts": LIB}))
        p = os.path.join(d, "p")
        os.makedirs(os.path.join(p, ".git"), exist_ok=True) if name != "config_above" else None
        if finds("vorwatch-xfile", p):
            bad.append("followed out of the project (xfile): " + name)
        if any("/out/" in w for w in project_rows(p)):
            bad.append("followed out of the project (app scan): " + name)
with tempfile.TemporaryDirectory() as d:
    make(d, INSIDE)
    os.makedirs(os.path.join(d, "p", ".git"))
    if not finds("vorwatch-xfile", os.path.join(d, "p")):
        bad.append("missed an alias inside the project")
for name, (table, call, want) in PYDICT.items():
    with tempfile.TemporaryDirectory() as d:
        make(d, {"a.py": PY + table + "\n@app.route('/a')\ndef a():\n    " + call + "\n"})
        if bool(finds("vorwatch-taint", d)) != want:
            bad.append(("missed " if want else "false alarm ") + name)
import time
TAIL = "const cp=require('child_process');\ncp.exec(process.argv[2]);\nfetch(x);\n"
for line in ("import a", "const {", "import {", "var {"):
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, ".git"))
        with open(os.path.join(d, "a.js"), "w") as f:
            f.write((line + "\n") * (144000 // (len(line) + 1)) + TAIL)
        for tool, arg in (("vorwatch-jsflow", os.path.join(d, "a.js")), ("vorwatch-xfile", d)):
            start = time.time()
            subprocess.run([sys.executable, "-B", os.path.join(BIN, tool), arg], capture_output=True, timeout=300)
            if time.time() - start > 20:
                bad.append("%s took %ds on 144 KB of %r lines" % (tool, time.time() - start, line))
print("\n".join(bad) if bad else "OK alias escape: %d outside, 1 inside, %d dictionaries" % (len(OUT), len(PYDICT)))
sys.exit(1 if bad else 0)
