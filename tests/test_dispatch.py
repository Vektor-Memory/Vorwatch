#!/usr/bin/env python3
"""Following calls through a dictionary of functions, and imports through tsconfig/jsconfig path aliases."""
import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
HEAD = "const express=require('express');\nconst cp=require('child_process');\nconst app=express();\n"
RUN = "function run(c){ cp.exec(c); }\nfunction ok(c){ return c; }\n"
LIB = "import cp from 'child_process';\nexport function run(c){ cp.exec('ls '+c); }\n"
PY = "import os\nfrom flask import Flask,request\napp=Flask(__name__)\ndef run(c):\n    os.system('ls '+c)\ndef ok(c):\n    return c\n"
PATHS = '{\n // comment\n "compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"],},},\n}\n'


def js(body, table="const H={r:run, o:ok};"):
    return {"a.js": HEAD + RUN + table + "\napp.get('/a',(req,res)=>{ %s });\n" % body}


def py(body, table="H={'r':run,'o':ok}"):
    return {"a.py": PY + table + "\n@app.route('/a')\ndef a():\n    " + body + "\n"}


def alias(spec, config=PATHS, name="tsconfig.json"):
    return {name: config, "src/lib/s.js": LIB,
            "src/a.js": HEAD + "import { run } from '%s';\napp.get('/a',(req,res)=>{ run(req.query.x); });\n" % spec}


X = "req.query.x"
YES = {
    "js_literal": js("H['r'](%s);" % X),
    "js_dynamic": js("H[req.query.k](%s);" % X),
    "js_dot": js("H.r(%s);" % X),
    "js_picked": js("const f=H[req.query.k]; f(%s);" % X),
    "js_shorthand": js("H['run'](%s);" % X, "const H={run, ok};"),
    "js_imported": {"s.js": LIB, "a.js": HEAD + "import { run } from './s';\nconst H={r:run};\napp.get('/a',(req,res)=>{ H[req.query.k](req.query.x); });\n"},
    "py_literal": py("H['r'](request.args['x'])"),
    "py_dynamic": py("H[request.args['k']](request.args['x'])"),
    "py_get": py("H.get(request.args['k'])(request.args['x'])"),
    "py_picked": py("f = H.get(request.args['k'])\n    f(request.args['x'])"),
    "alias_paths": alias("@/lib/s"),
    "alias_baseurl": alias("src/lib/s"),
    "alias_jsconfig": alias("~s", '{"compilerOptions":{"paths":{"~s":["./src/lib/s"]}}}', "jsconfig.json"),
    "alias_extends": dict(alias("@/lib/s", '{"extends":"./base"}'), **{"base.json": PATHS}),
}
NO = {
    "js_other_key": js("H['o'](%s);" % X),
    "js_other_dot": js("H.o(%s);" % X),
    "js_fixed_input": js("H[req.query.k]('fixed');"),
    "js_picked_safe": js("const f=H['o']; f(%s);" % X),
    "js_safe_table": js("H[req.query.k](%s);" % X, "const H={o:ok};"),
    "py_other_key": py("H['o'](request.args['x'])"),
    "py_fixed_input": py("H[request.args['k']]('fixed')"),
    "py_safe_table": py("H[request.args['k']](request.args['x'])", "H={'o':ok}"),
    "py_rebuilt": py("H[request.args['k']](request.args['x'])", "H={'r':run}\nH={'o':ok}"),
    "alias_none": alias("@/lib/s", "{}"),
    "alias_other": alias("@other/lib/s"),
    "alias_broken": alias("@/lib/s", "{not json"),
}


def found(files):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            path = os.path.join(d, *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        hit = False
        for tool in ["vorwatch-taint"] if "a.py" in files else ["vorwatch-xfile"] + (["vorwatch-jsflow"] if "a.js" in files else []):
            r = subprocess.run([sys.executable, "-B", os.path.join(BIN, tool), os.path.join(d, "a.js") if tool == "vorwatch-jsflow" else d], capture_output=True, text=True, timeout=60)
            if "Traceback" in r.stderr:
                sys.exit(r.stderr)
            hit = hit or any(line.startswith("FIND") and "not shown to come from a request" not in line for line in r.stdout.splitlines())
        return hit


bad = ["missed " + n for n, f in YES.items() if not found(f)] + ["false alarm " + n for n, f in NO.items() if found(f)]
print("\n".join(bad) if bad else "OK dispatch: %d positive, %d negative" % (len(YES), len(NO)))
sys.exit(1 if bad else 0)
