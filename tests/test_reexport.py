#!/usr/bin/env python3
"""Cross-file following through re-exports: barrel files (JavaScript) and bare aliases (Python)."""
import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
HEAD = "const express=require('express');\nconst app=express();\n"
ESM = "import cp from 'child_process';\nexport function run(c){ cp.exec('ls '+c); }\n"
CJS = "const cp=require('child_process');\nfunction run(c){ cp.exec('ls '+c); }\nmodule.exports={run};\n"
SAFE = "export function run(c){ return c; }\n"
PY = "import os\ndef run(c):\n    os.system('ls '+c)\ndef ok(c):\n    return c\n"


def js(imp, call="run(req.query.x)"):
    return HEAD + imp + "\napp.get('/a',(req,res)=>{ %s; });\n" % call


def py(imp, call="go"):
    return ("from flask import Flask,request\n" + imp + "\napp=Flask(__name__)\n@app.route('/a')\ndef a():\n    "
            + call + "(request.args['x'])\n")


def esm(barrel, imp="import { run } from './i';", call="run(req.query.x)", sink=ESM):
    return {"s.js": sink, "i.js": barrel, "a.js": js(imp, call)}


def cjs(barrel, imp="const {run}=require('./i');", call="run(req.query.x)"):
    return {"s.js": CJS, "i.js": barrel, "a.js": js(imp, call)}


YES = {
    "esm_named": esm("export { run } from './s';\n"),
    "esm_renamed": esm("export { run as go } from './s';\n", "import { go } from './i';", "go(req.query.x)"),
    "esm_star": esm("export * from './s';\n"),
    "esm_two_step": esm("import { run } from './s';\nexport { run };\n"),
    "cjs_whole": cjs("module.exports=require('./s');\n", "const lib=require('./i');", "lib.run(req.query.x)"),
    "cjs_member": cjs("exports.run=require('./s').run;\n"),
    "cjs_shorthand": cjs("const {run}=require('./s');\nmodule.exports={run};\n"),
    "cjs_spread": cjs("const s=require('./s');\nmodule.exports={...s};\n"),
    "cjs_spread_require": cjs("module.exports={...require('./s')};\n"),
    "py_alias": {"s.py": PY + "go = run\n", "a.py": py("from s import go")},
    "py_alias_import": {"s.py": PY, "i.py": "from s import run\ngo = run\n", "a.py": py("from i import go")},
}
NO = {
    "esm_other_name": dict(esm("export { ok as run } from './s';\n", sink=ESM + "export function ok(c){ return c; }\n")),
    "esm_own_wins": {"s.js": ESM, "i.js": "export * from './s';\n" + SAFE, "a.js": js("import { run } from './i';")},
    "esm_named_beats_star": {"s.js": ESM, "t.js": SAFE, "i.js": "export * from './s';\nexport { run } from './t';\n",
                             "a.js": js("import { run } from './i';")},
    "esm_commented": esm("/*\nexport * from './s';\n*/\n// export * from './s';\n"),
    "esm_cycle": {"i.js": "export * from './j';\n", "j.js": "export * from './i';\n", "a.js": js("import { run } from './i';")},
    "esm_constant": esm("export * from './s';\n", call="run('fixed')"),
    "cjs_nested_name": cjs("module.exports={other:require('./s')};\n"),
    "py_rebound": {"s.py": PY + "go = run\ngo = ok\n", "a.py": py("from s import go")},
    "py_alias_safe": {"s.py": PY + "go = ok\n", "a.py": py("from s import go")},
}


def found(files):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        tool = "vorwatch-taint" if "a.py" in files else "vorwatch-xfile"
        r = subprocess.run([sys.executable, "-B", os.path.join(BIN, tool), d], capture_output=True, text=True, timeout=60)
        return any(line.startswith("FIND") for line in r.stdout.splitlines())


bad = ["missed " + n for n, f in YES.items() if not found(f)] + ["false alarm " + n for n, f in NO.items() if found(f)]
print("\n".join(bad) if bad else "OK reexport: %d positive, %d negative" % (len(YES), len(NO)))
sys.exit(1 if bad else 0)
