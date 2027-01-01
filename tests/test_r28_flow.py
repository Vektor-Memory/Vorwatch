"""Request-to-sink recall cases, written for this tool (not independent evidence). python3 -I test_r28_flow.py
Each case is one made-up file: the first must report the rule, the second must not."""
import importlib.machinery, importlib.util, os, sys, tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


taint, jsflow, javaflow = load("vorwatch-taint"), load("vorwatch-jsflow"), load("vorwatch-javaflow")


def view(body, imports=""):
    return ("from flask import request\nimport os, shutil\n" + imports + "@app.route('/x')\ndef v():\n"
            + "".join("    " + line + "\n" for line in body.split("\n")))


def redirecting(target):
    return ("from fastapi import FastAPI\nfrom fastapi.responses import RedirectResponse\napp = FastAPI()\n"
            "@app.get('/r')\ndef r(u: str):\n    return RedirectResponse(url=%s)\n" % target)


def route(body):
    return "const express = require('express');\nconst app = express();\napp.post('/a', (req, res) => {\n" + body + "\n});\n"


def spring(body, kind="@RestController", ret="String"):
    return ("import org.springframework.web.bind.annotation.*;\n%s\npublic class A {\n @GetMapping(\"/x\")\n"
            " public %s f(@RequestParam String p) {\n  %s\n }\n}\n" % (kind, ret, body))


PANDAS = "import pandas as pd\n"
PY = [
    ("match capture", "injection", view("match request.args['n']:\n    case x:\n        os.system(x)"),
     view("match request.args['n']:\n    case 'a' | 'b' as x:\n        os.system(x)")),
    ("match mapping", "injection", view("match request.json:\n    case {'c': c}:\n        os.system(c)"),
     view("match request.json:\n    case {'c': c}:\n        os.system('ls')")),
    ("dict spread", "injection", view("d = {**request.args}\nos.system(d['c'])"), view("d = {**request.args, 'c': 'ls'}\nos.system(d['c'])")),
    ("pandas", "sqli", view("pd.read_sql('select ' + request.args['n'], con)", PANDAS),
     view("pd.read_sql('select ?', con, params=[request.args['n']])", PANDAS)),
    ("asyncpg", "sqli", view("conn.fetch('select ' + request.args['n'])", "import asyncpg\n"),
     view("conn.fetch('select $1', request.args['n'])", "import asyncpg\n")),
    ("file copy", "pathtraver", view("shutil.copy('/d/' + request.args['f'], '/srv/x')"),
     view("shutil.copy('/d/' + os.path.basename(request.args['f']), '/srv/x')")),
    ("execv shell", "injection", view("os.execv('/bin/sh', ['sh', '-c', request.args['c']])"),
     view("os.execv('/bin/ping', ['ping', request.args['c']])")),
    ("redirect by keyword", "redirect", redirecting("u"), redirecting("'/x?u=' + u")),
]
JS = [
    ("setHeader location", "redirect", route("res.setHeader('Location', req.query.u);"), route("res.setHeader('Location', '/a/' + req.query.u);")),
    ("res.set location", "redirect", route("res.set('Location', req.query.u);"), route("res.set('X-Id', req.query.u);")),
    ("res.location", "redirect", route("res.location(req.query.u);"), route("res.location('/x?q=' + req.query.u);")),
    ("writeHead", "redirect", route("res.writeHead(302, {Location: req.query.u});"), route("res.writeHead(200, {'X-Id': req.query.u});")),
    ("body chunks", "injection", "const {exec} = require('child_process');\n" + route("req.on('data', d => exec(d));"),
     "const {exec} = require('child_process');\n" + route("child.stdout.on('data', d => exec(d));")),
]
JAVA = [
    ("page returned", "xss", spring('return "<h1>" + p + "</h1>";'), spring('return "hi " + p;')),
    ("view name is not a page", "xss", spring('return "<h1>" + p;'), spring('return "<h1>" + p;', "@Controller")),
    ("redirect: view", "redirect", spring('return "redirect:" + p;', "@Controller"), spring('return "redirect:/u/" + p;', "@Controller")),
    ("RedirectView", "redirect", spring("return new RedirectView(p);", ret="Object"), spring('return new RedirectView("/u");', ret="Object")),
]


def found(lang, code):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, {"py": "app.py", "js": "app.js", "java": "A.java"}[lang])
        with open(path, "w", encoding="utf-8") as f:
            f.write(code)
        if lang == "py":
            return {x[2] for x in taint.scan(tmp, None, 60, direct=True)[0]}
        if lang == "js":
            return {x[0] for x in jsflow.check_project(path, code) if not x[1].endswith("?")}
        return {x[0] for x in javaflow.scan_file(path, tmp) or ()}


failed, total = [], 0
for lang, cases in (("py", PY), ("js", JS), ("java", JAVA)):
    for name, rule, bad, good in cases:
        total += 1
        if rule not in found(lang, bad):
            failed.append("%s %s: missed" % (lang, name))
        if rule in found(lang, good):
            failed.append("%s %s: false alarm" % (lang, name))
print("\n".join(failed))
print("%d cases, %d failures" % (total, len(failed)))
sys.exit(1 if failed else 0)
