"""vorwatch-jsflow: request input followed through JavaScript and TypeScript.
python tests/test_jsflow.py"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-jsflow")
loader = importlib.machinery.SourceFileLoader("vwjsflow", TOOL)
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwjsflow", loader))
loader.exec_module(jf)

# (rule expected in the default tier or None for silence, code)
CASES = {
    'nested destructuring': ('sqli', "app.get('/a', async (req, res) => {\n  const { query: { id: x = 1 } } = req; db.query('s' + x);\n});\n"),
    'nested destructured parameter': ('sqli', "app.get('/a', ({ query: { id } }, res) => { db.query('s' + id); });\n"),
    'destructuring assignment': ('sqli', "app.get('/a', async (req, res) => {\n  let id; ({ id } = req.query); db.query('s' + id);\n});\n"),
    'typed destructuring': ('sqli', "app.get('/a', async (req, res) => {\n  const { id }: Q = req.query; db.query('s' + id);\n});\n"),
    'then chain': ('ssrf', "app.get('/a', async (req, res) => {\n  Promise.resolve(req.query.u).then(u => u.trim()).then(v => fetch(v));\n});\n"),
    'then after a lookup': (None, "app.get('/a', async (req, res) => {\n  Promise.resolve(req.query.u).then(u => 'fixed').then(v => fetch(v));\n});\n"),
    'then on clean data': (None, "app.get('/a', async (req, res) => {\n  load().then(u => fetch(u));\n});\n"),
    'for each': ('sqli', "app.get('/a', async (req, res) => {\n  req.body.ids.forEach(i => db.query('s' + i));\n});\n"),
    'for of': ('sqli', "app.get('/a', async (req, res) => {\n  for (const i of req.body.ids) { db.query('s' + i); }\n});\n"),
    'for of fixed list': (None, "app.get('/a', async (req, res) => {\n  for (const i of ['a', 'b']) { db.query('s' + i); }\n});\n"),
    'promise all': ('sqli', "app.get('/a', async (req, res) => {\n  const [x, y] = await Promise.all([req.query.a, one()]); db.query('s' + x);\n});\n"),
    'promise all other part': (None, "app.get('/a', async (req, res) => {\n  const [x, y] = await Promise.all([req.query.a, one()]); db.query('s' + y);\n});\n"),
    'server action': ('sqli', "'use server'\nexport async function save(formData) { db.query('s' + formData.get('a')); }\n"),
    'new promise resolve': ('sqli', "app.get('/a', async (req, res) => {\n  const id = await new Promise(resolve => resolve(req.query.id));\n  db.query('s' + id);\n});\n"),
    'new promise block resolve': ('sqli', "app.get('/a', async (req, res) => {\n  const id = await new Promise((resolve) => { resolve(req.query.id); });\n  db.query('s' + id);\n});\n"),
    'new promise then': ('ssrf', "app.get('/a', async (req, res) => {\n  new Promise(resolve => resolve(req.query.u)).then(v => fetch(v));\n});\n"),
    'new promise fixed value': (None, "app.get('/a', async (req, res) => {\n  new Promise(resolve => resolve('fixed')).then(v => fetch(v));\n});\n"),
    'new promise reject only': (None, "app.get('/a', async (req, res) => {\n  const id = await new Promise((resolve, reject) => reject(req.query.id));\n  db.query('s' + id);\n});\n"),
    "koa request body": ("code", "const Koa = require('koa');\napp.use(async (ctx) => {\n  const v = ctx.request.body.x;\n  eval(v);\n});\n"),
    "koa request body as a number": (None, "const Koa = require('koa');\napp.use(async (ctx) => {\n  const v = parseInt(ctx.request.body.x, 10);\n  eval(String(v));\n});\n"),
    "express, through a local function": ("sqli", """
const q = (id) => `select * from t where id=${id}`;
app.get('/a', (req, res) => { const s = q(req.query.id); db.query(s); });
"""),
    "koa redirect": ("redirect", "router.get('/a', async (ctx) => {\n  const to = ctx.query.to;\n  ctx.redirect(to);\n});\n"),
    "nest decorator": ("pathtraver", """
import { Controller, Get, Param, Res } from '@nestjs/common';
import * as fs from 'fs';
@Controller() export class A {
  @Get(':name') read(@Param('name') name: string) { return fs.readFileSync('/d/' + name); }
}
"""),
    "next route handler": ("ssrf", "export async function GET(request) {\n  const u = request.nextUrl.searchParams.get('u');\n  return fetch(u);\n}\n"),
    "lambda event": ("code", "exports.handler = async (event) => {\n  eval(event.body);\n};\n"),
    "address bar to the page": ("xss", "const h = location.hash;\nbox.innerHTML = '<b>' + h + '</b>';\n"),
    "object assign copies input into target": ("pathtraver", "app.get('/a', (req, res) => {\n  const o = {};\n  Object.assign(o, { id: req.query.id });\n  fs.readFileSync('/d/' + o.id);\n});\n"),
    "object assign of a constant stays silent": (None, "app.get('/a', (req, res) => {\n  const o = {};\n  Object.assign(o, { id: 'a.txt' });\n  fs.readFileSync('/d/' + o.id);\n});\n"),
    "number": (None, "app.get('/a', (req, res) => { db.query(`select ${parseInt(req.query.id)}`); });\n"),
    "allowed list": (None, "app.get('/a', (req, res) => {\n  const to = req.query.to;\n  if (!ALLOWED.includes(to)) return;\n  res.redirect(to);\n});\n"),
    "tested name in a ternary": (None, "app.get('/a', (req, res) => {\n  const id = req.query.id;\n  const f = /^[a-z]+$/.test(id) ? '/d/' + id : '';\n  fs.readFileSync(f);\n});\n"),
    "characters removed": (None, "app.get('/a', (req, res) => {\n  const n = String(req.query.n).replace(/[^A-Za-z0-9_-]/g, '_');\n  fs.readFileSync('/d/' + n);\n});\n"),
    "a variable called location": (None, "const location = req.body;\n"),
    "a method called Function": (None, "class A { Function(value) { return value; } }\n"),
    "a wrapper": (None, "const { spawnSync } = require('child_process');\nfunction run(cmd, args) { return spawnSync(cmd, args); }\n"),
    "shell command built from an argument": ("injection", "const { exec } = require('child_process');\nmodule.exports = function (ref) { exec(`git reset ${ref}`); };\n"),
    "promisified exec": ("injection", "const cp = require('child_process');\nconst run = util.promisify(cp.exec);\nexports.tag = (name) => run('git tag ' + name);\n"),
    "command passed through": (None, "const { exec } = require('child_process');\nfunction run(cmd) { exec(cmd); }\n"),
    "socket message": ("code", "ws.on('message', (data) => { eval(data); });\n"),
    "recursive merge is extra tier": (None,"function merge(a, b) {\n  for (const k in b) {\n    if (isObj(b[k])) merge(a[k], b[k]); else a[k] = b[k];\n  }\n}\n"),
    "path walk": ("pollution", "function set(o, path, v) {\n  const p = path.split('.');\n  for (let i = 0; i < p.length - 1; i++) { o = o[p[i]]; }\n  o[p[p.length - 1]] = v;\n}\n"),
    "merge with a key check": (None, "function merge(a, b) {\n  for (const k in b) {\n    if (k === '__proto__') continue;\n    if (isObj(b[k])) merge(a[k], b[k]); else a[k] = b[k];\n  }\n}\n"),
    'jquery selector behind fixed text': (None, "const h = location.hash;\n$('#tab-' + h);\n"),
    'jquery built markup': ('xss', "const h = location.hash;\n$('<a>' + h);\n"),
    'own address again': (None, "window.location.href = window.location.href.replace(/token=[^&]*/g, '');\n"),
    'part of the address': ('redirect', 'window.location = location.hash.substring(1);\n'),
    'resolved path kept inside': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  const p = path.resolve(ROOT, v);\n  if (!p.startsWith(ROOT)) return res.sendStatus(403);\n  fs.readFileSync(p);\n});\n"),
    'check without leaving': ('pathtraver', "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  const p = path.resolve(ROOT, v);\n  if (!p.startsWith(ROOT)) console.log(p);\n  fs.readFileSync(p);\n});\n"),
    'prefix check of a raw value': ('pathtraver', "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  if (!v.startsWith('/d/')) return;\n  fs.readFileSync(v);\n});\n"),
    'relative path kept inside': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  const p = path.join(ROOT, v);\n  const r = path.relative(ROOT, p);\n  if (r.startsWith('..')) return;\n  fs.readFileSync(p);\n});\n"),
    'dot dot refused': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  if (v.includes('..')) return;\n  fs.readFileSync('/d/' + v);\n});\n"),
    'table key': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  if (!Object.hasOwn(PAGES, v)) return;\n  res.redirect(v);\n});\n"),
    'fixed values only': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  if (v !== '/a' && v !== '/b') return;\n  res.redirect(v);\n});\n"),
    'validator': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  if (!isSafeUrl(v)) return;\n  res.redirect(v);\n});\n"),
    'known host': (None, "app.get('/a', (req, res) => {\n  const v = req.query.v;\n  const u = new URL(v);\n  if (!HOSTS.includes(u.hostname)) throw new Error('host');\n  fetch(v);\n});\n"),
    'object made from a class': ('sqli', "class Repo {\n  find(n) { return this.db.query(`select * from t where n='${n}'`); }\n}\nconst svc = new Repo();\napp.get('/a', (req, res) => { svc.find(req.query.n); });\n"),
    'injected by constructor': ('sqli', "class Repo {\n  find(n) { return this.db.query(`select * from t where n='${n}'`); }\n}\nclass C {\n  constructor(private readonly repo: Repo) {}\n  run(req, res) { return this.repo.find(req.query.n); }\n}\n"),
    'through an interface': ('sqli', "class Sql implements Store {\n  find(n) { db.query(`select * from t where n='${n}'`); }\n}\nclass C {\n  private store: Store;\n  run(req, res) { this.store.find(req.query.n); }\n}\n"),
    'method that binds': (None, "class Repo {\n  find(n) { return db.query('select * from t where n=?', [n]); }\n}\nconst r = new Repo();\napp.get('/a', (req, res) => { r.find(req.query.n); });\n"),
    "flat copy": (None, "function copy(a, b) { for (const k in b) a[k] = b[k]; }\n"),
}


class Flows(unittest.TestCase):
    def test_cases(self):
        for name, (want, code) in CASES.items():
            got = {r for r, d, _ in jf.check_file("app/a.ts", code) if not jf.is_extra(r, d)}
            self.assertEqual(got, {want} if want else set(), name)

    def test_recursive_merge_is_extra_tier(self):
        finds = list(jf.check_file("a.js", CASES["recursive merge is extra tier"][1]))
        self.assertEqual([(r, jf.is_extra(r, d)) for r, d, _ in finds], [("pollution", True)])

    def test_parameter_is_extra_tier(self):
        finds = list(jf.check_file("a.js", "function f(x) { eval(x); }\n"))
        self.assertEqual([(r, jf.is_extra(r, d)) for r, d, _ in finds], [("code", True)])
        self.assertIn(jf.EXTRA_MARK, jf.message(finds[0][0], finds[0][1])[0])

    def test_test_and_vendor_files_are_extra_tier(self):
        for path in ("test/a.js", "web/vendor/a.js", "src/a.spec.ts"):
            finds = list(jf.check_file(path, "app.get('/a', (req, res) => { eval(req.query.a); });\n"))
            self.assertEqual([(r, jf.is_extra(r, d)) for r, d, _ in finds], [("code", True)], path)

    def test_injected_service_in_another_file(self):
        with tempfile.TemporaryDirectory() as d:
            svc, ctl = os.path.join(d, "s.service.ts"), os.path.join(d, "c.controller.ts")
            with open(svc, "w") as f:
                f.write("export class Svc {\n  find(n: string) { return this.db.query(`select * from t where n='${n}'`); }\n}\n")
            code = ("import { Svc } from './s.service';\nexport class C {\n  constructor(private svc: Svc) {}\n"
                    "  get(req, res) { return this.svc.find(req.query.n); }\n}\n")
            got = [(r, os.path.basename(w), jf.is_extra(r, x)) for r, x, _, w in jf.check_project(ctl, code)]
        self.assertIn(("sqli", "s.service.ts", False), got)

    def test_space_before_require_bracket(self):
        text = ('const HTTP = require ("http");\nconst fs = require ("fs");\nclass Server {\n  constructor() {\n'
                '    this.server = HTTP.createServer ((Request, Response) => {\n'
                '      fs.readFile ("." + Request.url, (e, d) => Response.end (d));\n    });\n  }\n}\n')
        self.assertEqual([r for r, _, _ in jf.check_file("server.js", text)], ["pathtraver"])
        self.assertEqual(jf.IMPORT.search("const F = require ('fs');").group("path"), "fs")
        self.assertEqual(jf.BOUND.search("const F = require ('fs');").group(2), "fs")

    def test_self_test(self):
        self.assertIsNone(jf.self_test())

    def test_broken_and_hostile_input(self):
        for code in ("eval(", "`${", "req.query.a(((((", "}}}}) => {", "a = " + "(" * 3000, "x = req.query.a + " * 2000, "/* eval", "'"):
            list(jf.check_file("a.js", code))

    def test_minified_is_skipped(self):
        self.assertFalse(jf.worth_reading("a.js", "eval(req.query.a);" * 100))


if __name__ == "__main__":
    unittest.main()
