"""vorwatch-jsflow: common shapes of real programs, each with its harmless twin.
Written from how the platforms and libraries work, not from a benchmark. python tests/test_jsrecall.py"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-jsflow")
loader = importlib.machinery.SourceFileLoader("vwjsrecall", TOOL)
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwjsrecall", loader))
loader.exec_module(jf)

SERVER = "const http = require('http'), url = require('url'), fs = require('fs'), path = require('path');\nhttp.createServer((req, res) => {\n%s\n});\n"
ROUTE = "app.get('/a', async (req, res) => {\n%s\n});\n"

# name: (rule, reported code, harmless twin)
PAIRS = {
    "path taken from a parsed address": ("pathtraver",
        SERVER % "  const p = url.parse(req.url).pathname;\n  fs.readFile(path.join(__dirname, p), (e, d) => res.end(d));",
        SERVER % "  const p = url.parse(req.url).pathname;\n  fs.readFile(path.join(__dirname, path.basename(p)), (e, d) => res.end(d));"),
    "path from parsed JSON": ("pathtraver",
        ROUTE % "  const o = JSON.parse(req.body.options);\n  fs.unlinkSync('/data/' + o.name);",
        ROUTE % "  const o = JSON.parse(req.body.options);\n  fs.unlinkSync('/data/' + path.parse(o.name).name);"),
    "served inside a folder check": ("pathtraver",
        SERVER % "  const f = path.join(ROOT, url.parse(req.url).pathname);\n  if (f.startsWith(OTHER)) log(f);\n  fs.createReadStream(url.parse(req.url).pathname).pipe(res);",
        SERVER % "  const f = path.join(ROOT, url.parse(req.url).pathname);\n  if (f.startsWith(ROOT)) {\n    fs.createReadStream(f).pipe(res);\n  }"),
    "leading dots taken off": ("pathtraver",
        SERVER % "  const f = path.normalize(url.parse(req.url).pathname).replace(/\\.html$/, '');\n  fs.readFileSync(ROOT + f);",
        SERVER % "  const f = path.normalize(url.parse(req.url).pathname).replace(/^(\\.\\.[\\/\\\\])+/, '');\n  fs.readFileSync(path.join(ROOT, f));"),
    "rooted before it is joined": ("pathtraver",
        ROUTE % "  const f = path.join(ROOT, path.join('sub', req.query.f));\n  fs.readFileSync(f);",
        ROUTE % "  const f = path.join(ROOT, path.join('/', req.query.f));\n  fs.readFileSync(f);"),
    "file library": ("pathtraver",
        "const fse = require('fs-extra');\n" + ROUTE % "  await fse.remove('/data/' + req.params.name);",
        "const fse = require('fs-extra');\n" + ROUTE % "  await fse.remove('/data/' + parseInt(req.params.name, 10));"),
    "file function by name": ("pathtraver",
        "import { rename } from 'node:fs/promises';\n" + ROUTE % "  await rename('/tmp/a', '/data/' + req.body.name);",
        "import { rename } from './store';\n" + ROUTE % "  await rename('/tmp/a', '/data/' + req.body.name);"),
    "name of an upload": ("pathtraver",
        ROUTE % "  fs.writeFileSync('/up/' + req.file.originalname, data);",
        ROUTE % "  fs.renameSync(req.file.path, '/up/' + req.file.filename);"),
    "address read in a helper": ("xss",
        "function param(name) {\n  const m = new RegExp(name + '=([^&]*)').exec(location.search);\n  return m ? decodeURIComponent(m[1]) : '';\n}\nbox.innerHTML = param('title');\n",
        "function param(name) {\n  const m = new RegExp(name + '=([^&]*)').exec(location.search);\n  return m ? decodeURIComponent(m[1]) : '';\n}\nbox.textContent = param('title');\n"),
    "address collected in a callback": ("xss",
        "function vars() {\n  const all = {};\n  location.href.replace(/[?&]+([^=&]+)=([^&]*)/gi, function (m, key, value) { all[key] = value; });\n  return all;\n}\n$('#box').html(vars()['q']);\n",
        "function vars() {\n  const all = {};\n  LIST.forEach(function (key) { all[key] = 1; });\n  return all;\n}\n$('#box').html(vars()['q']);\n"),
    "request handed to a helper": ("sqli",
        "function idOf(r) { return r.query.id; }\n" + ROUTE % "  db.query('select * from t where id=' + idOf(req));",
        "function idOf(r) { return parseInt(r.query.id, 10); }\n" + ROUTE % "  db.query('select * from t where id=' + idOf(req));"),
    "page sent after a status": ("xss",
        ROUTE % "  res.status(404).send('<p>No page ' + req.query.p + '</p>');",
        ROUTE % "  res.status(404).json({ error: '<p>No page ' + req.query.p + '</p>' });"),
    "page sent after a type": ("xss",
        ROUTE % "  res.status(200).type('html').send('<p>' + req.query.p + '</p>');",
        ROUTE % "  res.status(200).type('text/plain').send('<p>' + req.query.p + '</p>');"),
    "koa page": ("xss",
        "const Koa = require('koa');\napp.use(async (ctx) => {\n  ctx.body = '<p>' + ctx.query.q + '</p>';\n});\n",
        "const Koa = require('koa');\napp.use(async (ctx) => {\n  ctx.body = { q: ctx.query.q };\n});\n"),
    "web standard page": ("xss",
        "export async function GET(request) {\n  const { searchParams } = new URL(request.url);\n  const html = '<h1>' + searchParams.get('t') + '</h1>';\n  return new Response(html, { headers: { 'Content-Type': 'text/html' } });\n}\n",
        "export async function GET(request) {\n  const { searchParams } = new URL(request.url);\n  const html = '<h1>' + searchParams.get('t') + '</h1>';\n  return new Response(html, { headers: { 'Content-Type': 'text/plain' } });\n}\n"),
    "hono page": ("xss",
        "import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/a', (c) => c.html('<p>' + c.req.query('q') + '</p>'));\n",
        "import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/a', (c) => c.text('<p>' + c.req.query('q') + '</p>'));\n"),
    "page moved with assign": ("redirect",
        "const next = new URLSearchParams(location.search).get('next');\nlocation.assign(next);\n",
        "const next = new URLSearchParams(location.search).get('next');\nlocation.assign('/login?next=' + next);\n"),
    "page moved with replace": ("redirect",
        "const next = new URLSearchParams(window.location.search).get('next');\nwindow.location.replace(next);\n",
        "window.location.replace(window.location.pathname);\n"),
    "own address kept in a name": ("redirect",
        "const u = window.location.href;\nwindow.location.replace(u.split('next=')[1]);\n",
        "const u = window.location.href;\nwindow.location.replace(u.replace(/#.*/, '#'));\nwindow.location.replace(u);\n"),
    "path of this site": ("redirect",
        "const to = new URLSearchParams(location.search).get('to');\nif (to[0] === '/') {\n  window.location = to;\n}\n",
        "const to = new URLSearchParams(location.search).get('to');\nif (to[0] === '/' && to[1] !== '/') {\n  window.location = to;\n}\n"),
    "path of this site, refused early": ("redirect",
        ROUTE % "  const to = req.query.to;\n  if (!to.startsWith('/')) return;\n  res.redirect(to);",
        ROUTE % "  const to = req.query.to;\n  if (!to.startsWith('/') || to.startsWith('//')) return;\n  res.redirect(to);"),
    "check that ended": ("redirect",
        "const to = new URLSearchParams(location.search).get('to');\nif (to[0] === '/' && to[1] !== '/') { log(to); }\nwindow.location = to;\n",
        "const to = new URLSearchParams(location.search).get('to');\nif (to[0] === '/' && to[1] !== '/') { window.location = to; }\n"),
    "request by its type": ("sqli",
        "import { Request, Response } from 'express';\nexport const show = async (r: Request, w: Response) => {\n  await db.query('select * from t where id=' + r.params.id);\n};\n",
        "import { Item } from './item';\nexport const show = async (r: Item, w: Other) => {\n  await db.query('select * from t where id=' + r.params.id);\n};\n"),
    "handler with its own names": ("sqli",
        "app.get('/a/:id', (q, s) => {\n  db.query('select * from t where id=' + q.params.id);\n});\n",
        "axios.get('/a/1', (q, s) => {\n  db.query('select * from t where id=' + q.params.id);\n});\n"),
    "shell switched on": ("injection",
        "const { spawn } = require('child_process');\n" + ROUTE % "  spawn('convert', [req.query.f], { shell: true });",
        "const { spawn } = require('child_process');\n" + ROUTE % "  spawn('convert', [req.query.f], { shell: false });"),
    "query on another handle": ("sqli",
        ROUTE % "  const rows = await store.all(`select * from t where name = '${req.query.n}'`);",
        ROUTE % "  const rows = await store.all('select * from t where name = ?', [req.query.n]);"),
    "raw part of a query": ("sqli",
        ROUTE % "  await knex('t').whereRaw('name = ' + req.query.n);",
        ROUTE % "  await knex('t').whereRaw('name = ?', [req.query.n]);"),
    "raw text in an orm": ("sqli",
        ROUTE % "  await User.findAll({ order: sequelize.literal(req.query.sort) });",
        ROUTE % "  await User.findAll({ where: { name: req.query.sort } });"),
    "http client under its own name": ("ssrf",
        "const agent = require('superagent');\n" + ROUTE % "  const r = await agent.get(req.query.u);",
        "const agent = require('superagent');\n" + ROUTE % "  const r = await agent.get('https://api.example.com/' + req.query.u);"),
    "http client called directly": ("ssrf",
        "import load from 'node-fetch';\n" + ROUTE % "  const r = await load(req.body.url);",
        "import load from 'lodash.get';\n" + ROUTE % "  const r = await load(req.body.url);"),
    "client side route": ("redirect",
        "import { useRoute } from 'vue-router';\nconst route = useRoute();\nwindow.location.href = route.query.next;\n",
        "import { useRoute } from 'vue-router';\nconst route = useRoute();\nrouter.push(route.query.next);\n"),
}

# text a page already shows, put back in as markup: extra tier only
DOM = {
    "attribute": ("$('#a').html('<b>' + $(this).attr('data-name') + '</b>');\n", "$('#a').text($(this).attr('data-name'));\n"),
    "field": ("box.innerHTML = '<b>' + document.getElementById('n').value + '</b>';\n", "box.textContent = document.getElementById('n').value;\n"),
    "variable": ("const n = $(e.target).data('name');\nbootbox.confirm({ message: 'Delete <b>' + n + '</b>?' });\n",
                 "const n = $(e.target).data('name');\nbootbox.confirm({ message: 'Delete <b>' + escapeHtml(n) + '</b>?' });\n"),
}

VUE = "<template>\n  <p>it's {{ a }}</p>\n</template>\n<script>\nexport default {\n  mounted() {\n    const q = new URLSearchParams(location.search).get('next');\n    %s\n  }\n}\n</script>\n<style>\n.a { color: red }\n</style>\n"


def found(code, path="a.ts"):
    return [(r, d.endswith("?"), n) for r, d, n in jf.check_file(path, code)]


class Shapes(unittest.TestCase):
    def test_reported_and_quiet(self):
        for name, (rule, bad, good) in PAIRS.items():
            with self.subTest(name + ", reported"):
                self.assertIn((rule, False), [x[:2] for x in found(bad)])
            with self.subTest(name + ", quiet"):
                self.assertEqual([x for x in found(good) if not x[1]], [])

    def test_page_text_is_extra_tier(self):
        for name, (bad, good) in DOM.items():
            with self.subTest(name + ", extra"):
                self.assertEqual({x[:2] for x in found(bad)}, {("xss", True)})
            with self.subTest(name + ", quiet"):
                self.assertEqual(found(good), [])

    def test_vue_and_svelte_scripts(self):
        for ext in (".vue", ".svelte"):
            self.assertEqual(found(VUE % "window.location = q;", "a" + ext), [("redirect", False, 8)])
            self.assertEqual(found(VUE % "this.next = q;", "a" + ext), [])

    def test_vue_in_a_whole_scan(self):
        """the file goes through the scanner, not only through the follower"""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "app"))
            for name, line in (("bad.vue", "window.location = q;"), ("good.vue", "this.next = q;")):
                with open(os.path.join(d, "app", name), "w", encoding="utf-8") as f:
                    f.write(VUE % line)
            out = os.path.join(d, "out")
            subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(TOOL), "vorwatch-ci"), os.path.join(d, "app"), "--out", out,
                            "--fail-on", "NONE"], capture_output=True, timeout=120, env=dict(os.environ, HOME=d))
            with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
                rows = json.load(f)["runs"][0]["results"]
            places = [r["locations"][0]["physicalLocation"] for r in rows]
            self.assertEqual([(p["artifactLocation"]["uri"], p["region"]["startLine"]) for p in places], [("bad.vue", 8)])


if __name__ == "__main__":
    unittest.main()
