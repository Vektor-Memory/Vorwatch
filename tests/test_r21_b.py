#!/usr/bin/env python3
"""round 21 (part b): silent passes and a crash of vorwatch-ci --fail-on HIGH, each with its safe twin. Synthetic, offline.
Template text from a request compiled by EJS, Pug, Handlebars, Nunjucks, lodash (JS), Velocity, FreeMarker (Java),
Twig, Blade, Smarty (PHP), Mako, Django (Python). Java: Spring FileSystemResource, WebClient .uri(), OkHttp
Request.Builder().url(), SnakeYAML new Yaml().load(). JS: js-yaml with DEFAULT_FULL_SCHEMA, TypeORM query builder
.where(`...${x}`). Python: BASE = Path(...) at the top and BASE / name in a helper (same file and another file).
Crash: one .py file whose name is not UTF-8 stopped the cross-file pass (exit 3 on safe code)."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def env_for(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env["HOME"] = home
    return env


def run_gate(src, d, tag):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                           "--out", os.path.join(d, "o" + tag)], env=env_for(d), capture_output=True, text=True,
                          errors="replace", timeout=300).returncode


def gate(files):
    """{name: exit code} of vorwatch-ci --fail-on HIGH, one folder per file"""
    out = {}
    with tempfile.TemporaryDirectory() as d:
        for i, (name, text) in enumerate(files.items()):
            src = os.path.join(d, "s" + str(i))
            os.mkdir(src)
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
            out[name] = run_gate(src, d, str(i))
    return out


def gate_tree(files, raw_names=()):
    """exit code of vorwatch-ci on one folder: files is {relative path: text}; raw_names is [(name as bytes, text)]"""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.makedirs(src)
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(src, rel)), exist_ok=True)
            with open(os.path.join(src, rel), "w") as f:
                f.write(text)
        for name, text in raw_names:
            with open(os.path.join(os.fsencode(src), name), "w") as f:
                f.write(text)
        return run_gate(src, d, "")


BAD = {
    'ejs.js': "const express = require('express');\nconst ejs = require('ejs');\nconst app = express();\napp.get('/render', (req, res) => {\n  res.send(ejs.render(req.query.tpl));\n});\n",
    'pug.js': "const express = require('express');\nconst pug = require('pug');\nconst app = express();\napp.get('/p', (req, res) => {\n  const fn = pug.compile(req.query.t);\n  res.send(fn({}));\n});\n",
    'hbs.ts': "import express from 'express';\nimport Handlebars from 'handlebars';\nconst app = express();\napp.post('/mail', express.json(), (req, res) => {\n  const tpl = Handlebars.compile(req.body.template);\n  res.send(tpl({ user: 'x' }));\n});\n",
    'nunjucks.js': "const express = require('express');\nconst nunjucks = require('nunjucks');\nconst app = express();\napp.get('/n', (req, res) => {\n  res.send(nunjucks.renderString('Hi ' + req.query.name, {}));\n});\n",
    'lodash.js': "const express = require('express');\nconst _ = require('lodash');\nconst app = express();\napp.get('/l', (req, res) => {\n  const compiled = _.template(req.query.msg);\n  res.send(compiled({ a: 1 }));\n});\n",
    'hbs_named.ts': "import { compile } from 'handlebars';\nimport { Request, Response } from 'express';\nexport function preview(req: Request, res: Response) {\n  const source = req.body.source;\n  const fn = compile(source);\n  res.send(fn({}));\n}\n",
    'nunj_env.js': "const nunjucks = require('nunjucks');\nconst env = new nunjucks.Environment();\nmodule.exports = (req, res) => {\n  res.send(env.renderString(req.query.t, {}));\n};\n",
    'J13Velocity.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport org.apache.velocity.app.Velocity;\nimport org.apache.velocity.VelocityContext;\nimport java.io.StringWriter;\n\n@RestController\npublic class J13Velocity {\n    @PostMapping("/tpl")\n    public String tpl(@RequestBody String template) {\n        StringWriter w = new StringWriter();\n        Velocity.evaluate(new VelocityContext(), w, "t", template);\n        return w.toString();\n    }\n}\n',
    'J14Freemarker.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport freemarker.template.*;\nimport java.io.*;\n\n@RestController\npublic class J14Freemarker {\n    private final Configuration cfg = new Configuration(Configuration.VERSION_2_3_31);\n    @PostMapping("/fm")\n    public String fm(@RequestParam String src) throws Exception {\n        Template t = new Template("x", new StringReader(src), cfg);\n        StringWriter w = new StringWriter();\n        t.process(new java.util.HashMap<>(), w);\n        return w.toString();\n    }\n}\n',
    'J16VelocityEngine.java': 'package demo;\nimport javax.servlet.http.*;\nimport org.apache.velocity.app.VelocityEngine;\nimport org.apache.velocity.VelocityContext;\nimport java.io.*;\n\npublic class J16VelocityEngine extends HttpServlet {\n    private final VelocityEngine velocityEngine = new VelocityEngine();\n    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {\n        String body = req.getParameter("body");\n        velocityEngine.evaluate(new VelocityContext(), resp.getWriter(), "mail", body);\n    }\n}\n',
    'twig.php': "<?php\nrequire 'vendor/autoload.php';\n$twig = new \\Twig\\Environment(new \\Twig\\Loader\\ArrayLoader([]));\n$tpl = $twig->createTemplate($_GET['t']);\necho $tpl->render([]);\n",
    'blade.php': "<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Blade;\nclass PreviewController extends Controller {\n    public function show(Request $request) {\n        $body = $request->input('body');\n        return Blade::render($body, ['user' => 'x']);\n    }\n}\n",
    'smarty.php': "<?php\n$smarty = new Smarty();\n$t = $_POST['tpl'];\necho $smarty->fetch('string:' . $t);\n",
    'mako.py': 'from mako.template import Template\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/m")\ndef m():\n    return Template(request.args["t"]).render()\n',
    'django_tpl.py': 'from django.template import Template, Context\nfrom django.http import HttpResponse\n\ndef page(request):\n    t = Template(request.POST.get("body", ""))\n    return HttpResponse(t.render(Context({})))\n',
    'K01Resource.java': 'package demo;\nimport org.springframework.core.io.*;\nimport org.springframework.http.ResponseEntity;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class K01Resource {\n    @GetMapping("/download")\n    public ResponseEntity<Resource> download(@RequestParam String file) {\n        Resource r = new FileSystemResource("/srv/files/" + file);\n        return ResponseEntity.ok(r);\n    }\n}\n',
    'K02WebClient.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.web.reactive.function.client.WebClient;\nimport reactor.core.publisher.Mono;\n\n@RestController\npublic class K02WebClient {\n    private final WebClient client = WebClient.create();\n    @GetMapping("/fetch")\n    public Mono<String> fetch(@RequestParam String url) {\n        return client.get().uri(url).retrieve().bodyToMono(String.class);\n    }\n}\n',
    'K14OkHttp.java': 'package demo;\nimport okhttp3.*;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class K14OkHttp {\n    private final OkHttpClient http = new OkHttpClient();\n    @GetMapping("/img")\n    public byte[] img(@RequestParam String src) throws Exception {\n        Request r = new Request.Builder().url(src).build();\n        try (Response resp = http.newCall(r).execute()) { return resp.body().bytes(); }\n    }\n}\n',
    'K08Snake.java': 'package demo;\nimport org.yaml.snakeyaml.Yaml;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class K08Snake {\n    @PostMapping("/yaml")\n    public String y(@RequestBody String body) {\n        Object o = new Yaml().load(body);\n        return String.valueOf(o);\n    }\n}\n',
    'K13SnakeVar.java': 'package demo;\nimport org.yaml.snakeyaml.Yaml;\nimport javax.servlet.http.*;\nimport java.io.*;\n\npublic class K13SnakeVar extends HttpServlet {\n    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {\n        Yaml y = new Yaml();\n        Object cfg = y.load(req.getInputStream());\n        resp.getWriter().print(cfg == null ? "none" : "ok");\n    }\n}\n',
    'yaml_full.js': "const express = require('express');\nconst yaml = require('js-yaml');\nconst app = express();\napp.post('/c', express.text(), (req, res) => {\n  const cfg = yaml.load(req.body, { schema: yaml.DEFAULT_FULL_SCHEMA });\n  res.json(cfg);\n});\n",
    'qb.ts': "import { Controller, Get, Query } from '@nestjs/common';\nimport { DataSource } from 'typeorm';\n@Controller('p')\nexport class PController {\n  constructor(private ds: DataSource) {}\n  @Get()\n  list(@Query('name') name: string) {\n    return this.ds.getRepository('Product').createQueryBuilder('p').where(`p.name = '${name}'`).getMany();\n  }\n}\n",
    'pathlib_helper.py': 'from pathlib import Path\nfrom fastapi import FastAPI\napp = FastAPI()\nBASE = Path("/srv/docs")\n\ndef read_doc(name: str) -> str:\n    return (BASE / name).read_text()\n\n@app.get("/docs/{name:path}")\nasync def doc(name: str):\n    return {"text": read_doc(name)}\n',
    'joinpath_helper.py': 'from pathlib import Path\nfrom fastapi import FastAPI\napp = FastAPI()\nBASE = Path("/srv/docs")\n\ndef read_doc(name: str) -> str:\n    return BASE.joinpath(name).read_text()\n\n@app.get("/docs/{name:path}")\nasync def doc(name: str):\n    return {"text": read_doc(name)}\n',
}
SAFE = {
    'ejs.js': "const express = require('express');\nconst ejs = require('ejs');\nconst app = express();\napp.get('/render', (req, res) => {\n  res.send(ejs.render('<p><%= name %></p>', { name: req.query.tpl }));\n});\n",
    'pug.js': "const express = require('express');\nconst pug = require('pug');\nconst app = express();\nconst fn = pug.compile('p= name');\napp.get('/p', (req, res) => {\n  res.send(fn({ name: req.query.t }));\n});\n",
    'hbs.ts': "import express from 'express';\nimport Handlebars from 'handlebars';\nconst app = express();\nconst tpl = Handlebars.compile('Hello {{user}}');\napp.post('/mail', express.json(), (req, res) => {\n  res.send(tpl({ user: req.body.template }));\n});\n",
    'ejs_file.js': "const express = require('express');\nconst ejs = require('ejs');\nconst fs = require('fs');\nconst app = express();\nconst page = fs.readFileSync(__dirname + '/views/page.ejs', 'utf8');\napp.get('/p', (req, res) => {\n  res.send(ejs.render(page, { name: req.query.name }));\n});\napp.get('/q', (req, res) => {\n  ejs.renderFile(__dirname + '/views/q.ejs', { q: req.query.q }, (err, html) => res.send(html));\n});\n",
    'nunj.js': "const nunjucks = require('nunjucks');\nconst env = new nunjucks.Environment();\nmodule.exports = (req, res) => {\n  res.send(env.renderString('Hello {{ name }}', { name: req.query.t }));\n};\n",
    'S13Velocity.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport org.apache.velocity.app.Velocity;\nimport org.apache.velocity.VelocityContext;\nimport java.io.StringWriter;\n\n@RestController\npublic class S13Velocity {\n    private static final String PAGE = "Hello $name";\n    @PostMapping("/tpl")\n    public String tpl(@RequestBody String name) {\n        VelocityContext ctx = new VelocityContext();\n        ctx.put("name", name);\n        StringWriter w = new StringWriter();\n        Velocity.evaluate(ctx, w, "t", PAGE);\n        return w.toString();\n    }\n}\n',
    'S14Freemarker.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport freemarker.template.*;\nimport java.io.*;\nimport java.util.*;\n\n@RestController\npublic class S14Freemarker {\n    private final Configuration cfg = new Configuration(Configuration.VERSION_2_3_31);\n    @PostMapping("/fm")\n    public String fm(@RequestParam String src) throws Exception {\n        Template t = new Template("x", new StringReader("Hi ${name}"), cfg);\n        Map<String, Object> model = new HashMap<>();\n        model.put("name", src);\n        StringWriter w = new StringWriter();\n        t.process(model, w);\n        cfg.getTemplate("page.ftl").process(model, w);\n        return w.toString();\n    }\n}\n',
    'twig.php': "<?php\nrequire 'vendor/autoload.php';\n$twig = new \\Twig\\Environment(new \\Twig\\Loader\\ArrayLoader([]));\n$tpl = $twig->createTemplate('Hello {{ name }}');\necho $tpl->render(['name' => $_GET['t']]);\necho $twig->createTemplate('Hi {{ n }}')->render(['n' => $_GET['n']]);\necho \\Illuminate\\Support\\Facades\\Blade::render('Hello {{ $name }}', ['name' => $_GET['n']]);\n",
    'smarty.php': "<?php\n$smarty = new Smarty();\n$smarty->assign('tpl', $_POST['tpl']);\necho $smarty->fetch('string:Hello {$tpl|escape}');\n$smarty->display('page.tpl');\n",
    'mako.py': 'from mako.template import Template\nfrom django.template import Template as DT, Context\nfrom flask import Flask, request\napp = Flask(__name__)\nPAGE = Template("Hello ${name}")\n\n@app.route("/m")\ndef m():\n    return PAGE.render(name=request.args["t"]) + DT("Hi {{ n }}").render(Context({"n": request.args["n"]}))\n',
    'S01Resource.java': 'package demo;\nimport org.springframework.core.io.*;\nimport org.springframework.http.ResponseEntity;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class S01Resource {\n    @GetMapping("/download")\n    public ResponseEntity<Resource> download(@RequestParam String file) {\n        String safe = file.trim();\n        Resource r = new FileSystemResource("/srv/files/report.pdf");\n        return ResponseEntity.ok().header("X-Name", safe.length() > 3 ? "a" : "b").body(r);\n    }\n}\n',
    'S02WebClient.java': 'package demo;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.web.reactive.function.client.WebClient;\nimport reactor.core.publisher.Mono;\n\n@RestController\npublic class S02WebClient {\n    private final WebClient client = WebClient.builder().baseUrl("https://api.example.com").build();\n    @GetMapping("/user/{id}")\n    public Mono<String> fetch(@PathVariable String id) {\n        return client.get().uri("/users/{id}", id).retrieve().bodyToMono(String.class);\n    }\n}\n',
    'S14OkHttp.java': 'package demo;\nimport okhttp3.*;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class S14OkHttp {\n    private final OkHttpClient http = new OkHttpClient();\n    @GetMapping("/img")\n    public byte[] img(@RequestParam String src) throws Exception {\n        Request r = new Request.Builder().url("https://cdn.example.com/img/" + src).build();\n        try (Response resp = http.newCall(r).execute()) { return resp.body().bytes(); }\n    }\n}\n',
    'S08Snake.java': 'package demo;\nimport org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.LoaderOptions;\nimport org.yaml.snakeyaml.constructor.SafeConstructor;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class S08Snake {\n    @PostMapping("/yaml")\n    public String y(@RequestBody String body) {\n        Yaml parser = new Yaml(new SafeConstructor(new LoaderOptions()));\n        Object o = parser.load(body);\n        return String.valueOf(o) + cache.load(body);\n    }\n    private final java.util.Map<String, String> m = new java.util.HashMap<>();\n    private final Loader cache = new Loader();\n    static class Loader { String load(String k) { return k; } }\n}\n',
    'yaml.js': "const express = require('express');\nconst yaml = require('js-yaml');\nconst app = express();\napp.post('/c', express.text(), (req, res) => {\n  const cfg = yaml.load(req.body);\n  const local = yaml.load(require('fs').readFileSync('cfg.yml', 'utf8'), { schema: yaml.DEFAULT_FULL_SCHEMA });\n  res.json([cfg, local]);\n});\n",
    'qb.ts': "import { Controller, Get, Query } from '@nestjs/common';\nimport { DataSource } from 'typeorm';\n@Controller('p')\nexport class PController {\n  constructor(private ds: DataSource) {}\n  @Get()\n  list(@Query('name') name: string, @Query('sort') sort: string) {\n    const col = sort === 'price' ? 'p.price' : 'p.name';\n    return this.ds.getRepository('Product').createQueryBuilder('p')\n      .where('p.name = :name', { name })\n      .andWhere('p.active = true')\n      .orderBy(col, 'ASC')\n      .getMany();\n  }\n}\n",
    'pathlib_checked.py': 'from pathlib import Path\nfrom fastapi import FastAPI, HTTPException\napp = FastAPI()\nBASE = Path("/srv/docs")\n\ndef read_doc(name: str) -> str:\n    p = (BASE / name).resolve()\n    if not p.is_relative_to(BASE):\n        raise HTTPException(404)\n    return p.read_text()\n\ndef read_fixed(name: str) -> str:\n    return (BASE / "index.md").read_text() + name\n\n@app.get("/docs/{name:path}")\nasync def doc(name: str):\n    return {"text": read_doc(name) + read_fixed(name)}\n',
}
XBAD = {
    'app/__init__.py': '',
    'app/services/__init__.py': '',
    'app/routes.py': 'from fastapi import APIRouter\nfrom app.services.files import read_doc\nrouter = APIRouter()\n\n@router.get("/docs/{name:path}")\nasync def doc(name: str):\n    return {"text": read_doc(name)}\n',
    'app/services/files.py': 'from pathlib import Path\nBASE = Path("/srv/docs")\n\ndef read_doc(name: str) -> str:\n    return (BASE / name).read_text()\n',
}
XSAFE = {
    'app/__init__.py': '',
    'app/services/__init__.py': '',
    'app/routes.py': 'from fastapi import APIRouter\nfrom app.services.files import read_doc\nrouter = APIRouter()\n\n@router.get("/docs/{name:path}")\nasync def doc(name: str):\n    return {"text": read_doc(name)}\n',
    'app/services/files.py': 'from pathlib import Path\nBASE = Path("/srv/docs")\nALLOWED = {"a.md", "b.md"}\n\ndef read_doc(name: str) -> str:\n    if name not in ALLOWED:\n        return ""\n    return (BASE / name).read_text()\n',
}
ROUTE_PY = 'from flask import Flask, request\napp = Flask(__name__)\n@app.route("/x")\ndef x():\n    return request.args.get("a", "")\n'
BAD_PY = 'from flask import Flask, request\nimport os\napp = Flask(__name__)\n@app.route("/x")\ndef x():\n    os.system("ls " + request.args["a"])\n    return ""\n'


class Gate(unittest.TestCase):
    def test_bad_fail(self):
        got = gate(BAD)
        self.assertEqual({k: v for k, v in got.items() if v != 1}, {})

    def test_safe_pass(self):
        got = gate(SAFE)
        self.assertEqual({k: v for k, v in got.items() if v != 0}, {})

    def test_helper_in_other_file(self):
        self.assertEqual(gate_tree(XBAD), 1)
        self.assertEqual(gate_tree(XSAFE), 0)

    @unittest.skipIf(sys.platform in ("darwin", "win32"), "the file system refuses names that are not UTF-8")
    def test_name_not_utf8(self):
        self.assertEqual(gate_tree({}, [(b"n\xffame.py", ROUTE_PY)]), 0)
        self.assertEqual(gate_tree({}, [(b"n\xffame.py", BAD_PY)]), 1)


if __name__ == "__main__":
    unittest.main()
