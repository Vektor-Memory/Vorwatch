"""Round 29 request-to-sink recall cases, written for this tool (not independent evidence). python3 -I test_r29_flow.py
Each pair is made-up: the first file must report the rule, the second must not."""
import importlib.machinery, importlib.util, os, sys, tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


taint, jsflow, javaflow = load("vorwatch-taint"), load("vorwatch-jsflow"), load("vorwatch-javaflow")

# ---- python
def fl(body, imp=""):
    return "from flask import request\n" + imp + "@app.route('/x')\ndef v():\n" + "".join("    %s\n" % l for l in body.split("\n"))
def fa(body, imp="", sig="q: str", dec="get('/x')"):
    return "from fastapi import FastAPI, Request\n" + imp + "app = FastAPI()\n@app.%s\nasync def v(%s):\n" % (dec, sig) + "".join("    %s\n" % l for l in body.split("\n"))
H = "import httpx\n"; AH = "import aiohttp\n"
PY = [
 ("httpx async with", "ssrf", fa("async with httpx.AsyncClient() as c:\n    await c.get(q)", H), fa("async with httpx.AsyncClient() as c:\n    await c.get('https://h.invalid/a', params={'q': q})", H)),
 ("aiohttp session", "ssrf", fa("async with aiohttp.ClientSession() as s:\n    async with s.get(q) as r:\n        return await r.text()", AH), fa("async with aiohttp.ClientSession() as s:\n    async with s.get('https://h.invalid/' + q) as r:\n        return await r.text()", AH)),
 ("httpx build_request", "ssrf", fa("c = httpx.Client()\nr = c.build_request('GET', q)\nc.send(r)", H), fa("c = httpx.Client()\nr = c.build_request('GET', 'https://h.invalid/', params={'q': q})\nc.send(r)", H)),
 ("urllib3 pool", "ssrf", fl("http = urllib3.PoolManager()\nhttp.request('GET', request.args['u'])", "import urllib3\n"), fl("http = urllib3.PoolManager()\nhttp.request('GET', 'https://h.invalid/', fields={'u': request.args['u']})", "import urllib3\n")),
 ("urlopen Request obj", "ssrf", fl("r = urllib.request.Request(request.args['u'])\nurllib.request.urlopen(r)", "import urllib.request\n"), fl("r = urllib.request.Request('https://h.invalid/', data=request.args['u'])\nurllib.request.urlopen(r)", "import urllib.request\n")),
 ("anyio open_file", "pathtraver", fa("async with await anyio.open_file('/d/' + q) as f:\n    return await f.read()", "import anyio\n"), fa("async with await anyio.open_file('/d/' + os.path.basename(q)) as f:\n    return await f.read()", "import anyio, os\n")),
 ("anyio Path", "pathtraver", fa("p = anyio.Path('/d') / q\nreturn await p.read_text()", "import anyio\n"), fa("p = anyio.Path('/d') / 'a.txt'\nawait p.write_text(q)", "import anyio\n")),
 ("aiofiles.os.remove", "pathtraver", fa("await aiofiles.os.remove('/d/' + q)", "import aiofiles.os\n"), fa("await aiofiles.os.remove('/d/' + str(int(q)))", "import aiofiles.os\n")),
 ("sa text()", "sqli", fa("s.execute(text('select * from t where n=' + q))", "from sqlalchemy import text\n"), fa("s.execute(text('select * from t where n=:n'), {'n': q})", "from sqlalchemy import text\n")),
 ("sqlmodel exec text", "sqli", fa("session.exec(text(f\"select * from t where n='{q}'\"))", "from sqlmodel import text\n"), fa("session.exec(select(T).where(T.n == q))", "from sqlmodel import select\n")),
 ("exec_driver_sql", "sqli", fa("conn.exec_driver_sql('select ' + q)", "import sqlalchemy\n"), fa("conn.exec_driver_sql('select ?', (q,))", "import sqlalchemy\n")),
 ("django extra", "sqli", fl("T.objects.extra(where=['n = ' + request.args['n']])", ""), fl("T.objects.extra(where=['n = %s'], params=[request.args['n']])")),
 ("django RawSQL", "sqli", fl("T.objects.annotate(v=RawSQL('select ' + request.args['n'], []))", "from django.db.models.expressions import RawSQL\n"), fl("T.objects.annotate(v=RawSQL('select %s', [request.args['n']]))", "from django.db.models.expressions import RawSQL\n")),
 ("tortoise execute_query", "sqli", fa("await conn.execute_query('select ' + q)", "from tortoise import Tortoise\n"), fa("await conn.execute_query('select ?', [q])", "from tortoise import Tortoise\n")),
 ("databases fetch_all", "sqli", fa("await database.fetch_all(query='select ' + q)", "import databases\n"), fa("await database.fetch_all(query='select :q', values={'q': q})", "import databases\n")),
 ("databases fetch_one pos", "sqli", fa("await database.fetch_one('select ' + q)", "import databases\n"), fa("await database.fetch_one('select :q', {'q': q})", "import databases\n")),
 ("asyncpg kw", "sqli", fa("await conn.fetch(query='select ' + q)", "import asyncpg\n"), fa("await conn.fetch(query='select 1')", "import asyncpg\n")),
 ("execute kw", "sqli", fl("cur.execute(query='select ' + request.args['n'])", "import psycopg\n"), fl("cur.execute(query='select %s', params=[request.args['n']])", "import psycopg\n")),
 ("pandas read_sql_query kw", "sqli", fl("pd.read_sql_query(con=c, sql='select ' + request.args['n'])", "import pandas as pd\n"), fl("pd.read_sql_query(con=c, sql='select 1')", "import pandas as pd\n")),
 ("peewee SQL", "sqli", fl("T.select().where(SQL('n = ' + request.args['n']))", "from peewee import SQL\n"), fl("T.select().where(SQL('n = ?', [request.args['n']]))", "from peewee import SQL\n")),
 ("create_subprocess_exec sh", "injection", fa("await asyncio.create_subprocess_exec('sh', '-c', q)", "import asyncio\n"), fa("await asyncio.create_subprocess_exec('ping', q)", "import asyncio\n")),
 ("paramiko", "injection", fl("ssh = paramiko.SSHClient()\nssh.exec_command('ls ' + request.args['d'])", "import paramiko\n"), fl("ssh = paramiko.SSHClient()\nssh.exec_command('ls ' + shlex.quote(request.args['d']))", "import paramiko, shlex\n")),
 ("import_module", "injection", fl("importlib.import_module(request.args['m'])", "import importlib\n"), fl("importlib.import_module('plugins.csv')", "import importlib\n")),
 ("to_thread", "injection", fa("await asyncio.to_thread(os.system, q)", "import asyncio, os\n"), fa("await asyncio.to_thread(os.getenv, q)", "import asyncio, os\n")),
 ("run_in_executor", "injection", fa("loop = asyncio.get_running_loop()\nawait loop.run_in_executor(None, os.system, q)", "import asyncio, os\n"), fa("loop = asyncio.get_running_loop()\nawait loop.run_in_executor(None, print, q)", "import asyncio, os\n")),
 ("run_in_threadpool", "injection", fa("await run_in_threadpool(os.system, q)", "from starlette.concurrency import run_in_threadpool\nimport os\n"), fa("await run_in_threadpool(os.getenv, q)", "from starlette.concurrency import run_in_threadpool\nimport os\n")),
 ("background task", "injection", fa("bg.add_task(os.system, q)", "from fastapi import BackgroundTasks\nimport os\n", "q: str, bg: BackgroundTasks"), fa("bg.add_task(print, q)", "from fastapi import BackgroundTasks\nimport os\n", "q: str, bg: BackgroundTasks")),
 ("functools partial", "injection", fl("f = functools.partial(os.system, request.args['c'])\nf()", "import functools, os\n"), fl("f = functools.partial(print, request.args['c'])\nf()", "import functools, os\n")),
 ("starlette path_params", "pathtraver", "from starlette.responses import FileResponse\nasync def v(request):\n    return FileResponse('/d/' + request.path_params['f'])\n", "from starlette.responses import FileResponse\nasync def v(request):\n    return FileResponse('/d/logo.png')\n"),
 ("litestar param", "injection", "from litestar import get\nimport os\n@get('/x')\nasync def v(q: str) -> None:\n    os.system(q)\n", "from litestar import get\nimport os\n@get('/x')\nasync def v(q: int) -> None:\n    os.system(f'ping {q}')\n"),
 ("sanic file", "pathtraver", "from sanic import response\n@app.get('/x')\nasync def v(request):\n    return await response.file('/d/' + request.args.get('f'))\n", "from sanic import response\n@app.get('/x')\nasync def v(request):\n    return await response.file('/d/a')\n"),
 ("bottle static_file root", "pathtraver", "from bottle import request, static_file, route\n@route('/x')\ndef v():\n    return static_file('a', root='/d/' + request.query.f)\n", "from bottle import request, static_file, route\n@route('/x')\ndef v():\n    return static_file(request.query.f, root='/d')\n"),
 ("tornado", "injection", "import tornado.web, os\nclass H(tornado.web.RequestHandler):\n    def get(self):\n        os.system(self.get_query_argument('c'))\n", "import tornado.web, os\nclass H(tornado.web.RequestHandler):\n    def get(self):\n        os.system('ls')\n"),
 ("aiohttp web FileResponse", "pathtraver", "from aiohttp import web\nasync def v(request):\n    return web.FileResponse('/d/' + request.match_info['f'])\n", "from aiohttp import web\nasync def v(request):\n    return web.FileResponse('/d/a')\n"),
 ("zipfile open", "pathtraver", fl("zipfile.ZipFile('/d/' + request.args['f'])", "import zipfile\n"), fl("zipfile.ZipFile('/d/a.zip')", "import zipfile\n")),
 ("jinja from_string", "ssti", fl("env = jinja2.Environment()\nenv.from_string(request.args['t']).render()", "import jinja2\n"), fl("env = jinja2.Environment()\nenv.from_string('{{ a }}').render(a=request.args['t'])", "import jinja2\n")),
 ("mako", "ssti", fl("Template(request.args['t']).render()", "from mako.template import Template\n"), fl("Template('x ${a}').render(a=request.args['t'])", "from mako.template import Template\n")),
 ("HTMLResponse", "xss", fa("return HTMLResponse('<p>' + q)", "from fastapi.responses import HTMLResponse\n"), fa("return HTMLResponse('<p>' + html.escape(q))", "from fastapi.responses import HTMLResponse\nimport html\n")),
 ("RedirectResponse header", "redirect", fa("return Response(status_code=302, headers={'Location': q})", "from fastapi import Response\n"), fa("return Response(headers={'X-Id': q})", "from fastapi import Response\n")),
 ("yaml unsafe_load", "deserialization", fa("yaml.unsafe_load(b)", "import yaml\n", "b: str"), fa("yaml.safe_load(b)", "import yaml\n", "b: str")),
 ("body bytes", "deserialization", fa("pickle.loads(await request.body())", "import pickle\n", "request: Request", "post('/x')"), fa("json.loads(await request.body())", "import json\n", "request: Request", "post('/x')")),
 ("UploadFile name", "pathtraver", fa("open('/d/' + f.filename, 'wb')", "from fastapi import UploadFile\n", "f: UploadFile", "post('/x')"), fa("open('/d/' + uuid.uuid4().hex, 'wb')", "from fastapi import UploadFile\nimport uuid\n", "f: UploadFile", "post('/x')")),
 ("lxml", "xxe", fl("p = etree.XMLParser(resolve_entities=True)\netree.fromstring(request.data, p)", "from lxml import etree\n"), fl("p = etree.XMLParser(resolve_entities=False)\netree.fromstring(request.data, p)", "from lxml import etree\n")),
]
# ---- js
E = "const express = require('express');\nconst app = express();\n"
def ex(body, imp=""): return E + imp + "app.post('/a', async (req, res) => {\n" + body + "\n});\n"
def koa(body, imp=""): return "const Router = require('@koa/router');\nconst router = new Router();\n" + imp + "router.get('/a', async (ctx) => {\n" + body + "\n});\n"
def fy(body, imp=""): return "const fastify = require('fastify')();\n" + imp + "fastify.get('/a', async (request, reply) => {\n" + body + "\n});\n"
def hono(body, imp=""): return "import { Hono } from 'hono';\n" + imp + "const app = new Hono();\napp.get('/a', async (c) => {\n" + body + "\n});\n"
def hapi(body, imp=""): return "const Hapi = require('@hapi/hapi');\nconst server = Hapi.server();\n" + imp + "server.route({ method: 'GET', path: '/a', handler: async (request, h) => {\n" + body + "\n} });\n"
def nx(body, imp=""): return imp + "export async function GET(request) {\n" + body + "\n}\n"
CP = "const { exec, spawn } = require('child_process');\n"
FSP = "import { readFile, unlink } from 'node:fs/promises';\n"
JS = [
 ("koa redirect", "redirect", koa("ctx.redirect(ctx.query.u);"), koa("ctx.redirect('/a?u=' + ctx.query.u);")),
 ("koa destructure exec", "injection", koa("const { c } = ctx.request.body;\nexec(c);", CP), koa("const { c } = ctx.request.body;\nspawn('ping', [c]);", CP)),
 ("fastify sql", "sqli", fy("await db.query('select ' + request.query.n);"), fy("await db.query('select $1', [request.query.n]);")),
 ("fastify redirect", "redirect", fy("reply.redirect(request.query.u);"), fy("reply.redirect('/x/' + request.query.u);")),
 ("hono exec", "injection", hono("exec(c.req.query('c'));", "import { exec } from 'child_process';\n"), hono("exec('ls');", "import { exec } from 'child_process';\n")),
 ("hono json body ssrf", "ssrf", hono("const { u } = await c.req.json();\nawait fetch(u);"), hono("const { u } = await c.req.json();\nawait fetch('https://h.invalid/?q=' + encodeURIComponent(u));")),
 ("hono redirect", "redirect", hono("return c.redirect(c.req.query('u'));"), hono("return c.redirect('/a');")),
 ("hapi payload", "sqli", hapi("await db.query(`select ${request.payload.n}`);"), hapi("await db.query('select ?', [request.payload.n]);")),
 ("hapi redirect", "redirect", hapi("return h.redirect(request.query.u);"), hapi("return h.redirect('/home');")),
 ("next searchParams", "ssrf", nx("const u = request.nextUrl.searchParams.get('u');\nreturn fetch(u);"), nx("const u = request.nextUrl.searchParams.get('u');\nreturn fetch('https://h.invalid/a');")),
 ("next new URL", "pathtraver", nx("const { searchParams } = new URL(request.url);\nconst f = searchParams.get('f');\nreturn new Response(await readFile('/d/' + f));", FSP), nx("const { searchParams } = new URL(request.url);\nconst f = path.basename(searchParams.get('f'));\nreturn new Response(await readFile('/d/' + f));", FSP + "import path from 'path';\n")),
 ("fs/promises unlink", "pathtraver", ex("await unlink('/d/' + req.body.f);", FSP), ex("await unlink('/d/' + path.basename(req.body.f));", FSP + "import path from 'path';\n")),
 ("fsp readdir", "pathtraver", ex("await fs.promises.readdir('/d/' + req.query.f);", "const fs = require('fs');\n"), ex("await fs.promises.readdir('/d/');", "const fs = require('fs');\n")),
 ("fs rm", "pathtraver", ex("await fs.rm('/d/' + req.query.f, {recursive: true});", "const fs = require('fs/promises');\n"), ex("await fs.rm('/d/x', {recursive: true});", "const fs = require('fs/promises');\n")),
 ("fs copyFile", "pathtraver", ex("fs.copyFileSync('/d/' + req.query.f, '/tmp/x');", "const fs = require('fs');\n"), ex("fs.copyFileSync('/d/a', '/tmp/x');", "const fs = require('fs');\n")),
 ("fs-extra", "pathtraver", ex("await fse.readJson('/d/' + req.query.f);", "const fse = require('fs-extra');\n"), ex("await fse.readJson('/d/a.json');", "const fse = require('fs-extra');\n")),
 ("got", "ssrf", ex("await got.post(req.body.url);", "const got = require('got');\n"), ex("await got.post('https://h.invalid', {json: req.body});", "const got = require('got');\n")),
 ("axios object", "ssrf", ex("await axios({ method: 'get', url: req.query.u });", "const axios = require('axios');\n"), ex("await axios({ method: 'post', url: '/a', data: req.body });", "const axios = require('axios');\n")),
 ("axios.request", "ssrf", ex("await axios.request({ url: req.query.u });", "const axios = require('axios');\n"), ex("await axios.request({ url: 'https://h.invalid', params: req.query });", "const axios = require('axios');\n")),
 ("axios instance", "ssrf", ex("await api.get(req.query.u);", "const axios = require('axios');\nconst api = axios.create();\n"), ex("await api.get('/users/' + encodeURIComponent(req.query.u));", "const axios = require('axios');\nconst api = axios.create({baseURL: 'https://h.invalid'});\n")),
 ("undici request", "ssrf", ex("await request(req.query.u);", "const { request } = require('undici');\n"), ex("await request('https://h.invalid/a');", "const { request } = require('undici');\n")),
 ("node-fetch alias", "ssrf", ex("await nf(req.query.u);", "const nf = require('node-fetch');\n"), ex("await nf('https://h.invalid/a');", "const nf = require('node-fetch');\n")),
 ("prisma unsafe", "sqli", ex("await prisma.$queryRawUnsafe(`select ${req.query.n}`);"), ex("await prisma.$queryRaw`select ${req.query.n}`;")),
 ("prisma raw", "sqli", ex("await prisma.$executeRawUnsafe('delete ' + req.query.n);"), ex("await prisma.$executeRawUnsafe('delete $1', req.query.n);")),
 ("knex raw", "sqli", ex("await knex.raw('select ' + req.query.n);"), ex("await knex.raw('select ?', [req.query.n]);")),
 ("knex whereRaw", "sqli", ex("await knex('t').whereRaw(`n = '${req.query.n}'`);"), ex("await knex('t').whereRaw('n = ?', [req.query.n]);")),
 ("sequelize literal", "sqli", ex("await U.findAll({ order: sequelize.literal(req.query.o) });"), ex("await U.findAll({ order: sequelize.literal('id') });")),
 ("typeorm where", "sqli", ex("await repo.createQueryBuilder('u').where(`u.n = '${req.query.n}'`).getMany();"), ex("await repo.createQueryBuilder('u').where('u.n = :n', {n: req.query.n}).getMany();")),
 ("typeorm orderBy", "sqli", ex("await repo.createQueryBuilder('u').andWhere('u.n = ' + req.query.n).getMany();"), ex("await repo.createQueryBuilder('u').andWhere({n: req.query.n}).getMany();")),
 ("drizzle sql.raw", "sqli", ex("await db.execute(sql.raw(`select ${req.query.n}`));", "import { sql } from 'drizzle-orm';\n"), ex("await db.execute(sql`select ${req.query.n}`);", "import { sql } from 'drizzle-orm';\n")),
 ("better-sqlite3 prepare", "sqli", ex("db.prepare('select * from t where n=' + req.query.n).get();"), ex("db.prepare('select ?').get(req.query.n);")),
 ("pg query object", "sqli", ex("await pool.query({ text: 'select ' + req.query.n });"), ex("await pool.query({ text: 'select $1', values: [req.query.n] });")),
 ("execa shell", "injection", ex("await execa.command(req.query.c, {shell: true});", "const execa = require('execa');\n"), ex("await execa('ping', [req.query.c]);", "const execa = require('execa');\n")),
 ("execaCommand", "injection", ex("await execaCommand(req.query.c);", "import { execaCommand } from 'execa';\n"), ex("await execaCommand('ls');", "import { execaCommand } from 'execa';\n")),
 ("spawn shell", "injection", ex("spawn('ping ' + req.query.h, { shell: true });", CP), ex("spawn('ping', [req.query.h]);", CP)),
 ("promisify exec", "injection", ex("await run('ping ' + req.query.h);", CP + "const util = require('util');\nconst run = util.promisify(exec);\n"), ex("await run('ping', [req.query.h]);", "const util = require('util');\nconst run = util.promisify(require('child_process').execFile);\n")),
 ("vm", "injection", ex("vm.runInNewContext(req.body.code);", "const vm = require('vm');\n"), ex("vm.runInNewContext('1+1', req.body);", "const vm = require('vm');\n")),
 ("new Function", "injection", ex("const f = new Function('a', req.body.code);"), ex("const f = new Function('a', 'return a');")),
 ("ejs render", "ssti", ex("res.send(ejs.render(req.body.t, {}));", "const ejs = require('ejs');\n"), ex("res.send(ejs.render('<%= a %>', {a: req.body.t}));", "const ejs = require('ejs');\n")),
 ("handlebars compile", "ssti", ex("const t = Handlebars.compile(req.body.t);", "const Handlebars = require('handlebars');\n"), ex("const t = Handlebars.compile('{{a}}'); res.json(t(req.body));", "const Handlebars = require('handlebars');\n")),
 ("$where", "nosqli", ex("await U.find({ $where: `this.n == '${req.query.n}'` });"), ex("await U.find({ n: String(req.query.n) });")),
 ("koa body xss", "xss", koa("ctx.body = '<h1>' + ctx.query.n + '</h1>';"), koa("ctx.body = { n: ctx.query.n };")),
 ("fastify html", "xss", fy("reply.type('text/html').send('<h1>' + request.query.n);"), fy("reply.send({ n: request.query.n });")),
 ("hono html", "xss", hono("return c.html('<h1>' + c.req.query('n'));"), hono("return c.text('<h1>' + c.req.query('n'));")),
 ("next response html", "xss", nx("const n = request.nextUrl.searchParams.get('n');\nreturn new Response('<h1>' + n, { headers: { 'Content-Type': 'text/html' } });"), nx("const n = request.nextUrl.searchParams.get('n');\nreturn Response.json({ n });")),
 ("next redirect", "redirect", nx("return NextResponse.redirect(request.nextUrl.searchParams.get('to'));", "import { NextResponse } from 'next/server';\n"), nx("return NextResponse.redirect(new URL('/a', request.url));", "import { NextResponse } from 'next/server';\n")),
]
TSN = "import { Controller, Get, Query, Param, Body, Redirect } from '@nestjs/common';\n%s@Controller()\nexport class C {\n  @Get('/a')\n  async f(%s) {\n    %s\n  }\n}\n"
def nest(body, sig="@Query('q') q: string", imp=""): return TSN % (imp, sig, body)
TS = [
 ("nest sql", "sqli", nest("return this.ds.query('select * from t where n=' + q);"), nest("return this.ds.query('select $1', [q]);")),
 ("nest exec", "injection", nest("exec(dto.cmd);", "@Body() dto: any", "import { exec } from 'child_process';\n"), nest("exec('ls');", "@Body() dto: any", "import { exec } from 'child_process';\n")),
 ("nest path", "pathtraver", nest("return readFileSync('/d/' + name);", "@Param('name') name: string", "import { readFileSync } from 'fs';\n"), nest("return readFileSync('/d/' + id);", "@Param('id', ParseIntPipe) id: number", "import { readFileSync } from 'fs';\n")),
 ("nest http", "ssrf", nest("return this.httpService.get(q);"), nest("return this.httpService.get('https://h.invalid/a', { params: { q } });")),
]
# ---- java
def sp(body, sig="@RequestParam String p", fields="", imp="", kind="@RestController", ret="Object"):
    return ("import org.springframework.web.bind.annotation.*;\n%s%s\npublic class A {\n %s\n @GetMapping(\"/x\")\n public %s f(%s) throws Exception {\n  %s\n  return null;\n }\n}\n" % (imp, kind, fields, ret, sig, body))
def rs(body, sig='@QueryParam("p") String p', fields="", imp=""):
    return ("import jakarta.ws.rs.*;\n%s@Path(\"/a\")\npublic class A {\n %s\n @GET\n public Object f(%s) throws Exception {\n  %s\n  return null;\n }\n}\n" % (imp, fields, sig, body))
def sv(body, imp=""):
    return ("import javax.servlet.http.*;\n%spublic class A extends HttpServlet {\n protected void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {\n  String p = req.getParameter(\"p\");\n  %s\n }\n}\n" % (imp, body))
J = "JdbcTemplate jdbc; "
JAVA = [
 ("jdbcTemplate queryForList", "sqli", sp('jdbc.queryForList("select " + p);', fields=J), sp('jdbc.queryForList("select ?", p);', fields=J)),
 ("namedParameterJdbc", "sqli", sp('db.query("select " + p, Map.of(), mapper);', fields="NamedParameterJdbcTemplate db;"), sp('db.query("select :p", Map.of("p", p), mapper);', fields="NamedParameterJdbcTemplate db;")),
 ("jpa native", "sqli", sp('em.createNativeQuery("select " + p).getResultList();', fields="EntityManager em;"), sp('em.createNativeQuery("select ?1").setParameter(1, p);', fields="EntityManager em;")),
 ("hibernate createQuery", "sqli", sp('session.createQuery("from U where n=\'" + p + "\'").list();', fields="Session session;"), sp('session.createQuery("from U where n=:n").setParameter("n", p).list();', fields="Session session;")),
 ("jooq fetch", "sqli", sp('dsl.fetch("select " + p);', fields="DSLContext dsl;", imp="import org.jooq.*;\n"), sp('dsl.fetch("select ?", p);', fields="DSLContext dsl;", imp="import org.jooq.*;\n")),
 ("jooq condition", "sqli", sp('dsl.selectFrom(T).where(DSL.condition("n = \'" + p + "\'")).fetch();', fields="DSLContext dsl;", imp="import org.jooq.impl.DSL;\n"), sp('dsl.selectFrom(T).where(DSL.condition("n = ?", p)).fetch();', fields="DSLContext dsl;", imp="import org.jooq.impl.DSL;\n")),
 ("r2dbc client sql", "sqli", sp('client.sql("select " + p).fetch().all();', fields="DatabaseClient client;"), sp('client.sql("select :p").bind("p", p).fetch().all();', fields="DatabaseClient client;")),
 ("vertx sql", "sqli", sp('pool.query("select " + p).execute();', fields="Pool pool;"), sp('pool.preparedQuery("select $1").execute(Tuple.of(p));', fields="Pool pool;")),
 ("jdbi createQuery", "sqli", sp('handle.createQuery("select " + p).mapToMap().list();', fields="Handle handle;"), sp('handle.createQuery("select :p").bind("p", p).mapToMap().list();', fields="Handle handle;")),
 ("restTemplate exchange", "ssrf", sp('rt.exchange(p, HttpMethod.GET, null, String.class);', fields="RestTemplate rt;"), sp('rt.exchange("https://h.invalid/{p}", HttpMethod.GET, null, String.class, p);', fields="RestTemplate rt;")),
 ("webclient uri", "ssrf", sp('web.get().uri(p).retrieve();', fields="WebClient web;"), sp('web.get().uri("https://h.invalid/{p}", p).retrieve();', fields="WebClient web;")),
 ("webclient create", "ssrf", sp('WebClient.create(p).get().retrieve();'), sp('WebClient.create("https://h.invalid").get().retrieve();')),
 ("httpclient builder", "ssrf", sp('HttpRequest r = HttpRequest.newBuilder(URI.create(p)).build();\n  HttpClient.newHttpClient().sendAsync(r, BodyHandlers.ofString());', imp="import java.net.http.*;\n"), sp('HttpRequest r = HttpRequest.newBuilder(URI.create("https://h.invalid")).header("x", p).build();\n  HttpClient.newHttpClient().send(r, BodyHandlers.ofString());', imp="import java.net.http.*;\n")),
 ("okhttp", "ssrf", sp('Request r = new Request.Builder().url(p).build();\n  client.newCall(r).execute();', imp="import okhttp3.*;\n"), sp('Request r = new Request.Builder().url("https://h.invalid").header("x", p).build();\n  client.newCall(r).execute();', imp="import okhttp3.*;\n")),
 ("apache HttpGet", "ssrf", sp('client.execute(new HttpGet(p));'), sp('client.execute(new HttpGet("https://h.invalid"));')),
 ("files newInputStream", "pathtraver", sp('Files.newInputStream(Paths.get("/d", p));'), sp('Files.newInputStream(Paths.get("/d", FilenameUtils.getName(p)));')),
 ("Path.of resolve", "pathtraver", sp('Files.readString(Path.of("/d").resolve(p));'), sp('Files.readString(Path.of("/d").resolve("a"));')),
 ("async channel", "pathtraver", sp('AsynchronousFileChannel.open(Paths.get("/d/" + p));'), sp('AsynchronousFileChannel.open(Paths.get("/d/a"));')),
 ("FileSystemResource", "pathtraver", sp('return new FileSystemResource("/d/" + p);'), sp('return new FileSystemResource("/d/a");')),
 ("commons FileUtils", "pathtraver", sp('FileUtils.readFileToString(new File("/d", p), "UTF-8");'), sp('FileUtils.writeStringToFile(new File("/d/a"), p, "UTF-8");')),
 ("PrintWriter path", "pathtraver", sp('new PrintWriter("/d/" + p);'), sp('new PrintWriter(out).println(p);', fields="OutputStream out;")),
 ("jaxrs sql", "sqli", rs('st.executeQuery("select " + p);', fields="Statement st;", imp="import java.sql.*;\n"), rs('st.executeQuery("select 1");', fields="Statement st;", imp="import java.sql.*;\n")),
 ("jaxrs redirect", "redirect", rs('return Response.seeOther(URI.create(p)).build();'), rs('return Response.seeOther(URI.create("/a")).build();')),
 ("jaxrs temporaryRedirect", "redirect", rs('return Response.temporaryRedirect(new URI(p)).build();'), rs('return Response.temporaryRedirect(new URI("/a/" + p)).build();')),
 ("spring location", "redirect", sp('return ResponseEntity.status(302).location(URI.create(p)).build();'), sp('return ResponseEntity.status(302).location(URI.create("/a/" + p)).build();')),
 ("spring header Location", "redirect", sp('return ResponseEntity.status(302).header("Location", p).build();'), sp('return ResponseEntity.status(302).header("X-Id", p).build();')),
 ("HttpHeaders setLocation", "redirect", sp('HttpHeaders h = new HttpHeaders();\n  h.setLocation(URI.create(p));\n  return new ResponseEntity<>(h, HttpStatus.FOUND);'), sp('HttpHeaders h = new HttpHeaders();\n  h.set("X-Id", p);')),
 ("servlet setHeader Location", "redirect", sv('res.setHeader("Location", p);'), sv('res.setHeader("X-Id", "a");')),
 ("completablefuture", "injection", sp('CompletableFuture.supplyAsync(() -> p).thenAccept(c -> run(c));', fields='void run(String c) { try { Runtime.getRuntime().exec(c); } catch (Exception e) {} }'), sp('CompletableFuture.supplyAsync(() -> "ls").thenAccept(c -> run(c));', fields='void run(String c) { try { Runtime.getRuntime().exec(c); } catch (Exception e) {} }')),
 ("mono map", "ssrf", sp('Mono.just(p).flatMap(u -> web.get().uri(u).retrieve().bodyToMono(String.class));', fields="WebClient web;"), sp('Mono.just(p).flatMap(u -> web.get().uri("https://h.invalid").retrieve().bodyToMono(String.class));', fields="WebClient web;")),
 ("optional map", "sqli", sp('Optional.ofNullable(p).map(s -> "select " + s).ifPresent(q -> jdbc.execute(q));', fields=J), sp('Optional.ofNullable(p).map(s -> "select 1").ifPresent(q -> jdbc.execute(q));', fields=J)),
 ("spel", "injection", sp('new SpelExpressionParser().parseExpression(p).getValue();'), sp('new SpelExpressionParser().parseExpression("1+1").getValue(p);')),
 ("ProcessBuilder command()", "injection", sp('ProcessBuilder pb = new ProcessBuilder();\n  pb.command("sh", "-c", p);\n  pb.start();'), sp('ProcessBuilder pb = new ProcessBuilder();\n  pb.command("ping", p);\n  pb.start();')),
 ("javalin", "sqli", 'import io.javalin.Javalin;\npublic class A {\n static void m(Javalin app, java.sql.Statement st) {\n  app.get("/x", ctx -> {\n   st.executeQuery("select " + ctx.queryParam("p"));\n  });\n }\n}\n', 'import io.javalin.Javalin;\npublic class A {\n static void m(Javalin app, java.sql.Statement st) {\n  app.get("/x", ctx -> {\n   st.executeQuery("select 1");\n  });\n }\n}\n'),
 ("spark", "injection", 'import static spark.Spark.*;\npublic class A {\n static void m() {\n  get("/x", (request, response) -> Runtime.getRuntime().exec(request.queryParams("c")));\n }\n}\n', 'import static spark.Spark.*;\npublic class A {\n static void m() {\n  get("/x", (request, response) -> Runtime.getRuntime().exec("ls"));\n }\n}\n'),
 ("vertx web", "pathtraver", 'import io.vertx.ext.web.RoutingContext;\npublic class A {\n void h(RoutingContext ctx) {\n  ctx.vertx().fileSystem().readFile("/d/" + ctx.request().getParam("f"));\n }\n}\n', 'import io.vertx.ext.web.RoutingContext;\npublic class A {\n void h(RoutingContext ctx) {\n  ctx.vertx().fileSystem().readFile("/d/a");\n }\n}\n'),
 ("micronaut", "sqli", 'import io.micronaut.http.annotation.*;\n@Controller("/a")\npublic class A {\n java.sql.Statement st;\n @Get("/x")\n String f(@QueryValue String p) throws Exception {\n  st.executeQuery("select " + p);\n  return null;\n }\n}\n', 'import io.micronaut.http.annotation.*;\n@Controller("/a")\npublic class A {\n java.sql.Statement st;\n @Get("/x")\n String f(@QueryValue int p) throws Exception {\n  st.executeQuery("select " + p);\n  return null;\n }\n}\n'),
 ("requestheader map", "sqli", sp('jdbc.execute("select " + h.get("x"));', sig="@RequestHeader Map<String,String> h", fields=J), sp('jdbc.update("update t set a=?", h.get("x"));', sig="@RequestHeader Map<String,String> h", fields=J)),
 ("webflux serverrequest", "sqli", 'import org.springframework.web.reactive.function.server.ServerRequest;\npublic class A {\n JdbcTemplate jdbc;\n Object h(ServerRequest request) {\n  jdbc.execute("select " + request.queryParam("p").get());\n  return null;\n }\n}\n', 'import org.springframework.web.reactive.function.server.ServerRequest;\npublic class A {\n JdbcTemplate jdbc;\n Object h(ServerRequest request) {\n  jdbc.execute("select 1");\n  return null;\n }\n}\n'),
]
# ---- shapes that must stay quiet
PY += [
 ("builder to sqlmodel exec", "sqli", fa("s.exec(text('select ' + q))", "from sqlmodel import text\n"), fa("query = select(T).where(T.n == q)\ns.exec(query)", "from sqlmodel import select\n")),
 ("builder to databases", "sqli", fa("await database.fetch_all('select ' + q)", "import databases\n"), fa("await database.fetch_all(T.select().where(T.c.n == q))", "import databases\n")),
 ("uploaded zip is content", "pathtraver", fl("zipfile.ZipFile(f'/d/{request.args[\'f\']}')", "import zipfile\n"), fl("zipfile.ZipFile(request.files['f'])", "import zipfile\n")),
]
JAVA += [
 ("mapped to a fixed text", "sql", sp('Optional.of(p).map(s -> s).ifPresent(q -> jdbc.execute(q));', fields=J), sp('Optional.of(p).map(s -> "x").ifPresent(q -> jdbc.execute(q));', fields=J)),
 ("Location on this site", "redirect", sp('return ResponseEntity.status(302).header("Location", p).build();'), sp('return ResponseEntity.status(302).header("Location", "/u/" + p).build();')),
]
def found(lang, code):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, {"py": "app.py", "js": "app.js", "ts": "app.ts", "java": "A.java"}[lang])
        with open(path, "w", encoding="utf-8") as f:
            f.write(code)
        if lang == "py":
            return {x[2] for x in taint.scan(tmp, None, 60, direct=True)[0]}
        if lang == "java":
            return {x[0] for x in javaflow.scan_file(path, tmp) or ()}
        return {x[0] for x in jsflow.check_project(path, code) if not x[1].endswith("?")}


# javaflow calls them "sql" and "command"; jsflow calls text run as code "code"
NAMES = {("java", "sqli"): "sql", ("java", "injection"): "command"}
AS_CODE = ("vm", "new Function", "ejs render", "handlebars compile")
failed, total = [], 0
for lang, cases in (("py", PY), ("js", JS), ("ts", TS), ("java", JAVA)):
    for name, rule, bad, good in cases:
        total += 1
        rule = "code" if name in AS_CODE else NAMES.get((lang, rule), rule)
        if lang == "java" and name == "servlet setHeader Location":
            rule = "header"                     # reported as a header finding
        if rule not in found(lang, bad):
            failed.append("%s %s: missed" % (lang, name))
        if rule in found(lang, good):
            failed.append("%s %s: false alarm" % (lang, name))
print("\n".join(failed))
print("%d cases, %d failures" % (total, len(failed)))
sys.exit(1 if failed else 0)
