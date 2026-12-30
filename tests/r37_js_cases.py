"""40 synthetic JavaScript/TypeScript pairs for row G10, written before any engine change and scored once unchanged.
name -> (rule, file name, flawed code, safe twin)."""

EX = "const express = require('express');\nconst fs = require('fs'), path = require('path');\nconst { exec, execFile } = require('child_process');\nconst db = require('./db');\nconst app = express();\n"
NX = "import { NextRequest, NextResponse } from 'next/server';\nimport { db } from '@/lib/db';\nimport fs from 'fs/promises';\nimport path from 'path';\nimport { exec } from 'child_process';\n"


def ex(body, verb="post"):
    return EX + "app.%s('/a/:id', async (req, res) => {\n%s\n});\n" % (verb, body)


def nx(body, args="request: Request", verb="POST"):
    return NX + "export async function %s(%s) {\n%s\n  return NextResponse.json({ ok: true });\n}\n" % (verb, args, body)


P = {}


def add(name, rule, a, b, file="a.js"):
    P[name] = (rule, file, a, b)


add("next json destructured", "sqli",
    nx("  const { id } = await request.json();\n  await db.query(`select * from t where id = ${id}`);"),
    nx("  const { id } = await request.json();\n  await db.query('select * from t where id = $1', [id]);"), "route.ts")
add("next json kept whole", "injection",
    nx("  const body = await request.json();\n  exec('convert ' + body.file);"),
    nx("  const body = await request.json();\n  exec('convert logo.png');"), "route.ts")
add("next json any name", "pathtraver",
    nx("  const data = await r.json();\n  await fs.readFile(path.join('/srv', data.name));", "r: Request"),
    nx("  const data = await r.json();\n  await fs.readFile(path.join('/srv', path.basename(data.name)));", "r: Request"), "route.ts")
add("next formData", "pathtraver",
    nx("  const form = await request.formData();\n  const name = form.get('name') as string;\n  await fs.writeFile('/up/' + name, 'x');"),
    nx("  const form = await request.formData();\n  const name = Number(form.get('name'));\n  await fs.writeFile('/up/' + name, 'x');"), "route.ts")
add("next text body", "ssrf",
    nx("  const url = await request.text();\n  await fetch(url);"),
    nx("  const url = await request.text();\n  await fetch('https://api.example/x', { method: 'POST', body: url });"), "route.ts")
add("next searchParams", "ssrf",
    nx("  const target = request.nextUrl.searchParams.get('u');\n  await fetch(target!);", "request: NextRequest", "GET"),
    nx("  const target = request.nextUrl.searchParams.get('u');\n  await fetch(`https://api.example/x?u=${encodeURIComponent(target!)}`);", "request: NextRequest", "GET"), "route.ts")
add("next route params", "pathtraver",
    nx("  await fs.unlink('/data/' + params.slug);", "request: Request, { params }: { params: { slug: string } }", "DELETE"),
    nx("  await fs.unlink('/data/' + path.basename(params.slug));", "request: Request, { params }: { params: { slug: string } }", "DELETE"), "route.ts")
add("next awaited params", "sqli",
    nx("  const { slug } = await params;\n  await db.query(\"select * from p where s='\" + slug + \"'\");", "request: Request, { params }: Props", "GET"),
    nx("  const { slug } = await params;\n  await db.query('select * from p where s=?', [slug]);", "request: Request, { params }: Props", "GET"), "route.ts")
add("next json then validated by hand", "redirect",
    nx("  const { to } = await request.json();\n  return NextResponse.redirect(to);"),
    nx("  const { to } = await request.json();\n  return NextResponse.redirect(new URL('/home', request.url));"), "route.ts")
add("next server action", "sqli",
    "'use server';\nimport { db } from '@/lib/db';\nexport async function save(formData: FormData) {\n  const title = formData.get('title');\n  await db.query(`insert into p values ('${title}')`);\n}\n",
    "'use server';\nimport { db } from '@/lib/db';\nexport async function save(formData: FormData) {\n  const title = formData.get('title');\n  await db.query('insert into p values ($1)', [title]);\n}\n", "actions.ts")
add("next pages api", "injection",
    "import { exec } from 'child_process';\nexport default function handler(req, res) {\n  const { host } = req.body;\n  exec(`ping -c 1 ${host}`);\n  res.end();\n}\n",
    "import { execFile } from 'child_process';\nexport default function handler(req, res) {\n  const { host } = req.body;\n  execFile('ping', ['-c', '1', '--', host]);\n  res.end();\n}\n")
add("request clone json", "code",
    nx("  const { expr } = await request.clone().json();\n  eval(expr);"),
    nx("  const { expr } = await request.clone().json();\n  JSON.parse(expr);"), "route.ts")
add("fetch response not request", "sqli",
    nx("  const id = (await request.json()).id;\n  await db.query('select ' + id);"),
    nx("  const up = await fetch('https://api.example/x');\n  const { id } = await up.json();\n  await db.query('select ?', [id]);"), "route.ts")
add("remix action", "sqli",
    "import { db } from '~/db';\nexport async function action({ request }) {\n  const form = await request.formData();\n  const q = form.get('q');\n  return db.query(\"select * from t where n='\" + q + \"'\");\n}\n",
    "import { db } from '~/db';\nexport async function action({ request }) {\n  const form = await request.formData();\n  const q = form.get('q');\n  return db.query('select * from t where n=?', [q]);\n}\n")
add("remix loader params", "pathtraver",
    "import fs from 'fs';\nexport const loader = async ({ params }) => {\n  return fs.readFileSync(`./docs/${params.page}`, 'utf8');\n};\n",
    "import fs from 'fs';\nimport path from 'path';\nexport const loader = async ({ params }) => {\n  return fs.readFileSync(`./docs/${path.basename(params.page)}`, 'utf8');\n};\n", "app/routes/d.ts")
add("sveltekit endpoint", "injection",
    "import { exec } from 'child_process';\nexport const POST = async ({ request }) => {\n  const { branch } = await request.json();\n  exec('git checkout ' + branch);\n  return new Response('ok');\n};\n",
    "import { execFile } from 'child_process';\nexport const POST = async ({ request }) => {\n  const { branch } = await request.json();\n  execFile('git', ['checkout', '--', branch]);\n  return new Response('ok');\n};\n", "+server.ts")
add("sveltekit url", "redirect",
    "import { redirect } from '@sveltejs/kit';\nexport const GET = ({ url }) => {\n  throw redirect(302, url.searchParams.get('next'));\n};\n",
    "import { redirect } from '@sveltejs/kit';\nexport const GET = ({ url }) => {\n  throw redirect(302, '/home');\n};\n", "+server.ts")
add("h3 readBody", "sqli",
    "import { db } from '../db';\nexport default defineEventHandler(async (event) => {\n  const body = await readBody(event);\n  return db.query(`select * from t where a='${body.a}'`);\n});\n",
    "import { db } from '../db';\nexport default defineEventHandler(async (event) => {\n  const body = await readBody(event);\n  return db.query('select * from t where a=?', [body.a]);\n});\n", "server/api/a.ts")
add("h3 getQuery", "ssrf",
    "export default defineEventHandler(async (event) => {\n  const { url } = getQuery(event);\n  return await $fetch(url);\n});\n",
    "export default defineEventHandler(async (event) => {\n  const { id } = getQuery(event);\n  return await $fetch('/api/item', { query: { id } });\n});\n", "server/api/b.ts")
add("hono json", "injection",
    "import { Hono } from 'hono';\nimport { execSync } from 'child_process';\nconst app = new Hono();\napp.post('/a', async (c) => {\n  const { name } = await c.req.json();\n  execSync(`mkdir ${name}`);\n  return c.text('ok');\n});\n",
    "import { Hono } from 'hono';\nimport { mkdirSync } from 'fs';\nconst app = new Hono();\napp.post('/a', async (c) => {\n  const { name } = await c.req.json();\n  mkdirSync('/srv/fixed');\n  return c.text('ok');\n});\n", "a.ts")
add("hono param", "sqli",
    "import { Hono } from 'hono';\nimport { sql } from './db';\nconst app = new Hono();\napp.get('/a/:id', async (c) => {\n  const id = c.req.param('id');\n  return c.json(await sql.unsafe('select * from t where id=' + id));\n});\n",
    "import { Hono } from 'hono';\nimport { sql } from './db';\nconst app = new Hono();\napp.get('/a/:id', async (c) => {\n  const id = c.req.param('id');\n  return c.json(await sql`select * from t where id=${id}`);\n});\n", "a.ts")
add("fastify typed body", "injection",
    "import fastify from 'fastify';\nimport { exec } from 'child_process';\nconst server = fastify();\nserver.post<{ Body: { f: string } }>('/a', async (request, reply) => {\n  exec('gzip ' + request.body.f);\n});\n",
    "import fastify from 'fastify';\nimport { execFile } from 'child_process';\nconst server = fastify();\nserver.post<{ Body: { f: string } }>('/a', async (request, reply) => {\n  execFile('gzip', ['--', request.body.f]);\n});\n", "a.ts")
add("elysia context", "pathtraver",
    "import { Elysia } from 'elysia';\nnew Elysia().get('/f/:name', ({ params }) => Bun.file('./public/' + params.name));\n",
    "import { Elysia } from 'elysia';\nimport path from 'path';\nnew Elysia().get('/f/:name', ({ params }) => Bun.file('./public/' + path.basename(params.name)));\n", "a.ts")
add("bun serve", "pathtraver",
    "Bun.serve({\n  async fetch(req) {\n    const u = new URL(req.url);\n    return new Response(Bun.file('./s' + u.searchParams.get('f')));\n  },\n});\n",
    "Bun.serve({\n  async fetch(req) {\n    const u = new URL(req.url);\n    return new Response(Bun.file('./s/index.html'));\n  },\n});\n", "a.ts")
add("deno serve", "injection",
    "Deno.serve(async (req) => {\n  const { cmd } = await req.json();\n  new Deno.Command('sh', { args: ['-c', cmd] }).output();\n  return new Response('ok');\n});\n",
    "Deno.serve(async (req) => {\n  const { cmd } = await req.json();\n  new Deno.Command('echo', { args: [cmd] }).output();\n  return new Response('ok');\n});\n", "a.ts")
add("worker fetch", "xss",
    "export default {\n  async fetch(request, env) {\n    const name = new URL(request.url).searchParams.get('n');\n    return new Response(`<h1>${name}</h1>`, { headers: { 'content-type': 'text/html' } });\n  },\n};\n",
    "export default {\n  async fetch(request, env) {\n    const name = new URL(request.url).searchParams.get('n');\n    return new Response(`<h1>${name}</h1>`, { headers: { 'content-type': 'text/plain' } });\n  },\n};\n")
add("lambda body", "sqli",
    "const db = require('./db');\nexports.handler = async (event) => {\n  const { email } = JSON.parse(event.body);\n  await db.query(\"delete from u where e='\" + email + \"'\");\n};\n",
    "const db = require('./db');\nexports.handler = async (event) => {\n  const { email } = JSON.parse(event.body);\n  await db.query('delete from u where e=?', [email]);\n};\n")
add("socket message", "injection",
    "const { exec } = require('child_process');\nconst io = require('socket.io')(3000);\nio.on('connection', (socket) => {\n  socket.on('run', (arg) => exec('ls ' + arg));\n});\n",
    "const { exec } = require('child_process');\nconst io = require('socket.io')(3000);\nio.on('connection', (socket) => {\n  socket.on('run', (arg) => exec('ls /tmp'));\n});\n")
add("ws message", "code",
    "const { WebSocketServer } = require('ws');\nconst wss = new WebSocketServer({ port: 1 });\nwss.on('connection', (ws) => {\n  ws.on('message', (raw) => {\n    const msg = JSON.parse(raw);\n    new Function(msg.code)();\n  });\n});\n",
    "const { WebSocketServer } = require('ws');\nconst wss = new WebSocketServer({ port: 1 });\nwss.on('connection', (ws) => {\n  ws.on('message', (raw) => {\n    const msg = JSON.parse(raw);\n    ws.send(String(msg.code));\n  });\n});\n")
add("graphql resolver", "sqli",
    "import { db } from './db';\nexport const resolvers = {\n  Query: {\n    user: async (_parent, args) => db.query(`select * from u where id=${args.id}`),\n  },\n};\n",
    "import { db } from './db';\nexport const resolvers = {\n  Query: {\n    user: async (_parent, args) => db.query('select * from u where id=?', [args.id]),\n  },\n};\n", "resolvers.ts")
add("express body loop", "injection",
    ex("  for (const f of req.body.files) {\n    exec('rm ' + f);\n  }"),
    ex("  for (const f of req.body.files) {\n    execFile('rm', ['--', f]);\n  }"))
add("express spread options", "ssrf",
    ex("  const opts = { timeout: 5, ...req.body };\n  await fetch(opts.url);"),
    ex("  const opts = { ...req.body, url: 'https://api.example/x' };\n  await fetch(opts.url);"))
add("express array join", "sqli",
    ex("  const where = [];\n  if (req.query.n) where.push(`name = '${req.query.n}'`);\n  await db.query('select * from t where ' + where.join(' and '));", "get"),
    ex("  const where = [], vals = [];\n  if (req.query.n) { where.push('name = ?'); vals.push(req.query.n); }\n  await db.query('select * from t where ' + where.join(' and '), vals);", "get"))
add("express class service", "sqli",
    EX + "class Repo {\n  find(n) { return db.query(\"select * from t where n='\" + n + \"'\"); }\n}\nconst repo = new Repo();\napp.get('/a', (req, res) => repo.find(req.query.n));\n",
    EX + "class Repo {\n  find(n) { return db.query('select * from t where n=?', [n]); }\n}\nconst repo = new Repo();\napp.get('/a', (req, res) => repo.find(req.query.n));\n")
add("express promisified exec", "injection",
    EX + "const util = require('util');\nconst run = util.promisify(exec);\napp.get('/a', async (req, res) => {\n  await run('dig ' + req.query.h);\n});\n",
    EX + "const util = require('util');\nconst run = util.promisify(execFile);\napp.get('/a', async (req, res) => {\n  await run('dig', ['--', req.query.h]);\n});\n")
add("express vm", "code",
    EX + "const vm = require('vm');\napp.post('/a', (req, res) => {\n  res.json(vm.runInNewContext(req.body.formula, {}));\n});\n",
    EX + "const vm = require('vm');\napp.post('/a', (req, res) => {\n  res.json(vm.runInNewContext('1 + 1', { x: req.body.formula }));\n});\n")
add("nest dto body", "sqli",
    "import { Controller, Post, Body } from '@nestjs/common';\n@Controller('u')\nexport class U {\n  constructor(private readonly repo: Repository<User>) {}\n  @Post()\n  find(@Body() dto: FindDto) {\n    return this.repo.createQueryBuilder('u').where(`u.name = '${dto.name}'`).getMany();\n  }\n}\n",
    "import { Controller, Post, Body } from '@nestjs/common';\n@Controller('u')\nexport class U {\n  constructor(private readonly repo: Repository<User>) {}\n  @Post()\n  find(@Body() dto: FindDto) {\n    return this.repo.createQueryBuilder('u').where('u.name = :n', { n: dto.name }).getMany();\n  }\n}\n", "u.controller.ts")
add("trpc input", "injection",
    "import { exec } from 'child_process';\nimport { z } from 'zod';\nexport const appRouter = router({\n  run: publicProcedure.input(z.object({ name: z.string() })).mutation(async ({ input }) => {\n    exec('docker restart ' + input.name);\n  }),\n});\n",
    "import { exec } from 'child_process';\nimport { z } from 'zod';\nexport const appRouter = router({\n  run: publicProcedure.input(z.object({ name: z.number() })).mutation(async ({ input }) => {\n    exec('docker restart web');\n  }),\n});\n", "r.ts")
add("browser hash html", "xss",
    "const msg = decodeURIComponent(location.hash.slice(1));\ndocument.querySelector('#m').insertAdjacentHTML('beforeend', msg);\n",
    "const msg = decodeURIComponent(location.hash.slice(1));\ndocument.querySelector('#m').insertAdjacentText('beforeend', msg);\n")
add("react dangerous html", "xss",
    "'use client';\nimport { useSearchParams } from 'next/navigation';\nexport default function P() {\n  const sp = useSearchParams();\n  const bio = sp.get('bio');\n  return <div dangerouslySetInnerHTML={{ __html: bio }} />;\n}\n",
    "'use client';\nimport { useSearchParams } from 'next/navigation';\nexport default function P() {\n  const sp = useSearchParams();\n  const bio = sp.get('bio');\n  return <div>{bio}</div>;\n}\n", "page.jsx")
