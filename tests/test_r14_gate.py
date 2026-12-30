"""Round 14 (gate): real holes that vorwatch ci --fail-on HIGH passed at 2ed8523, each with a safe twin that must stay
quiet, and the "calls not followed:" line for Java. Every case runs vorwatch ci --fail-on HIGH."""
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:800])


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def ci(files):
    """(exit code, findings, log) of vorwatch ci --fail-on HIGH"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = [(e["sev"], e["tier"], os.path.basename(e["path"]), e["line"], e["what"]) for e in json.load(f)["findings"]]
        return p.returncode, found, p.stdout + p.stderr


def high(found):
    return [f for f in found if f[0] in ("HIGH", "CRITICAL") and f[1] == "default"]


FASTAPI = ('from fastapi import FastAPI, Depends\nfrom sqlalchemy import text\nfrom db import engine\napp = FastAPI()\n'
           'def get_q(q: %s):\n    return q\n@app.get("/s")\ndef s(q = Depends(get_q)):\n    with engine.connect() as c:\n'
           '        return c.execute(text(%s)).all()\n')
DRF = ('from rest_framework.views import APIView\nfrom rest_framework.response import Response\nfrom django.db import connection\n'
       'from .serializers import S\nclass V(APIView):\n    def post(self, request):\n        s = S(data=request.data)\n'
       '        s.is_valid(raise_exception=True)\n        n = s.validated_data["name"]\n        with connection.cursor() as c:\n'
       '            c.execute(%s)\n        return Response({})\n')
DRF_S = 'from rest_framework import serializers\nclass S(serializers.Serializer):\n    name = serializers.CharField()\n'
CBV = ('from django.views import View\nfrom django.db import connection\nfrom django.http import HttpResponse\nclass V(View):\n'
       '    def get(self, request, *a, **kw):\n        n = self.kwargs%s\n        with connection.cursor() as c:\n'
       '            c.execute("SELECT * FROM u WHERE n = \'%%s\'" %% n)\n        return HttpResponse("ok")\n')
CBV_URLS = 'from django.urls import path\nfrom . import views\nurlpatterns = [path("u/<%s:name>", views.V.as_view())]\n'
MICRONAUT = ('package a;\nimport io.micronaut.http.annotation.*;\nimport java.sql.*;\n@Controller("/u")\npublic class C {\n  Connection c;\n'
             '  @Get\n  public String get(@QueryValue %s n) throws Exception {\n'
             '    c.createStatement().executeQuery("SELECT * FROM u WHERE n = \'" + n + "\'");\n    return "ok";\n  }\n}\n')
MICRONAUT_BODY = ('package a;\nimport io.micronaut.http.annotation.*;\nimport java.sql.*;\n@Controller("/u")\npublic class C {\n  Connection c;\n'
                  '  record In(String n) {}\n  @Post\n  public String post(@Body In in) throws Exception {\n'
                  '    c.createStatement().executeQuery(%s);\n    return "ok";\n  }\n}\n')
SYMFONY = ('<?php\nnamespace App\\Controller;\nuse Symfony\\Component\\HttpFoundation\\Request;\nuse Doctrine\\DBAL\\Connection;\n'
           'class U {\n  public function find(Request $r, Connection $c) {\n    $n = $r->query->get("n");\n    return $c->fetchAllAssociative(%s);\n  }\n}\n')
YII = ('<?php\nnamespace app\\controllers;\nuse Yii;\nuse app\\models\\User;\nclass UController extends \\yii\\web\\Controller {\n'
       '  public function actionFind() {\n    $n = Yii::$app->request->get("n");\n    return User::findBySql(%s)->all();\n  }\n}\n')
CI4 = ('<?php\nnamespace App\\Controllers;\nclass Net extends BaseController {\n  public function ping($h) {\n    return shell_exec(%s);\n  }\n}\n')
FIBER = ('package main\nimport "github.com/gofiber/fiber/v2"\nfunc D(c *fiber.Ctx) error {\n\t_, err := db.Exec(%s)\n\treturn err\n}\n')
TRPC = ('import { z } from "zod";\nimport { t } from "./trpc";\nimport { prisma } from "./db";\nexport const appRouter = t.router({\n'
        '  find: t.procedure.input(z.object({ name: z.string() })).query(({ input }) => prisma.$queryRawUnsafe(%s)),\n});\n')
GSSP = ('export async function getServerSideProps({ query }: any) {\n  const r = await fetch(%s);\n  return { props: { t: await r.text() } };\n}\n'
        'export default function P(p: any) { return null; }\n')
ONE_LINE = 'const express=require("express");const {grab}=require("./svc");const app=express();\napp.get("/f",async(req,res)=>res.send(await grab(req.query.url)));\n'
SVC = 'const axios=require("axios");\nexports.grab=async(u)=>(await axios.get(%s)).data;\n'
FLOW = "on: pull_request_target\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          git fetch origin %s\n          git checkout FETCH_HEAD\n          npm ci\n"

CASES = [
    ("fastapi Depends(function) given a query value -> text() SQL", {
        "main.py": FASTAPI % ("str", '"SELECT * FROM u WHERE n = \'" + q + "\'"'), "db.py": "engine = None\n"}, True),
    ("safe twin: fastapi Depends(function) with an int query value", {
        "main.py": FASTAPI % ("int", '"SELECT * FROM u WHERE n = %d" % q'), "db.py": "engine = None\n"}, False),
    ("drf serializer validated_data -> raw SQL", {
        "manage.py": "", "api/__init__.py": "", "api/serializers.py": DRF_S,
        "api/views.py": DRF % "\"SELECT * FROM u WHERE n = '%s'\" % n"}, True),
    ("safe twin: drf serializer validated_data bound", {
        "manage.py": "", "api/__init__.py": "", "api/serializers.py": DRF_S,
        "api/views.py": DRF % '"SELECT * FROM u WHERE n = %s", [n]'}, False),
    ("django class view self.kwargs.get on a str route", {
        "manage.py": "", "app/__init__.py": "", "app/urls.py": CBV_URLS % "str", "app/views.py": CBV % '.get("name")'}, True),
    ("django class view self.kwargs[...] on a str route", {
        "manage.py": "", "app/__init__.py": "", "app/urls.py": CBV_URLS % "str", "app/views.py": CBV % '["name"]'}, True),
    ("safe twin: django class view self.kwargs on an int route", {
        "manage.py": "", "app/__init__.py": "", "app/urls.py": CBV_URLS % "int", "app/views.py": CBV % '.get("name")'}, False),
    ("micronaut @QueryValue String -> SQL", {"src/main/java/a/C.java": MICRONAUT % "String"}, True),
    ("safe twin: micronaut @QueryValue Long -> SQL", {"src/main/java/a/C.java": MICRONAUT % "Long"}, False),
    ("micronaut @Body record accessor -> SQL", {
        "src/main/java/a/C.java": MICRONAUT_BODY % "\"SELECT * FROM u WHERE n = '\" + in.n() + \"'\""}, True),
    ("safe twin: micronaut @Body record, fixed SQL", {
        "src/main/java/a/C.java": MICRONAUT_BODY % '"SELECT * FROM u"'}, False),
    ("symfony Request $r->query->get -> DBAL fetchAllAssociative", {
        "composer.json": "{}", "src/Controller/U.php": SYMFONY % '"SELECT * FROM u WHERE n = \'" . $n . "\'"'}, True),
    ("safe twin: symfony DBAL bound", {
        "composer.json": "{}", "src/Controller/U.php": SYMFONY % '"SELECT * FROM u WHERE n = ?", [$n]'}, False),
    ("yii Yii::$app->request->get -> findBySql", {
        "composer.json": "{}", "controllers/UController.php": YII % '"SELECT * FROM u WHERE n = \'" . $n . "\'"'}, True),
    ("safe twin: yii findBySql bound", {
        "composer.json": "{}", "controllers/UController.php": YII % '"SELECT * FROM u WHERE n = :n", [":n" => $n]'}, False),
    ("codeigniter 4 controller method parameter -> shell_exec", {
        "composer.json": "{}", "app/Controllers/Net.php": CI4 % '"ping -c1 " . $h'}, True),
    ("safe twin: codeigniter 4 escapeshellarg", {
        "composer.json": "{}", "app/Controllers/Net.php": CI4 % '"ping -c1 " . escapeshellarg($h)'}, False),
    ("go fiber c.Params -> db.Exec", {"go.mod": "module x\n", "h.go": FIBER % '"DELETE FROM u WHERE n = \'" + c.Params("n") + "\'"'}, True),
    ("safe twin: go fiber bound", {"go.mod": "module x\n", "h.go": FIBER % '"DELETE FROM u WHERE n = $1", c.Params("n")'}, False),
    ("js node-serialize unserialize of a cookie", {
        "a.js": 'const express=require("express");const s=require("node-serialize");const app=express();\n'
                'app.get("/",(req,res)=>{s.unserialize(Buffer.from(req.cookies.p,"base64").toString());res.send("ok");});\n'}, True),
    ("safe twin: JSON.parse of a cookie", {
        "a.js": 'const express=require("express");const app=express();\n'
                'app.get("/",(req,res)=>{JSON.parse(Buffer.from(req.cookies.p,"base64").toString());res.send("ok");});\n'}, False),
    ("trpc input -> $queryRawUnsafe", {
        "src/router.ts": TRPC % '"SELECT * FROM u WHERE n = \'" + input.name + "\'"',
        "src/trpc.ts": 'import { initTRPC } from "@trpc/server";\nexport const t = initTRPC.create();\n',
        "src/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const prisma = new PrismaClient();\n'}, True),
    ("safe twin: trpc input bound", {
        "src/router.ts": TRPC % '"SELECT * FROM u WHERE n = $1", input.name',
        "src/trpc.ts": 'import { initTRPC } from "@trpc/server";\nexport const t = initTRPC.create();\n',
        "src/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const prisma = new PrismaClient();\n'}, False),
    ("next getServerSideProps query -> fetch", {"pages/p.tsx": GSSP % "String(query.u)"}, True),
    ("safe twin: getServerSideProps query in a fixed host's query string", {
        "pages/p.tsx": GSSP % '"https://api.example.com/s?q=" + encodeURIComponent(String(query.u))'}, False),
    ("js require on the same line after ; -> helper axios", {"a.js": ONE_LINE, "svc.js": SVC % "u"}, True),
    ("safe twin: helper axios to a fixed address", {"a.js": ONE_LINE, "svc.js": SVC % '"https://api.example.com/x"'}, False),
    ("pull_request_target run step fetching pull/N/head", {
        ".github/workflows/a.yml": FLOW % "pull/${{ github.event.pull_request.number }}/head"}, True),
    ("safe twin: a comment that names gh pr checkout", {
        ".github/workflows/a.yml": (FLOW % "main").replace("          npm ci", "          # never gh pr checkout here\n          npm ci")}, False),
    ("safe twin: pull_request_target run step fetching main", {".github/workflows/a.yml": FLOW % "main"}, False),
]

for name, files, must_fail in CASES:
    code, found, log = ci(files)
    if must_fail:
        report(name, code == 1 and high(found), (code, found))
    else:
        report(name, code == 0 and not high(found), (code, found))

# Java: input handed on deeper than the reader follows is said, as Python, JavaScript, Go, PHP and Ruby say it
deep = {"src/main/java/a/C.java": 'package a;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n'
        '  private H0 h = new H0();\n  @GetMapping("/p")\n  public String p(@RequestParam String h) throws Exception { return this.h.f(h); }\n}\n'}
for i in range(7):
    deep["src/main/java/a/H%d.java" % i] = ('package a;\npublic class H%d {\n  private H%d n = new H%d();\n'
                                            '  public String f(String x) throws Exception { return n.f(x); }\n}\n' % (i, i + 1, i + 1)) if i < 6 else \
        ('package a;\npublic class H6 {\n  public String f(String x) throws Exception { Runtime.getRuntime().exec("sh -c ping " + x); return ""; }\n}\n')
code, found, log = ci(deep)
report("java chain deeper than followed: a 'calls not followed: Java' line", "calls not followed: java" in log.lower(), (code, log[-800:]))
deep["src/main/java/a/H6.java"] = deep["src/main/java/a/H6.java"].replace("String f(String x)", "String f(String x) throws Exception { return g(\"a\", x); }\n  public String g(String z, String x)")
deep["src/main/java/a/C.java"] = deep["src/main/java/a/C.java"].replace("  @GetMapping", "  @GetMapping(\"/q\")\n  public String q(@RequestParam String z) throws Exception { return new H6().g(z, \"a\"); }\n  @GetMapping", 1)
code, found, log = ci(deep)
report("java: input in another argument does not hide the line", "calls not followed: java" in log.lower(), (code, log[-800:]))
code, found, log = ci({"src/main/java/a/C.java": MICRONAUT % "Long"})
report("java nothing handed on: no 'calls not followed' line", "calls not followed" not in log, log[-400:])

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
print("all passed")
