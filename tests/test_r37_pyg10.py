"""G10, round 37: 40 made-up Python flawed/safe pairs, written before the code changes (35 found and 6 twins flagged
on 2de491b). The two Django address-parameter pairs carry a urls.py, added after the first measurement: without one
the parameters are not read as input. QUIET_FAILS: a netloc-only redirect check lets backslash forms through, so it
stays reported;
Path(x).name keeps "..", so pathlib-div's twin is flagged too. python tests/test_r37_pyg10.py"""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("vwr37_" + name, os.path.join(BIN, "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


taint, cr = load("taint"), load("coderules")
QUIET_FAILS = ("redirect-next", "pathlib-div")

F = "from flask import Flask, request, send_file, redirect, make_response, session, Blueprint, abort, jsonify\nimport os, subprocess, shlex, sqlite3, requests\napp = Flask(__name__)\n"
FA = "from fastapi import FastAPI, APIRouter, Depends, Request, Query, Header, Cookie, WebSocket, Form, Body\nfrom fastapi.responses import HTMLResponse, RedirectResponse, FileResponse\nfrom pydantic import BaseModel\nimport os, subprocess, httpx\napp = FastAPI()\n"
DJ = "from django.http import HttpResponse, HttpResponseRedirect, JsonResponse, FileResponse\nfrom django.shortcuts import redirect, render\nfrom django.views import View\nfrom django.db import connection\nimport os, subprocess\n"
def one(head, bad, good): return {"a.py": head + bad}, {"a.py": head + good}
C = []
def add(name, rule, pair): C.append((name, rule) + tuple(pair))

add("methodview", "injection", one(F + "from flask.views import MethodView\nclass P(MethodView):\n    def post(self):\n",
    "        host = request.form['h']\n        subprocess.run('ping -c1 ' + host, shell=True)\n",
    "        host = request.form['h']\n        subprocess.run('ping -c1 ' + shlex.quote(host), shell=True)\n"))
add("json-subscript-loop", "injection", one(F + "@app.post('/a')\ndef a():\n    for name in request.get_json()['names']:\n",
    "        os.system(f'touch /tmp/{name}')\n", "        os.system('touch /tmp/x')\n"))
add("dict-of-input", "sqli", one(F + "@app.get('/a')\ndef a():\n    opts = {'who': request.args.get('who'), 'n': 5}\n    db = sqlite3.connect('x')\n",
    "    db.execute(\"select * from t where w='%s'\" % opts['who'])\n", "    db.execute(\"select * from t limit %d\" % opts['n'])\n"))
add("class-service", "sqli", one(F + "class Repo:\n    def __init__(self):\n        self.db = sqlite3.connect('x')\n    def find(self, term):\n        return self.db.execute(%s)\nrepo = Repo()\n@app.get('/a')\ndef a():\n    return str(repo.find(request.args['q']))\n" % "QUERY",
    "", ""))
C[-1] = ("class-service", "sqli", {"a.py": C[-1][2]["a.py"].replace("QUERY", "f\"select * from u where n like '{term}'\"")}, {"a.py": C[-1][3]["a.py"].replace("QUERY", "\"select * from u where n like ?\", (term,)")})
add("stored-on-self", "injection", one(F + "class Job:\n    def __init__(self, target):\n        self.target = target\n    def run(self):\n        os.system('tar cf out.tar ' + self.target)\n@app.get('/a')\ndef a():\n",
    "    Job(request.args['t']).run()\n    return ''\n", "    Job('/srv/data').run()\n    return ''\n"))
add("dataclass", "pathtraver", one(F + "from dataclasses import dataclass\n@dataclass\nclass Req:\n    name: str\n    size: int\n@app.get('/a')\ndef a():\n    r = Req(name=request.args['n'], size=1)\n",
    "    return open('/srv/' + r.name).read()\n", "    return open('/srv/%d' % r.size).read()\n"))
add("generator", "injection", one(F + "def lines():\n    for x in request.args.getlist('x'):\n        yield x.strip()\n@app.get('/a')\ndef a():\n    for item in lines():\n",
    "        subprocess.call('echo ' + item, shell=True)\n", "        subprocess.call(['echo', item])\n"))
add("match", "injection", one(F + "@app.get('/a')\ndef a():\n    match request.args['op']:\n        case 'run':\n",
    "            eval(request.args['code'])\n", "            eval('1+1')\n"))
add("cookie-pickle", "deserialization", one(F + "import pickle, base64, json\n@app.get('/a')\ndef a():\n    raw = request.cookies.get('prefs', '')\n",
    "    return str(pickle.loads(base64.b64decode(raw)))\n", "    return str(json.loads(base64.b64decode(raw)))\n"))
add("yaml-loader", "deserialization", one(F + "import yaml\n@app.post('/a')\ndef a():\n",
    "    return str(yaml.load(request.data, Loader=yaml.Loader))\n", "    return str(yaml.load(request.data, Loader=yaml.SafeLoader))\n"))
add("jinja-env", "ssti", one(F + "from jinja2 import Environment\nenv = Environment()\n@app.get('/a')\ndef a():\n",
    "    return env.from_string('Hi ' + request.args['n']).render()\n", "    return env.from_string('Hi {{ n }}').render(n=request.args['n'])\n"))
add("render_template_string", "ssti", one(F + "from flask import render_template_string\n@app.get('/a')\ndef a():\n    t = request.args['t']\n",
    "    page = f'<h1>{t}</h1>'\n    return render_template_string(page)\n", "    return render_template_string('<h1>{{ t }}</h1>', t=t)\n"))
add("send-file-join", "pathtraver", one(F + "@app.get('/f/<path:name>')\ndef f(name):\n",
    "    return send_file(os.path.join('/srv/files', name))\n", "    from flask import send_from_directory\n    return send_from_directory('/srv/files', name)\n"))
add("pathlib-div", "pathtraver", one(F + "from pathlib import Path\nROOT = Path('/srv')\n@app.get('/a')\ndef a():\n    n = request.args['n']\n",
    "    return (ROOT / n).read_text()\n", "    return (ROOT / Path(n).name).read_text()\n"))
add("header-ssrf", "ssrf", one(F + "@app.post('/hook')\ndef hook():\n    target = request.headers.get('X-Callback')\n",
    "    requests.post(target, json={'ok': 1})\n    return ''\n", "    requests.post('https://hooks.example.com/x', json={'from': target})\n    return ''\n"))
add("urlopen-format", "ssrf", one(F + "from urllib.request import urlopen, Request\n@app.get('/a')\ndef a():\n    h = request.args['host']\n",
    "    return urlopen(Request('http://%s/status' % h)).read()\n", "    return urlopen(Request('http://status.example.com/%s' % h)).read()\n"))
add("redirect-next", "redirect", one(F + "from urllib.parse import urlparse\n@app.get('/login')\ndef login():\n    nxt = request.args.get('next') or '/'\n",
    "    return redirect(nxt)\n", "    if urlparse(nxt).netloc:\n        nxt = '/'\n    return redirect(nxt)\n"))
add("make-response", "xss", one(F + "from markupsafe import escape\n@app.get('/a')\ndef a():\n    q = request.args.get('q', '')\n",
    "    resp = make_response('<p>No result for ' + q + '</p>')\n    return resp\n", "    resp = make_response('<p>No result for ' + escape(q) + '</p>')\n    return resp\n"))
add("markup", "xss", one(F + "from markupsafe import Markup\n@app.get('/a')\ndef a():\n    q = request.args['q']\n",
    "    return Markup(f'<b>{q}</b>')\n", "    return Markup('<b>{}</b>').format(q)\n"))
add("join-list", "xss", one(F + "from html import escape\n@app.get('/a')\ndef a():\n    tags = request.args.getlist('t')\n    out = []\n    for t in tags:\n",
    "        out.append('<li>' + t + '</li>')\n    return ''.join(out)\n", "        out.append('<li>' + escape(t) + '</li>')\n    return ''.join(out)\n"))
add("session", "trustbound", one(F + "@app.post('/a')\ndef a():\n",
    "    session[request.form['k']] = request.form['v']\n    return ''\n", "    session['seen'] = True\n    return ''\n"))
add("fa-model", "injection", one(FA + "class Job(BaseModel):\n    name: str\n    count: int\n@app.post('/a')\ndef a(job: Job):\n",
    "    os.system('make ' + job.name)\n", "    os.system('make -j%d' % job.count)\n"))
add("fa-depends", "sqli", one(FA + "import sqlalchemy\nfrom sqlalchemy import text\ndef params(q: str = ''):\n    return q\n@app.get('/a')\ndef a(q = Depends(params), db = Depends(get_db)):\n",
    "    return db.execute(text('select * from t where n = ' + q))\n", "    return db.execute(text('select * from t where n = :q'), {'q': q})\n"))
add("fa-annotated", "pathtraver", one(FA + "from typing import Annotated\n@app.get('/a')\ndef a(name: Annotated[str, Query()], page: Annotated[int, Query()] = 0):\n",
    "    return FileResponse(f'/srv/{name}')\n", "    return FileResponse(f'/srv/{page}.txt')\n"))
add("fa-router-prefix", "ssrf", one(FA + "router = APIRouter(prefix='/x')\n@router.get('/a')\nasync def a(url: str):\n    async with httpx.AsyncClient() as c:\n",
    "        r = await c.request('GET', url)\n", "        r = await c.request('GET', 'https://api.example.com', params={'u': url})\n"))
add("fa-websocket", "injection", one(FA + "@app.websocket('/ws')\nasync def ws(sock: WebSocket):\n    await sock.accept()\n    while True:\n        cmd = await sock.receive_text()\n",
    "        subprocess.check_output(cmd, shell=True)\n", "        subprocess.check_output(['echo', cmd])\n"))
add("fa-request-json", "sqli", one(FA + "import aiosqlite\n@app.post('/a')\nasync def a(request: Request):\n    body = await request.json()\n    async with aiosqlite.connect('x') as db:\n",
    "        await db.execute(f\"delete from t where id = {body['id']}\")\n", "        await db.execute('delete from t where id = ?', (body['id'],))\n"))
add("fa-enum", "redirect", one(FA + "@app.get('/go')\ndef go(to: str, code: int = 1):\n",
    "    return RedirectResponse(url=to)\n", "    return RedirectResponse(url=f'/pages/{code}')\n"))
add("dj-cbv-kwargs", "sqli", one(DJ + "class V(View):\n    def get(self, request, *args, **kwargs):\n        slug = self.kwargs['slug']\n        with connection.cursor() as c:\n",
    "            c.execute(\"select * from p where slug = '{}'\".format(slug))\n", "            c.execute('select * from p where slug = %s', [slug])\n"))
add("dj-extra", "sqli", one(DJ + "from .models import Item\ndef a(request):\n    order = request.GET.get('w', '')\n",
    "    return Item.objects.extra(where=[f\"name = '{order}'\"])\n", "    return Item.objects.extra(where=['name = %s'], params=[order])\n"))
add("dj-rawsql", "sqli", one(DJ + "from django.db.models.expressions import RawSQL\nfrom .models import Item\ndef a(request):\n    col = request.GET['c']\n",
    "    return Item.objects.annotate(v=RawSQL('select %s from t' % col, ()))\n", "    return Item.objects.annotate(v=RawSQL('select x from t where c = %s', (col,)))\n"))
add("dj-attachment", "pathtraver", one(DJ + "from django.conf import settings\ndef a(request, filename):\n",
    "    path = os.path.join(settings.MEDIA_ROOT, filename)\n    return FileResponse(open(path, 'rb'))\n",
    "    path = os.path.realpath(os.path.join(settings.MEDIA_ROOT, filename))\n    if not path.startswith(os.path.realpath(settings.MEDIA_ROOT) + os.sep):\n        return HttpResponse(status=404)\n    return FileResponse(open(path, 'rb'))\n"))
add("drf", "injection", one("from rest_framework.decorators import api_view\nfrom rest_framework.views import APIView\nimport os, shlex\nclass V(APIView):\n    def post(self, request):\n        d = request.data\n",
    "        os.popen('convert ' + d.get('file'))\n", "        os.popen('convert ' + shlex.quote(d.get('file')))\n"))
add("xpath", "xpathi", one(F + "from lxml import etree\ndoc = etree.parse('u.xml')\n@app.get('/a')\ndef a():\n    u = request.args['u']\n",
    "    return str(doc.xpath(\"//user[@n='%s']\" % u))\n", "    return str(doc.xpath('//user[@n=$n]', n=u))\n"))
add("ldap", "ldapi", one(F + "import ldap\nfrom ldap.filter import escape_filter_chars\ncon = ldap.initialize('ldap://d.example')\n@app.get('/a')\ndef a():\n    u = request.args['u']\n",
    "    return str(con.search_s('dc=x', ldap.SCOPE_SUBTREE, f'(uid={u})'))\n", "    return str(con.search_s('dc=x', ldap.SCOPE_SUBTREE, f'(uid={escape_filter_chars(u)})'))\n"))
add("xxe", "xxe", one(F + "from lxml import etree\n@app.post('/a')\ndef a():\n",
    "    p = etree.XMLParser(resolve_entities=True, no_network=False)\n    return etree.tostring(etree.fromstring(request.data, p))\n",
    "    p = etree.XMLParser(resolve_entities=False)\n    return etree.tostring(etree.fromstring(request.data, p))\n"))
add("paramiko-cross", "injection", ({"a.py": F + "from util import remote\n@app.post('/a')\ndef a():\n    remote.restart(request.form['svc'])\n    return ''\n",
    "util/__init__.py": "", "util/remote.py": "import paramiko\ndef restart(name):\n    c = paramiko.SSHClient()\n    c.exec_command('systemctl restart ' + name)\n"},
    {"a.py": F + "from util import remote\n@app.post('/a')\ndef a():\n    remote.restart(request.form['svc'])\n    return ''\n",
    "util/__init__.py": "", "util/remote.py": "import paramiko, shlex\ndef restart(name):\n    c = paramiko.SSHClient()\n    c.exec_command('systemctl restart ' + shlex.quote(name))\n"}))
add("tarfile-upload", "pathtraver", one(F + "import zipfile\n@app.post('/a')\ndef a():\n    z = zipfile.ZipFile(request.files['f'])\n    for n in z.namelist():\n",
    "        open(os.path.join('/srv/out', n), 'wb').write(z.read(n))\n", "        open(os.path.join('/srv/out', os.path.basename(n)), 'wb').write(z.read(n))\n"))
add("falcon", "injection", one("import falcon, os\nclass R:\n    def on_get(self, req, resp):\n        name = req.get_param('name')\n",
    "        os.system('id ' + name)\n", "        if name not in ('root', 'www'):\n            return\n        os.system('id ' + name)\n"))
add("starlette", "xss", one("from starlette.applications import Starlette\nfrom starlette.responses import HTMLResponse\nfrom starlette.routing import Route\nimport html\nasync def hello(request):\n    n = request.path_params['n']\n",
    "    return HTMLResponse(f'<h1>{n}</h1>')\n", "    return HTMLResponse(f'<h1>{html.escape(n)}</h1>')\n") )
C[-1] = (C[-1][0], C[-1][1], {"a.py": C[-1][2]["a.py"] + "app = Starlette(routes=[Route('/{n}', hello)])\n"}, {"a.py": C[-1][3]["a.py"] + "app = Starlette(routes=[Route('/{n}', hello)])\n"})
URLS = ("from django.urls import path\nfrom . import a\n"
        "urlpatterns = [path('p/<str:slug>/', a.V.as_view()), path('f/<str:filename>/', a.a)]\n")
for _name, _rule, _bad, _good in C:
    if _name in ("dj-cbv-kwargs", "dj-attachment"):
        _bad["urls.py"] = _good["urls.py"] = URLS


def scan(files):
    d, out = tempfile.mkdtemp(prefix="vwr37"), set()
    try:
        for k, v in files.items():
            p = os.path.join(d, k)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(v)
        for k, v in files.items():
            out |= {x[0] for x in cr.check_file(os.path.join(d, k), v)}
        return out | {f[2] for f in taint.scan(d, os.path.join(BIN, "vorwatch-coderules"))[0]}
    finally:
        shutil.rmtree(d)


class Pairs(unittest.TestCase):
    def test_reported_and_quiet(self):
        self.assertEqual(len(C), 40)
        for name, rule, bad, good in C:
            with self.subTest(name + ", reported"):
                self.assertIn(rule, scan(bad))
            if name not in QUIET_FAILS:
                with self.subTest(name + ", quiet"):
                    self.assertNotIn(rule, scan(good))


if __name__ == "__main__":
    unittest.main()
