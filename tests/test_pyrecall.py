"""vorwatch-coderules, Python: common shapes of web programs, each with its harmless twin.
Written from how the frameworks work, not from a benchmark. python tests/test_pyrecall.py"""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-coderules")
loader = importlib.machinery.SourceFileLoader("vwpyrecall", TOOL)
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwpyrecall", loader))
loader.exec_module(cr)

FLASK = "from flask import Flask, request\nfrom werkzeug.utils import secure_filename\nimport os, requests\napp = Flask(__name__)\n@app.post('/a')\ndef a():\n%s\n    return 'ok'\n"
FAST = "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\nimport asyncio, html, httpx, json\napp = FastAPI()\n@app.get('/a'%s)\nasync def a(n: str):\n%s\n"
DJANGO = "from django.http import HttpResponse, HttpResponseRedirect\nfrom django.utils.html import escape\nfrom django.utils.safestring import mark_safe\nfrom django.views import View\nimport json, os\ndef a(request):\n    n = request.GET['n']\n%s\n"
AIO = "from aiohttp import web\nimport html\nasync def a(request):\n    n = request.query['n']\n%s\n"
TORNADO = "import os, tornado.web\nclass A(tornado.web.RequestHandler):\n    def get(self):\n%s\n"
SERVER = "from http.server import BaseHTTPRequestHandler\nimport os\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n%s\n"

# name: (rule, reported code, harmless twin)
PAIRS = {
    "upload saved under the name sent": ("pathtraver",
        FLASK % "    f = request.files['f']\n    f.save(os.path.join('/up', f.filename))",
        FLASK % "    f = request.files['f']\n    f.save(os.path.join('/up', secure_filename(f.filename)))"),
    "session of requests": ("ssrf",
        FLASK % "    s = requests.Session()\n    s.get(request.args['u'])",
        FLASK % "    s = requests.Session()\n    s.get('https://api.example.com/' + request.args['u'])"),
    "async client": ("ssrf",
        FAST % ("", "    async with httpx.AsyncClient() as c:\n        await c.get(n)"),
        FAST % ("", "    async with httpx.AsyncClient() as c:\n        await c.get('https://api.example.com/x', params={'n': n})")),
    "async shell": ("injection",
        FAST % ("", "    await asyncio.create_subprocess_shell(f'ping {n}')"),
        FAST % ("", "    await asyncio.create_subprocess_exec('ping', n)")),
    "FastAPI page": ("xss",
        FAST % ("", "    return HTMLResponse('<b>' + n + '</b>')"),
        FAST % ("", "    return HTMLResponse('<b>' + html.escape(n) + '</b>')")),
    "FastAPI route that answers with pages": ("xss",
        FAST % (", response_class=HTMLResponse", "    return f'<b>{n}</b>'"),
        FAST % ("", "    return f'<b>{n}</b>'")),
    "Django page": ("xss",
        DJANGO % "    return HttpResponse('<b>%s</b>' % n)",
        DJANGO % "    return HttpResponse('<b>%s</b>' % escape(n))"),
    "Django answer that is not a page": ("xss",
        DJANGO % "    return HttpResponse(n, content_type='text/html')",
        DJANGO % "    return HttpResponse(n, content_type='text/plain')"),
    "Django JSON": ("xss",
        DJANGO % "    return HttpResponse(n)",
        DJANGO % "    return HttpResponse(json.dumps({'n': n}))"),
    "Django mark_safe": ("xss",
        DJANGO % "    return render(request, 'a.html', {'n': mark_safe(n)})",
        DJANGO % "    return render(request, 'a.html', {'n': mark_safe(escape(n))})"),
    "Django view that keeps the request": ("injection",
        DJANGO % "    pass\nclass A(View):\n    def do(self):\n        os.system('ls ' + self.request.GET['x'])",
        DJANGO % "    pass\nclass A(View):\n    def do(self):\n        os.system('ls ' + self.folder)"),
    "Django redirect inside the site": ("redirect",
        DJANGO % "    return HttpResponseRedirect(n)",
        DJANGO % "    pass\nclass A(View):\n    word = 'set'\n    def do(self, token):\n        return HttpResponseRedirect(self.request.path.replace(token, self.word))"),
    "aiohttp page": ("xss",
        AIO % "    return web.Response(text='<b>' + n + '</b>', content_type='text/html')",
        AIO % "    return web.Response(text='<b>' + n + '</b>')"),
    "tornado command": ("injection",
        TORNADO % "        os.system('ls ' + self.get_argument('x'))",
        TORNADO % "        os.system('ls ' + str(int(self.get_argument('x'))))"),
    "tornado page": ("xss",
        TORNADO % "        self.write('<b>' + self.get_argument('x') + '</b>')",
        TORNADO % "        self.write({'x': self.get_argument('x')})"),
    "bottle": ("injection",
        "from bottle import route, request\nimport os\n@route('/a')\ndef a():\n    os.system('ls ' + request.query.x)\n",
        "from bottle import route, request\nimport os\n@route('/a')\ndef a():\n    os.system('ls ' + str(int(request.query.x)))\n"),
    "server of the standard library": ("pathtraver",
        SERVER % "        open('/srv' + self.path)",
        SERVER % "        open('/srv/' + os.path.basename(self.path))"),
    "cloud function": ("injection",
        "import os\ndef lambda_handler(event, context):\n    os.system('ls ' + event['queryStringParameters']['x'])\n",
        "import os\ndef lambda_handler(event, context):\n    os.system('ls ' + event['source'])\n"),
}


class Shapes(unittest.TestCase):
    def test_reported_and_quiet(self):
        for name, (rule, bad, good) in PAIRS.items():
            with self.subTest(name + ", reported"):
                self.assertIn(rule, [x[0] for x in cr.check_file("a.py", bad)])
            with self.subTest(name + ", quiet"):
                self.assertEqual(list(cr.check_file("a.py", good)), [])


if __name__ == "__main__":
    unittest.main()
