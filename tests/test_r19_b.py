#!/usr/bin/env python3
"""round 19 (part b): silent passes of vorwatch-ci --fail-on HIGH on plain idioms, each with its safe twin. Synthetic, offline.
FastAPI and Flask handlers that take their input as named parameters were not read when the file held none of the
prefilter's words; sqlx's db.Select(&rows, query) and db.Get(&row, query) took the destination for the query."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def gate(files):
    """{name: exit code} of vorwatch-ci --fail-on HIGH, one folder per file"""
    out = {}
    with tempfile.TemporaryDirectory() as d:
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env["HOME"] = d
        for i, (name, text) in enumerate(files.items()):
            src = os.path.join(d, "s%d" % i)
            os.mkdir(src)
            with open(os.path.join(src, name.split("/")[-1]), "w") as f:
                f.write(text)
            out[name] = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                                        "--out", os.path.join(d, "o%d" % i)], env=env, capture_output=True, text=True,
                                       timeout=300).returncode
    return out


FA = "from fastapi import FastAPI\napp = FastAPI()\n"
FL = "from flask import Flask, send_file\nimport httpx\napp = Flask(__name__)\n"
GO = ('package main\nimport (\n\t"fmt"\n\t"github.com/gin-gonic/gin"\n\t"github.com/jmoiron/sqlx"\n)\nvar dx *sqlx.DB\n'
      'var cache interface{ Get(v interface{}, k string) error }\nfunc h(c *gin.Context) {\n\tvar u []string\n\t_ = fmt.Sprint\n\t%s\n}\n')

BAD = {
    "fa_open.py": FA + "@app.get('/r')\ndef r(name: str):\n    with open('/srv/data/' + name) as f:\n        return f.read()\n",
    "fa_fileresponse.py": FA + "from fastapi.responses import FileResponse\n@app.get('/i')\ndef i(name: str):\n    return FileResponse('/srv/img/' + name)\n",
    "fa_httpx.py": FA + "import httpx\n@app.get('/p')\nasync def p(url: str):\n    async with httpx.AsyncClient() as c:\n        return (await c.get(url)).text\n",
    "fa_aiofiles.py": FA + "import aiofiles\n@app.get('/r')\nasync def r(name: str):\n    async with aiofiles.open('/srv/' + name) as f:\n        return await f.read()\n",
    "fl_path_param.py": FL + "@app.route('/img/<path:p>')\ndef img(p):\n    return send_file('/srv/img/' + p)\n",
    "fl_url_param.py": FL + "@app.route('/u/<path:u>')\ndef u(u):\n    return httpx.get(u).text\n",
    "go_select.go": GO % 'dx.Select(&u, "SELECT name FROM users WHERE id = "+c.Query("id"))',
    "go_get.go": GO % 'dx.Get(&u, fmt.Sprintf("SELECT name FROM users WHERE id = %s", c.Param("id")))',
    "go_queryx.go": GO % 'dx.Queryx("SELECT name FROM users WHERE id = "+c.Param("id"))',
    "go_select_ctx.go": GO % 'query := "SELECT name FROM users WHERE n = \'" + c.Query("n") + "\'"\n\tdx.SelectContext(c, &u, query)',
}
GOOD = {
    "fa_open_fixed.py": FA + "@app.get('/r')\ndef r(name: int):\n    with open('/srv/data/%d.txt' % name) as f:\n        return f.read()\n",
    "fa_httpx_fixed.py": FA + "import httpx\n@app.get('/p')\nasync def p(n: int):\n    async with httpx.AsyncClient() as c:\n        return (await c.get('https://api.example.com/items/%d' % n)).text\n",
    "fl_fixed.py": FL + "@app.route('/img')\ndef img():\n    return send_file('/srv/img/logo.png')\n",
    "go_bound.go": GO % 'dx.Select(&u, "SELECT name FROM users WHERE id = $1", c.Param("id"))\n\tdx.Get(&u, "SELECT name FROM users WHERE id = ?", c.Query("id"))',
    "go_cache_key.go": GO % 'cache.Get(&u, "user:"+c.Param("id"))\n\tv, _ := c.Get("user")\n\t_ = v',
}


class Gate(unittest.TestCase):
    def test_silent_passes_now_fail(self):
        got = gate(BAD)
        self.assertEqual({k: v for k, v in got.items() if v != 1}, {})

    def test_safe_twins_pass(self):
        got = gate(GOOD)
        self.assertEqual({k: v for k, v in got.items() if v != 0}, {})


if __name__ == "__main__":
    unittest.main()
