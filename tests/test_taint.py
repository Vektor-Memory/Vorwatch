"""Cross-file cases, written for this tool (not independent evidence). python -I test_taint.py [CODERULES]
Each case is a small project; "bad" must report the rule, "good" must report nothing."""
import importlib.machinery, importlib.util, os, sys, tempfile, time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
CODERULES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "bin", "vorwatch-coderules")
loader = importlib.machinery.SourceFileLoader("t", os.path.join(HERE, "..", "bin", "vorwatch-taint"))
taint = importlib.util.module_from_spec(importlib.util.spec_from_loader("t", loader))
loader.exec_module(taint)

VIEW = "from flask import request\n%s\ndef view():\n    %s\n"
JSDB = "exports.find = (name, cb) => { db.query(%s, cb); };\n"
ROUTE = "const repo = require('./repo');\napp.get('/u', (req, res) => { repo.find(%s, done); });\n"

CASES = [
    ("py from-import", "sqli",
     {"db.py": "def find(name):\n    cur.execute('select ' + name)\n", "app.py": VIEW % ("from db import find", "find(request.args['n'])")},
     {"db.py": "def find(name):\n    cur.execute('select ?', (name,))\n", "app.py": VIEW % ("from db import find", "find(request.args['n'])")}),
    ("py module alias, two hops", "injection",
     {"pkg/__init__.py": "", "pkg/run.py": "import os\ndef go(c):\n    os.system(c)\n", "pkg/mid.py": "from .run import go\ndef ping(h):\n    go('ping ' + h)\n",
      "app.py": VIEW % ("import pkg.mid as m", "m.ping(request.args['h'])")},
     {"pkg/__init__.py": "", "pkg/run.py": "import os\ndef go(c):\n    os.system(c)\n",
      "pkg/mid.py": "import shlex\nfrom .run import go\ndef ping(h):\n    go('ping ' + shlex.quote(h))\n", "app.py": VIEW % ("import pkg.mid as m", "m.ping(request.args['h'])")}),
    ("py re-export", "pathtraver",
     {"lib/__init__.py": "from .files import load\n", "lib/files.py": "def load(n):\n    return open('/d/' + n).read()\n",
      "app.py": VIEW % ("from lib import load", "load(request.args['f'])")},
     {"lib/__init__.py": "from .files import load\n", "lib/files.py": "import os\ndef load(n):\n    return open('/d/' + os.path.basename(n)).read()\n",
      "app.py": VIEW % ("from lib import load", "load(request.args['f'])")}),
    ("py imported instance", "sqli",
     {"svc.py": "class Store:\n    def get(self, k):\n        self.run('select ' + k)\n    def run(self, q):\n        cur.execute(q)\nstore = Store()\n",
      "app.py": VIEW % ("from svc import store", "store.get(request.args['k'])")},
     {"svc.py": "class Store:\n    def get(self, k):\n        self.run('select 1')\n    def run(self, q):\n        cur.execute(q)\nstore = Store()\n",
      "app.py": VIEW % ("from svc import store", "store.get(request.args['k'])")}),
    ("py inherited method", "deserialization",
     {"base.py": "import pickle\nclass Base:\n    def decode(self, b):\n        return pickle.loads(b)\n", "impl.py": "from base import Base\nclass Codec(Base):\n    pass\n",
      "app.py": VIEW % ("from impl import Codec", "Codec().decode(request.data)")},
     {"base.py": "import json\nclass Base:\n    def decode(self, b):\n        return json.loads(b)\n", "impl.py": "from base import Base\nclass Codec(Base):\n    pass\n",
      "app.py": VIEW % ("from impl import Codec", "Codec().decode(request.data)")}),
    ("py source in helper", "ssrf",
     {"inp.py": "from flask import request\ndef target():\n    return request.args['u']\n", "app.py": "import requests\nfrom inp import target\ndef view():\n    requests.get(target())\n"},
     {"inp.py": "from flask import request\ndef target():\n    return 'https://host.invalid/'\n", "app.py": "import requests\nfrom inp import target\ndef view():\n    requests.get(target())\n"}),
    ("py allow list in helper", "redirect",
     {"nav.py": "from flask import redirect\ndef to(u):\n    return redirect(u)\n", "app.py": VIEW % ("from nav import to", "return to(request.args['u'])")},
     {"nav.py": "from flask import redirect\ndef to(u):\n    if u not in ['/a', '/b']:\n        u = '/'\n    return redirect(u)\n",
      "app.py": VIEW % ("from nav import to", "return to(request.args['u'])")}),
    ("js require", "sqli",
     {"repo.js": JSDB % "`select ${name}`", "app.js": ROUTE % "req.query.n"},
     {"repo.js": "exports.find = (name, cb) => { db.query('select ?', [name], cb); };\n", "app.js": ROUTE % "req.query.n"}),
    ("js sanitised at caller", "sqli",
     {"repo.js": JSDB % "`select ${name}`", "app.js": ROUTE % "req.query.n"},
     {"repo.js": JSDB % "`select ${name}`", "app.js": ROUTE % "parseInt(req.query.n, 10)"}),
    ("js import, two hops", "ssrf",
     {"http.js": "export function get(u) { return fetch(u); }\n", "svc.js": "import { get } from './http';\nexport function preview(link) { const u = link.trim(); return get(u); }\n",
      "app.js": "import * as svc from './svc';\nrouter.post('/p', async (req, res) => { const { link } = req.body; res.send(await svc.preview(link)); });\n"},
     {"http.js": "export function get(u) { return fetch(u); }\n", "svc.js": "import { get } from './http';\nexport function preview(link) { return get('https://host.invalid/?q=' + link); }\n",
      "app.js": "import * as svc from './svc';\nrouter.post('/p', async (req, res) => { const { link } = req.body; res.send(await svc.preview(link)); });\n"}),
    ("js object from constructor", "nosqli",
     {"dao.js": "function Dao(db) { this.by = (t, cb) => { const q = () => ({ $where: `this.x > '${t}'` }); db.find(q(), cb); }; }\nmodule.exports = Dao;\n",
      "app.js": "const Dao = require('./dao');\nconst dao = new Dao(db);\napp.get('/x', (req, res) => { const { t } = req.query; dao.by(t, done); });\n"},
     {"dao.js": "function Dao(db) { this.by = (t, cb) => { const n = parseInt(t, 10); const q = () => ({ $where: `this.x > ${n}` }); db.find(q(), cb); }; }\nmodule.exports = Dao;\n",
      "app.js": "const Dao = require('./dao');\nconst dao = new Dao(db);\napp.get('/x', (req, res) => { const { t } = req.query; dao.by(t, done); });\n"}),
    ("js class method", "pathtraver",
     {"files.ts": "export class Files {\n  send (res: any, name: string) {\n    res.sendFile(path.resolve('d', name))\n  }\n}\n",
      "app.ts": "import { Files } from './files'\nconst files = new Files()\nrouter.get('/f', (req, res) => { files.send(res, req.params.f) })\n"},
     {"files.ts": "export class Files {\n  send (res: any, name: string) {\n    res.sendFile(path.resolve('d', path.basename(name)))\n  }\n}\n",
      "app.ts": "import { Files } from './files'\nconst files = new Files()\nrouter.get('/f', (req, res) => { files.send(res, req.params.f) })\n"}),
    ("js node http get from request", "ssrf",
     {"app.js": "const http = require('http');\napp.get('/x', (req, res) => { http.get(req.query.u, r => r.pipe(res)); });\n"},
     {"app.js": "const http = require('http');\napp.get('/x', (req, res) => { http.get('https://host.invalid/', r => r.pipe(res)); });\n"}),
    ("js https request and superagent from body", "ssrf",
     {"app.js": "const https = require('https');\nrouter.post('/x', async (req, res) => { https.request(req.body.u).end(); await superagent.get(req.body.v); });\n"},
     {"app.js": "const https = require('https');\nrouter.post('/x', async (req, res) => { https.request('https://host.invalid/').end(); await superagent.get('https://host.invalid/'); });\n"}),
]
# shapes this tool is known not to follow: counted as misses, so recall is not overstated
HARD = [
    ("py callback passed as value", "sqli",
     {"db.py": "def find(n):\n    cur.execute('select ' + n)\n", "app.py": "from flask import request\nimport db\ndef apply(f, v):\n    f(v)\ndef view():\n    apply(db.find, request.args['n'])\n"}),
    ("py attribute kept between calls", "sqli",
     {"app.py": "from flask import request\nclass Q:\n    def set(self):\n        self.n = request.args['n']\n    def go(self):\n        cur.execute('select ' + self.n)\n"}),
    ("py object passed in", "sqli",
     {"db.py": "class Db:\n    def find(self, n):\n        cur.execute('select ' + n)\n", "app.py": "from flask import request\ndef view(repo):\n    repo.find(request.args['n'])\n"}),
    ("js flow through return value", "ssrf",
     {"inp.js": "exports.target = (req) => req.query.u;\n", "app.js": "const inp = require('./inp');\napp.get('/x', (req, res) => { const u = inp.target(req); fetch(u); });\n"}),
    ("js package alias import", "sqli",
     {"repo.js": JSDB % "`select ${name}`", "app.js": "const repo = require('@app/repo');\napp.get('/u', (req, res) => { repo.find(req.query.n, done); });\n"}),
    ("js promise chain", "redirect",
     {"nav.js": "exports.go = (res, u) => { res.redirect(u); };\n", "app.js": "const nav = require('./nav');\napp.get('/x', (req, res) => { load(req.query.u).then(u => nav.go(res, u)); });\n"}),
]


def project(files):
    folder = tempfile.mkdtemp(prefix="vw-taint-")
    for name, text in files.items():
        path = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    return folder


def rules_deep(folder):
    found, problems, _ = taint.scan(folder, CODERULES, direct=True)
    assert not problems, problems
    return {f[2] for f in found}


def rules_single(folder):
    cr = taint.load_coderules(CODERULES)
    out = set()
    for base, _, names in os.walk(folder):
        for n in names:
            p = os.path.join(base, n)
            out |= {r for r, _, _ in cr.check_file(p, open(p, encoding="utf-8").read()) if r in taint.TAINT}
    return out


for label, scanner in (("vorwatch-coderules (file by file)", rules_single), ("vorwatch-taint", rules_deep)):
    start, tp, fp, fn, wrong = time.time(), 0, 0, 0, []
    for name, rule, bad, good in CASES:
        hit, false = rule in scanner(project(bad)), bool(scanner(project(good)))
        tp, fn, fp = tp + hit, fn + (not hit), fp + false
        wrong += ["miss: " + name] * (not hit) + ["false alarm: " + name] * false
    hard = sum(rule in scanner(project(bad)) for _, rule, bad in HARD)
    print("%s\n  main cases: TP %d FP %d FN %d, precision %.0f%%, recall %.0f%%" % (label, tp, fp, fn, 100 * tp / max(1, tp + fp), 100 * tp / (tp + fn)))
    print("  with the %d hard shapes: recall %d/%d = %.0f%%  (%.1f s)" % (len(HARD), tp + hard, len(CASES) + len(HARD), 100 * (tp + hard) / (len(CASES) + len(HARD)), time.time() - start))
    for w in wrong if scanner is rules_deep else []:
        print("  " + w)
