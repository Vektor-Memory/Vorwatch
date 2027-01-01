"""Vulnerable and clean fixtures for every code rule. Run: python test_coderules.py"""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "vorwatch-coderules")
loader = importlib.machinery.SourceFileLoader("cr", path)
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("cr", loader))
loader.exec_module(cr)

CP = "const { exec, spawn } = require('child_process');\n"
BAD = [
    ("env-compare", "a.js", "if (req.query.k === process.env.ADMIN_KEY) ok();"),
    ("env-compare", "a.js", "if (process.env['API_TOKEN'] != given) no();"),
    ("env-compare", "a.py", "if request.headers.get('x') != os.environ.get('API_TOKEN'):\n    no()"),
    ("injection", "b.js", CP + "const { host } = req.body;\nexec('ping ' + host);"),
    ("injection", "b.js", CP + "const h = req.query.h;\nexec(`ping ${h}`);"),
    ("injection", "b.js", CP + "spawn(`ls ${req.params.d}`, { shell: true });"),
    ("injection", "b.js", "eval(req.body.code);"),
    ("injection", "b.py", "h = request.args.get('h')\nsubprocess.run(f'ping {h}', shell=True)"),
    ("injection", "b.py", "eval(request.form['x'])"),
    ("crypto", "b.py", "from Crypto.Cipher import DES\nc = DES.new(k, DES.MODE_ECB)"),
    ("crypto", "b.js", "const c = crypto.createCipheriv('aes-128-ecb', key, null);"),
    ("weakrand", "b.js", "const resetToken = Math.random().toString(36);"),
    ("weakrand", "b.js", "let session = { id: Math.random() };"),
    ("admin", "c.js", "router.post('/api/admin/delete', async (req, res) => { await wipe(req.body.id); res.end(); });"),
    ("admin", "c.py", "@router.get('/admin/stats')\nasync def stats():\n    return all()"),
    ("webhook", "d.js", "router.post('/stripe-webhook', express.json(), async (req, res) => { await fulfil(req.body); res.sendStatus(200); });"),
    ("webhook", "d.py", "@app.route('/hooks/pay', methods=['POST'])\ndef pay():\n    ship(request.json)\n    return ''"),
]
CLEAN = [
    ("a.js", "if (!process.env.ADMIN_KEY) throw new Error('unset');\nif (k !== process.env.ADMIN_KEY) no();"),
    ("a.js", "if (process.env.ADMIN_KEY && k === process.env.ADMIN_KEY) ok();"),
    ("a.js", "if (k !== (process.env.ADMIN_KEY || crypto.randomUUID())) no();"),
    ("a.js", "if (process.env.API_KEY !== undefined) use();\nif (process.env.NODE_ENV === 'production') x();"),
    ("a.js", "// if (k !== process.env.ADMIN_KEY) old"),
    ("a.py", "if not os.getenv('API_TOKEN'):\n    exit()\nif k != os.getenv('API_TOKEN'):\n    no()"),
    ("b.js", CP + "exec('uptime');\nconst n = Number(req.query.n);\nexec(`head -n ${n} f`);"),
    ("b.js", CP + "const h = req.query.h;\nif (!/^[a-z]+$/.test(h)) return;\nexec('ping ' + h);"),
    ("b.js", "const m = /a/.exec(req.query.q);\ndb.exec(`select 1`);"),
    ("b.js", CP + "spawn('ping', [req.query.h]);"),
    ("b.py", "subprocess.run(['ping', request.args['h']])\nos.system('ping ' + shlex.quote(request.args['h']))"),
    ("c.js", "app.use(requireAuth);\napp.get('/admin', (req, res) => res.send(page));"),
    ("c.js", "router.get('/admin', (req, res) => { if (!req.session.user) return res.sendStatus(401); res.send(page) });"),
    ("c.js", "router.get('/admin/users', ensureLoggedIn, listUsers);"),
    ("c.js", "app.get('/admin/login', (req, res) => res.send(form));"),
    ("c.py", "@app.route('/admin')\n@login_required\ndef a():\n    return x()"),
    ("d.js", "app.post('/webhook', (req, res) => { if (!verifySignature(req)) return res.sendStatus(401); run(req.body); });"),
    ("d.js", "app.get('/webhooks', (req, res) => res.json(list()));"),
    ("d.py", "@app.post('/webhook')\ndef h():\n    stripe.Webhook.construct_event(request.data, sig, s)"),
]
FL = "from flask import request\n"
DEF = FL + "def f():\n    v = request.form.get('v')\n    "
ROUTE = FL + "@app.route('/a/<name>')\ndef f(name):\n    "
BAD += [
    ("sqli", "e.py", DEF + "q = f\"select * from u where n='{v}'\"\n    cur.execute(q)"),
    ("injection", "typed.ts", "import {exec} from 'child_process'\nconst h: string = req.query.h as string; exec(\"ping \" + h)"),
    ("sqli", "e.js", "let c: any = req.query.q ?? ''\nmodels.sequelize.query(`SELECT * FROM p WHERE n LIKE '%${c}%'`)"),
    ("nosqli", "e.js", "db.c.find({ $where: \"this.p == \" + id })"),
    ("pathtraver", "e.py", DEF + "p = pathlib.Path('/d') / v\n    p.read_text()"),
    ("pathtraver", "e.js", "return ({ params }: Request, res: Response) => { const file = params.file\n res.sendFile(path.resolve('ftp/', file)) }"),
    ("pathtraver", "f.py", "from fastapi.responses import FileResponse\nfrom fastapi import Request\n@app.get('/f')\nasync def f(request: Request):\n    return FileResponse(request.query_params['f'])"),
    ("pathtraver", "f.py", "import aiofiles\nfrom fastapi import Request\n@app.get('/f')\nasync def f(request: Request):\n    async with aiofiles.open(request.query_params['f']) as h:\n        return await h.read()"),
    ("pathtraver", "g.js", "const fsp = require('fs/promises');\napp.get('/g', async (req, res) => { res.send(await fsp.readFile(req.query.f)); });"),
    ("pathtraver", "g.js", "app.get('/g', async (req, res) => { res.send(await require('fs/promises').readFile(req.params.p)); });"),
    ("pathtraver", "g.js", "app.get('/g', async (req, res) => { const h = await fs.promises.open(req.query.f); res.send(h); });"),
    ("xpathi", "e.py", DEF + "elementpath.select(root, '//a[@n=' + v + ']')"),
    ("ldapi", "e.py", "import ldap\n" + DEF + "c.search_s('o=x', 2, '(uid=%s)' % v)"),
    ("xss", "e.py", ROUTE + "out = ''\n    out += f'<b>{name}</b>'\n    return out"),
    ("redirect", "e.js", "res.redirect(req.query.to)"),
    ("ssrf", "e.js", "const url = req.query.url + req.query.s;\nneedle.get(url, cb)"),
    ("deserialization", "e.py", DEF + "yaml.load(v, Loader=yaml.Loader)"),
    ("xxe", "e.py", DEF + "p = xml.sax.make_parser()\n    p.setFeature(xml.sax.handler.feature_external_ges, True)\n    xml.dom.minidom.parseString(v, p)"),
    ("trustbound", "e.py", DEF + "flask.session[v] = '1'"),
    ("weakrand", "e.py", "import random\nsession_id = str(random.randint(1, 9))"),
    ("hash", "e.py", "import hashlib\nh = hashlib.new('sha1')"),
    ("securecookie", "e.py", "resp.set_cookie('a', v, secure=False)"),
    ("injection", "e.py", DEF + "a = ['sh', '-c']\n    a.append(f'echo {v}')\n    subprocess.run(a)"),
    ("injection", "e.py", DEF + "subprocess.run(['sh', '-c', 'ping ' + v])"),
    ("injection", "e.py", DEF + "subprocess.run(['bash', '-c', f'echo {v}'])"),
    ("injection", "e.js", "const { spawn } = require('child_process');\nconst h = req.query.h;\nspawn('sh', ['-c', 'ping ' + h]);"),
    ("injection", "e.js", "const { execFile } = require('child_process');\nconst h = req.query.h;\nexecFile('bash', ['-c', 'ping ' + h]);"),
    ("injection", "e.py", DEF + "d = {}\n    d['k'] = v\n    n = 106\n    x = 'safe' if 7 * 18 + n > 500 else d['k']\n    os.system(x)"),
    ("injection", "e.py", DEF + "d = {}\n    for i in v:\n        d['k'] = d\n    d['v'] = v\n    os.system(d['v'])"),
    ("injection", "e.py", "import os\ndef sh(c):\n    os.system('x ' + c)\n" + DEF + "sh(v)"),
    ("injection", "e.py", "import os\nclass W:\n    def __init__(self, r):\n        self.r = r\n    def get(self):\n        return self.r.args.get('a')\n" + DEF + "os.system(W(request).get())"),
]
CLEAN += [
    ("e.py", DEF + "cur.execute('select * from u where n=?', (v,))"),
    ("e.py", "def send(request):\n    open(request.url)"),
    ("h.py", "from fastapi.responses import FileResponse\n@app.get('/f')\nasync def f():\n    return FileResponse('static/logo.png')"),
    ("h.js", "const fsp = require('fs/promises');\napp.get('/g', async (req, res) => { res.send(await fsp.readFile('static/logo.png')); });"),
    ("e.py", DEF + "if '../' in v:\n        return 'no'\n    open('/d/' + v)"),
    ("e.py", DEF + "p = (base / v).resolve()\n    if not str(p).startswith(str(base)):\n        return 'no'\n    p.read_text()"),
    ("e.py", DEF + "u = urllib.parse.urlparse(v)\n    if u.netloc not in ['a.example']:\n        return 'no'\n    return redirect(v)"),
    ("e.py", DEF + "lst = []\n    lst.append('safe')\n    lst.append(v)\n    lst.pop(0)\n    lst.append('x')\n    os.system(lst[1])"),
    ("e.py", DEF + "c = configparser.ConfigParser()\n    c.set('s', 'a', 'x')\n    c.set('s', 'b', v)\n    eval(c.get('s', 'a'))"),
    ("e.py", DEF + "n = 86\n    if 7 * 42 - n > 200:\n        x = 'fixed'\n    else:\n        x = v\n    exec(x)"),
    ("e.py", "import os\nclass W:\n    def __init__(self, r):\n        self.r = r\n    def get(self):\n        return 'fixed'\n" + DEF + "os.system(W(request).get())"),
    ("e.py", "import os\ndef sh(c):\n    os.system('x ' + c)\n" + DEF + "sh('uptime')"),
    ("e.py", DEF + "subprocess.run(['ping', v])"),
    ("e.py", DEF + "subprocess.run(['sh', '-c', 'uptime'])"),
    ("e.js", "const { spawn } = require('child_process');\nconst h = req.query.h;\nspawn('ping', [h]);"),
    ("e.js", "const { execFile } = require('child_process');\nconst h = req.query.h;\nexecFile('sh', ['-c', 'uptime']);"),
    ("e.py", ROUTE + "return f'{html.escape(name)}'"),
    ("e.py", ROUTE + "return jsonify(name=name)"),
    ("e.py", "import hashlib\ndef cache_key(s):\n    return hashlib.md5(s).hexdigest()"),
    ("e.py", "import hashlib\nh = hashlib.md5(b, usedforsecurity=False)"),
    ("e.py", "import random\ndelay = random.random()"),
    ("e.py", "import secrets\ntoken = secrets.token_hex(16)"),
    ("e.js", "db.query('select ?', [req.query.a])"),
    ("e.js", "res.redirect('/u/' + req.query.id)"),
    ("e.js", "const etag = crypto.createHash('md5').update(body)"),
    ("e.js", "fetch('/api/items/' + req.query.id)"),
    ("e.js", "const jitter = Math.random() * 40;"),
    ("e.js", "const token = crypto.randomBytes(16).toString('hex');"),
    ("e.js", "const c = crypto.createCipheriv('aes-256-gcm', key, iv);"),
    ("e.py", "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_GCM, nonce=n)"),
    ("e.py", "import random\ndelay = random.random() * 3"),
    ("e.js", "const footPosition = Math.random() * 40;"),
]
failed = 0
for rule, name, code in BAD:
    ok = any(r == rule for r, _, _ in cr.check_file(name, code + "\n"))
    failed += not ok
    print(("pass  " if ok else "FAIL  ") + "flags %s: %r" % (rule, code[-60:]))
for name, code in CLEAN:
    got = list(cr.check_file(name, code + "\n"))
    failed += bool(got)
    print(("FAIL  " if got else "pass  ") + "quiet: %r %s" % (code[-60:], got or ""))
problem = cr.self_test()
failed += bool(problem)
print(("FAIL  " + problem) if problem else "pass  built-in canaries")
print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
