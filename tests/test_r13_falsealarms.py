"""Round 13 outside test: false alarms read on umami, koel and babybuddy, each with a dangerous twin that must still be
reported. Planted values are built here from pieces; none is real."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
V = "Zq8v" + "Lm2p" + "Rt9w"
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok, got=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)))
    if not ok:
        failed.append(name)


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)


def jsflow(files):
    d = tempfile.mkdtemp()
    try:
        write(d, files)
        res = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-jsflow")] + [os.path.join(d, f) for f in files],
                             capture_output=True, text=True, timeout=120)
        return {(os.path.basename(r.split("\t")[2].rsplit(":", 1)[0]), int(r.split("\t")[2].rsplit(":", 1)[1]))
                for r in res.stdout.splitlines() if r.startswith("FIND\t")}
    finally:
        shutil.rmtree(d)


def ci(files):
    """default-tier HIGH and MEDIUM findings of vorwatch-ci on a made-up folder: {(path, line, what)}"""
    d, out = tempfile.mkdtemp(), tempfile.mkdtemp()
    try:
        write(d, files)
        env = dict(os.environ, VORWATCH_CONFIG="/nonexistent", HOME=out)
        subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), d, "--out", out, "--fail-on", "NONE"], capture_output=True, text=True,
                       timeout=600, env=env)
        with open(os.path.join(out, "vorwatch-triage.json")) as f:
            got = json.load(f)["findings"]
        return {(e["path"], e.get("line"), e["what"]) for e in got if e["tier"] == "default" and e["sev"] in ("HIGH", "MEDIUM")}
    finally:
        shutil.rmtree(d)
        shutil.rmtree(out)


def has(found, path, line, word):
    return any(p == path and l == line and word in w for p, l, w in found)


app, s2, conf = load("vorwatch-appscan"), load("vorwatch-secrets2"), load("vorwatch-confscan")

# ---- JavaScript: new URL(<setting>).searchParams is not request input (umami src/lib/prisma.ts getSchema)
got = jsflow({"db.ts": "export function schema() {\n  const c = new URL(process.env.DATABASE_URL);\n  return c.searchParams.get('schema');\n}\n"
                       "export async function q(db) {\n  await db.$executeRawUnsafe(`SET search_path TO \"${schema()}\";`);\n}\n",
              "route.ts": "export async function GET(request: Request) {\n  const url = new URL(request.url);\n"
                          "  const s = url.searchParams.get('schema');\n  await db.$executeRawUnsafe(`SET search_path TO \"${s}\";`);\n}\n",
              "page.js": "const q = new URL(window.location.href);\nconst next = q.searchParams.get('next');\nlocation.assign(next);\n"})
report("URL made from a setting: its searchParams are not input", ("db.ts", 6) not in got, got)
report("twin: URL made from the request is still input", ("route.ts", 4) in got, got)
report("twin: URL made from the address bar is still input", ("page.js", 3) in got, got)

got = jsflow({"koa.js": "app.use(async (ctx) => {\n  const u = new URL(ctx.href);\n  db.query('SELECT ' + u.searchParams.get('a'));\n});\n",
              "loc.js": "const u = new URL(location);\ndocument.body.innerHTML = u.searchParams.get('next');\n"})
report("twin: URL made from Koa's ctx.href is still input", ("koa.js", 3) in got, got)
report("twin: URL made from location is still input", ("loc.js", 2) in got, got)

# ---- JavaScript: a service worker hears "message" only from its own site's pages (koel service-worker.ts)
got = jsflow({"sw.js": "self.addEventListener('install', () => self.skipWaiting());\nself.addEventListener('message', (event) => {\n"
                       "  const { sourceUrl } = event.data;\n  event.waitUntil(fetch(sourceUrl));\n});\n",
              "page.js": "window.addEventListener('message', (event) => {\n  const { sourceUrl } = event.data;\n  fetch(sourceUrl);\n});\n",
              "worker.js": "self.addEventListener('message', (event) => {\n  fetch(event.data.url);\n});\n"})
report("service worker message is not outside input", ("sw.js", 4) not in got, got)
report("twin: a page's message listener still hears any site", ("page.js", 3) in got, got)
report("twin: a worker that does not look like a service worker is still read as before", ("worker.js", 2) in got, got)

# ---- PHP: Laravel where(array) binds every value (koel app/Repositories/Repository.php)
PHP = {"composer.json": "{}\n",
       "app/Repositories/Repo.php": "<?php\nnamespace App\\Repositories;\nclass Repo {\n"
       "    public function findOneBy(array $params) { return Song::query()->where($params)->first(); }\n"
       "    public function byCond(string $cond) { return Song::query()->where($cond)->first(); }\n"
       "    public function byLit($id) { return Song::query()->where(['id' => $id])->first(); }\n}\n",
       "app/Http/Controllers/SongController.php": "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Repositories\\Repo;\n"
       "use Illuminate\\Http\\Request;\nclass SongController {\n    public function show(Request $request, Repo $repo) {\n"
       "        $id = $request->input('id');\n        $a = $repo->findOneBy(['id' => $id]);\n        $b = $repo->byLit($id);\n"
       "        $c = $repo->byCond(\"id = \" . $id);\n        $qb->where(\"u.name = '\" . $request->input('n') . \"'\");\n"
       "        return [$a, $b, $c];\n    }\n}\n",
       "routes/web.php": "<?php\nuse App\\Http\\Controllers\\SongController;\nRoute::get('/s', [SongController::class, 'show']);\n",
       # ---- compose: ${NAME:?message} is a variable, ${NAME:-value} writes a value (umami docker-compose.yml)
       "docker-compose.yml": "services:\n  app:\n    environment:\n      APP_SECRET: ${APP_SECRET:?Set APP_SECRET in .env}\n"
       "      OTHER: ${API_TOKEN:-%s}\n  db:\n    environment: { DB_PASSWORD: %s }\n" % (V, V[::-1]),
       # ---- secrets: a translation table named for its locale; Django's tests.py (umami intl, babybuddy api/tests.py)
       "public/intl/messages/fi-FI.json": "{\n" + "".join('  "word-%s": "Sana %s",\n' % (c, c.upper()) for c in "abcdefghijklmnopqrstuvwxyz") +
       '  "password": "Salasana",\n  "zz": "Loppu"\n}\n',
       "public/intl/messages/de-DE.json": "{\n" + "".join('  "word-%s": "Wort %s",\n' % (c, c.upper()) for c in "abcdefghijklmnopqrstuvwxyz") +
       '  "password": "%s",\n  "zz": "Ende"\n}\n' % V,
       "api/tests.py": "def test_login(self):\n    self.client.login(username='caregiver', password='caregiver')\n",
       "api/settings.py": "DATABASE = {'USER': 'app', 'password': '%s'}\n" % V,
       # ---- environment: a read inside a comment, and a read that only asks whether the setting is there (umami)
       "package.json": '{"name": "x", "dependencies": {"express": "4.0.0"}}\n',
       "server.js": "/**\n * const c = new C({ apiKey: process.env.DOC_API_KEY });\n */\n"
                    "if (process.env.GEO_LICENSE_KEY) {\n  u = `k=${process.env.GEO_LICENSE_KEY}`;\n}\n"
                    "if (!process.env.SIGN_SECRET) { console.log('none'); }\njwt.sign(p, process.env.SIGN_SECRET);\n"}
found = ci(PHP)
report("Laravel where(array param) is not a query string", not has(found, "app/Repositories/Repo.php", 4, "database query"), sorted(found))
report("Laravel where(['id' => $id]) is not a query string", not has(found, "app/Repositories/Repo.php", 6, "database query"), sorted(found))
report("twin: where($cond) built from input in a helper is reported", has(found, "app/Repositories/Repo.php", 5, "database query"), sorted(found))
report("twin: Doctrine-style where(\"... '\" . input) is reported", has(found, "app/Http/Controllers/SongController.php", 11, "database query"), sorted(found))
report("compose ${NAME:?message} is not a written secret", not has(found, "docker-compose.yml", 4, "compose"), sorted(found))
report("twin: compose ${NAME:-value} default is a written secret", has(found, "docker-compose.yml", 5, "compose"), sorted(found))
report("twin: compose flow map secret is reported", has(found, "docker-compose.yml", 7, "compose"), sorted(found))
report("locale-named translation table label is not a secret", not any(p.endswith("fi-FI.json") for p, _, _ in found), sorted(found))
report("twin: a random value in a locale table is still a secret", any(p.endswith("de-DE.json") for p, _, _ in found), sorted(found))
report("Django tests.py password is not a default-tier secret", not any(p == "api/tests.py" for p, _, _ in found), sorted(found))
report("twin: settings.py password is still a secret", any(p == "api/settings.py" for p, _, _ in found), sorted(found))
envs = [w for p, l, w in found if "read with no fallback" in w]
report("an environment read in a doc comment is not a read", not any("DOC_API_KEY" in w for w in envs), envs)
report("a setting the code asks about first is not read with no fallback", not any("GEO_LICENSE_KEY" in w for w in envs), envs)
report("twin: !process.env.X then use is still read with no fallback", any("SIGN_SECRET" in w for w in envs), envs)

# ---- unit level: the reads and their fallbacks
reads = dict(app.code_reads("e.py", 'if os.getenv("DB_PASSWORD"):\n    p = os.getenv("DB_PASSWORD")\nk = os.environ["SECRET_KEY"]\n'))
report("python: if os.getenv(X): marks X as optional", reads.get("DB_PASSWORD") == app.NAMED_NONE, reads)
report("twin: python os.environ[X] has no fallback", reads.get("SECRET_KEY") == app.NO, reads)
report("confscan: ${X:?msg} is not a pair", not list(conf.secret_pairs("A: ${APP_SECRET:?Set it}\n", r"(?:(?<!\$)\{|,)[ \t]*[\"']?([A-Za-z_]\w*)[\"']?[ \t]*:[ \t]*[\"']?([^\s,\"'}]+)", "c-secret")))

print("%d failed" % len(failed) if failed else "all passed")
sys.exit(1 if failed else 0)
