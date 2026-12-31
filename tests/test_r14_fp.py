"""Round 14 outside test: false alarms read on linkwarden, paperless-ngx, maybe, filebrowser and Bonfire2, each with
the dangerous twin (a real flaw of the same shape) that must still be reported. Planted values are built here from
pieces; none is real."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
V = "Zq8v" + "Lm2p" + "Rt9w" + "Kx4s"
failed = []


def report(name, ok, got=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (sorted(got) if isinstance(got, set) else got,)))
    if not ok:
        failed.append(name)


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o644)


def ci(files):
    """vorwatch-ci on a made-up folder: {(tier, sev, path, line, what)} of HIGH and MEDIUM findings"""
    d, out = tempfile.mkdtemp(), tempfile.mkdtemp()
    try:
        write(d, files)
        for base, dirs, _ in os.walk(d):
            os.chmod(base, 0o755)        # the env-file check asks whether every account can reach the file
        env = dict(os.environ, VORWATCH_CONFIG="/nonexistent", HOME=out)
        subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ci"), d, "--out", out, "--fail-on", "NONE"], capture_output=True, text=True,
                       timeout=900, env=env)
        with open(os.path.join(out, "vorwatch-triage.json")) as f:
            got = json.load(f)["findings"]
        return {(e["tier"], e["sev"], e["path"], e.get("line") or 0, e["what"]) for e in got if e["sev"] in ("HIGH", "MEDIUM")}
    finally:
        shutil.rmtree(d)
        shutil.rmtree(out)


def has(found, path, word, line=None, tier="default"):
    return any(t == tier and p == path and (line is None or l == line) and word in w for t, s, p, l, w in found)


JS_READ = "const jwt = require('jsonwebtoken');\nmodule.exports = (t) => jwt.verify(t, process.env.JWT_SECRET);\n"
FILES = {
    # ---- env: compose hands the environment to a .env the operator brings (linkwarden docker-compose.yml)
    "lw/package.json": "{}\n", "lw/index.js": JS_READ, "lw/.env.sample": "JWT_SECRET=\n",
    "lw/docker-compose.yml": "services:\n  app:\n    build: .\n    env_file: .env\n",
    # twin: compose with no env_file runs the program with nothing set
    "nf/package.json": "{}\n", "nf/index.js": JS_READ, "nf/docker-compose.yml": "services:\n  app:\n    build: .\n",
    # twin: the operator's .env is here and leaves the secret out
    "ef/package.json": "{}\n", "ef/index.js": JS_READ, "ef/.env": "OTHER=1\n",
    "ef/docker-compose.yml": "services:\n  app:\n    build: .\n    env_file: .env\n",
    # ---- env: python-dotenv loads paperless.conf at start; the committed .env only names the Compose project
    "pp/pyproject.toml": "[project]\nname='x'\n", "pp/.env": "COMPOSE_PROJECT_NAME=pp\n", "pp/Dockerfile": "FROM python:3\n",
    "pp/settings.py": "import os\nfrom dotenv import load_dotenv\nload_dotenv('../pp.conf')\nKEY = os.environ['APP_SECRET_KEY']\n",
    # twin: a .env with a setting of the program is the program's environment
    "pq/pyproject.toml": "[project]\nname='x'\n", "pq/.env": "COMPOSE_PROJECT_NAME=pq\nDEBUG_LEVEL=1\n", "pq/Dockerfile": "FROM python:3\n",
    "pq/settings.py": "import os\nfrom dotenv import load_dotenv\nload_dotenv()\nKEY = os.environ['APP_SECRET_KEY']\n",
    # ---- Python: pathvalidate.sanitize_filename leaves one name (paperless-ngx documents/views.py PostDocumentView)
    "py/views.py": "import pathvalidate\nfrom pathlib import Path\nfrom pathvalidate import sanitize_filename\n"
                   "from rest_framework.generics import GenericAPIView\nfrom django.db import connection\n\n"
                   "class Up(GenericAPIView):\n    def post(self, request):\n        name = request.data.get('name')\n"
                   "        p = Path('/srv/scratch') / Path(pathvalidate.sanitize_filename(name))\n"
                   "        with p.open('wb') as f:\n            f.write(b'x')\n"
                   "        q = Path('/srv/scratch') / sanitize_filename(name)\n        q.write_bytes(b'x')\n"
                   "        r = Path('/srv/scratch') / Path(name)\n        r.write_bytes(b'x')\n"
                   "        connection.cursor().execute(\"select 1 from t where n = '\" + sanitize_filename(name) + \"'\")\n",
    # ---- JavaScript: fetch from a list of addresses that each name a fixed host (linkwarden api/v1/getFavicon)
    "js/fav.ts": "async function fetchImage(src) {\n  const r = await fetch(src, { method: 'GET' });\n  return r;\n}\n"
                 "export default async function handler(req, res) {\n  const u = new URL(String(req.query.url));\n"
                 "  const sources = [`https://icons.example.org/ip3/${u.hostname}.ico`, `https://g.example.org/f?u=${encodeURIComponent(u.origin)}`];\n"
                 "  for (const src of sources) await fetchImage(src);\n}\n",
    # twin: a list that holds the input itself
    "js/bad.ts": "async function fetchImage(src) {\n  const r = await fetch(src);\n  return r;\n}\n"
                 "export default async function handler(req, res) {\n  const sources = [req.query.url, 'https://a.example.org/b'];\n"
                 "  for (const src of sources) await fetchImage(src);\n}\n",
    # twin (a miss before this round): a same-named variable built from https://host/ elsewhere hid the input
    "js/stale.ts": "export async function one(req, res) {\n  const src = `https://icons.example.org/ip3/${req.query.h}.ico`;\n  await fetch(src);\n}\n"
                   "export async function two(req, res) {\n  const { src } = req.query;\n  await fetch(src);\n}\n"
                   "export async function three(req, res) {\n  await go(req.query.u);\n}\n"
                   "async function go(src) {\n  await fetch(src);\n}\n"
                   "export async function four(req, res) {\n  for (const src of [req.query.v]) await fetch(src);\n}\n",
    # ---- Ruby: Rails 7.0+ defaults refuse redirect_to another host (maybe accountable_resource.rb)
    "r8/Gemfile": "source 'https://rubygems.org'\n",
    "r8/config/application.rb": "config.load_defaults 7.2\nconfig.action_controller.raise_on_open_redirects = true\n",
    "r8/app/controllers/x_controller.rb": "class XController < ApplicationController\n  def create\n    redirect_to params[:to], allow_other_host: false\n  end\nend\n",
    "r7/Gemfile": "source 'https://rubygems.org'\n",
    "r7/config/application.rb": "module A\n  class Application < Rails::Application\n    config.load_defaults 7.2\n  end\nend\n",
    "r7/app/controllers/x_controller.rb": "class XController < ApplicationController\n  def create\n"
                                          "    redirect_to params[:return_to].presence || root_path\n  end\n  def b\n"
                                          "    redirect_to params[:to], allow_other_host: true\n  end\nend\n",
    # twin: Rails 6.1 defaults let it go anywhere
    "r6/Gemfile": "source 'https://rubygems.org'\n",
    "r6/config/application.rb": "module A\n  class Application < Rails::Application\n    config.load_defaults 6.1\n  end\nend\n",
    "r6/app/controllers/x_controller.rb": "class XController < ApplicationController\n  def create\n"
                                          "    redirect_to params[:return_to].presence || root_path\n  end\nend\n",
    # twin: 7.2, but the application turns the refusal off
    "ro/Gemfile": "source 'https://rubygems.org'\n",
    "ro/config/application.rb": "module A\n  class Application < Rails::Application\n    config.load_defaults 7.2\n"
                                "    config.action_controller.raise_on_open_redirects = false\n  end\nend\n",
    "ro/app/controllers/x_controller.rb": "class XController < ApplicationController\n  def create\n"
                                          "    redirect_to params[:return_to].presence || root_path\n  end\nend\n",
    # ---- Go: a reply typed application/octet-stream is not read as a page (filebrowser http/resource.go)
    "go/go.mod": "module x\n\ngo 1.21\n",
    "go/a.go": "package main\n\nimport (\n\t\"io\"\n\t\"net/http\"\n\t\"os\"\n)\n\n"
               "var h = func(w http.ResponseWriter, r *http.Request) {\n\tf, _ := os.Open(\"/srv/\" + r.URL.Query().Get(\"f\"))\n"
               "\tdata, _ := io.ReadAll(f)\n\tw.Header().Set(\"Content-Type\", \"application/octet-stream\")\n"
               "\tw.WriteHeader(http.StatusOK)\n\tw.Write(data)\n}\n\n"
               "func bad(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set(\"Content-Type\", \"application/octet-stream\")\n"
               "\tn := r.FormValue(\"n\")\n\tw.Header().Set(\"Content-Type\", \"text/html\")\n\tw.Write([]byte(\"<b>\" + n))\n}\n\n"
               "func bad3(w http.ResponseWriter, r *http.Request) {\n\tn := r.FormValue(\"n\")\n\tif n == \"\" { w.Header().Set(\"Content-Type\", \"application/json\") }\n\tw.Write([]byte(\"<b>\" + n))\n}\n\n"
               "func bad2(w http.ResponseWriter, r *http.Request) {\n\tn := r.FormValue(\"n\")\n\tw.Write([]byte(\"<b>\" + n))\n}\n",
    # ---- secrets: e2e folders and *Fixtures files (paperless src-ui/e2e/backend.py, linkwarden nextAuthTokenFixtures.ts)
    "sec/e2e/backend.py": "admin = make_user(username='playwright', password='playwright')\n",
    "sec/lib/nextAuthTokenFixtures.ts": "export const FIXTURE_SECRET = '%s';\n" % V,
    # twin: the same line in program code
    "sec/src/backend.py": "admin = make_user(username='playwright', password='playwright')\n",
    # ---- env file readable by everyone: change-me is a placeholder (paperless docker/compose/docker-compose.env)
    "envf/docker-compose.env": "# set this\nPAPERLESS_SECRET_KEY=change-me\n",
    # twin: a value that is not a placeholder
    "envg/docker-compose.env": "PAPERLESS_SECRET_KEY=%s\n" % V,
    # ---- compose and the secret search on one line: one finding (paperless docker-compose.mariadb.yml)
    "dup/docker-compose.yml": "services:\n  db:\n    image: mariadb\n    environment:\n      MARIADB_PASSWORD: %s\n      MARIADB_ROOT_PASSWORD: %s\n" % (V, V[::-1]),
}

got = ci(FILES)
J = "JWT_SECRET is read with no fallback"
report("env: compose env_file the operator brings: extra tier", has(got, "lw", J, tier="extra") and not has(got, "lw", J), got)
report("twin: compose with no env_file: default HIGH", has(got, "nf", J), got)
report("twin: the operator's .env without it: default HIGH", has(got, "ef", J), got)
K = "APP_SECRET_KEY is read with no fallback"
report("env: dotenv loads a file not here, .env holds only COMPOSE_*: extra tier", has(got, "pp", K, tier="extra") and not has(got, "pp", K), got)
report("twin: a .env that sets a program setting: default HIGH", has(got, "pq", K), got)
report("pathvalidate.sanitize_filename: no file-path HIGH", not has(got, "py/views.py", "file path", 11) and not has(got, "py/views.py", "file path", 14), got)
report("twin: the same path without it: HIGH", has(got, "py/views.py", "file path", 16), got)
report("twin: sanitize_filename does not make SQL safe", has(got, "py/views.py", "database query", 17), got)
report("fetch from a list of fixed-host addresses: no SSRF", not any(p == "js/fav.ts" for t, s, p, l, w in got), got)
report("twin: a list that holds the input: SSRF", has(got, "js/bad.ts", "loads", 2), got)
report("twin: destructured input reaches fetch (any reader)", has(got, "js/stale.ts", "", 7), got)
# the JavaScript reader alone: a same-named variable built from https://host/ elsewhere in the file hid these before
d = tempfile.mkdtemp()
try:
    write(d, {"stale.ts": FILES["js/stale.ts"], "fav.ts": FILES["js/fav.ts"]})
    res = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-jsflow"), os.path.join(d, "stale.ts"), os.path.join(d, "fav.ts")],
                         capture_output=True, text=True, timeout=120)
    js = {(os.path.basename(r.split("\t")[2].rsplit(":", 1)[0]), int(r.split("\t")[2].rsplit(":", 1)[1]))
          for r in res.stdout.splitlines() if r.startswith("FIND\t")}
finally:
    shutil.rmtree(d)
report("jsflow: destructured input no longer hidden by a same-named fixed-host variable", ("stale.ts", 7) in js, js)
report("jsflow: nor a parameter", ("stale.ts", 13) in js, js)
report("jsflow: nor a for-of variable", ("stale.ts", 16) in js, js)
report("jsflow: the fixed-host list is quiet", not any(f == "fav.ts" for f, _ in js), js)
report("Rails 7.2 redirect_to params: not reported", not has(got, "r7/app/controllers/x_controller.rb", "redirect", 3), got)
report("Rails 7.2 with the refusal written out: not reported", not has(got, "r8/app/controllers/x_controller.rb", "redirect"), got)
report("twin: allow_other_host: true is still reported", has(got, "r7/app/controllers/x_controller.rb", "redirect", 6), got)
report("twin: Rails 6.1 defaults: reported", has(got, "r6/app/controllers/x_controller.rb", "redirect", 3), got)
report("twin: raise_on_open_redirects = false: reported", has(got, "ro/app/controllers/x_controller.rb", "redirect", 3), got)
report("Go octet-stream reply: no page finding", not has(got, "go/a.go", "page", 14), got)
report("twin: type set back to text/html: reported", has(got, "go/a.go", "page", 21), got)
report("twin: a type set only in a one-line if: reported", has(got, "go/a.go", "page", 27), got)
report("twin: no type set: reported", has(got, "go/a.go", "page", 32), got)
report("e2e folder: not a default-tier secret", not has(got, "sec/e2e/backend.py", "secret"), got)
report("*Fixtures file: not a default-tier secret", not has(got, "sec/lib/nextAuthTokenFixtures.ts", "secret"), got)
report("twin: the same line in src/: MEDIUM", has(got, "sec/src/backend.py", "secret", 1), got)
report("env file with change-me only: not reported", not has(got, "envf/docker-compose.env", "readable"), got)
# file modes say nothing on Windows, so the check does not run there
report("twin: env file with a real-looking value: reported (never on Windows)",
       has(got, "envg/docker-compose.env", "readable") == (os.name == "posix"), got)
dup = [x for x in got if x[0] == "default" and x[2] == "dup/docker-compose.yml"]
report("compose and secret search on one line: one finding a line", sorted(l for _, _, _, l, _ in dup) == [5, 6], dup)

# ---- PHP: CodeIgniter 4 hands route segments to controller method parameters (a miss before this round)
CI4 = {"spark": "#!/usr/bin/env php\n", "composer.json": '{"require": {"codeigniter4/framework": "^4.4"}}\n',
       "app/Config/Routes.php": "<?php\n$routes->get('users/(:segment)', 'Users::name/$1');\n",
       "app/Controllers/Users.php": "<?php\nnamespace App\\Controllers;\n\nclass Users extends BaseController\n{\n"
       "    public function name($name)\n    {\n        $db = \\Config\\Database::connect();\n"
       "        return $db->query(\"SELECT * FROM users WHERE name = '\" . $name . \"'\")->getResultArray();\n    }\n"
       "    public function byId(int $id)\n    {\n        $db = \\Config\\Database::connect();\n"
       "        return $db->query('SELECT * FROM users WHERE id = ' . $id)->getResultArray();\n    }\n}\n",
       "app/Controllers/Helper.php": "<?php\nnamespace App\\Lib;\n\nclass Helper extends BaseController\n{\n"
       "    public function name($name)\n    {\n        $db = \\Config\\Database::connect();\n"
       "        return $db->query(\"SELECT * FROM users WHERE name = '\" . $name . \"'\")->getResultArray();\n    }\n}\n"}
got = ci(CI4)
report("CodeIgniter 4: a route segment built into SQL is a default HIGH", has(got, "app/Controllers/Users.php", "database query", 9), got)
report("CodeIgniter 4: an int parameter is not", not has(got, "app/Controllers/Users.php", "database query", 14), got)
report("a class outside App\\Controllers is not read as a CodeIgniter 4 controller", not has(got, "app/Controllers/Helper.php", "database query", 9), got)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
