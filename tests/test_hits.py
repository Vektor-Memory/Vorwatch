#!/usr/bin/env python3
"""vorwatch hits: planted apps in seven frameworks and planted web logs, with look-alike routes that must not count.
Invented data, no network, nothing from the apps is run."""
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG = "WEAK"        # marks the line a finding points at
DOTS = "..%2f..%2fetc%2fpasswd"
SQL = "1%27%20or%20%271%27=%271"
CANARY = "k9Tq" + "2mZp" + "7Lw4" + "Xc8rAAbb"

APPS = {
    "express": ({
        "package.json": "{}",
        "app.js": "const express = require('express');\nconst routes = require('./routes');\nconst app = express();\n"
                  "// app.use('/old', files);\napp.use('/api', routes.files);\napp.get('/api/files/health', (req, res) => res.end());\n",
        "routes/index.js": "module.exports = require('./all');\n",
        "routes/all.js": "const one = require('./files');\nconst express = require('express');\nconst web = express.Router();\nweb.use(one);\nmodule.exports = { files: web, x: 1 };\n",
        "routes/files.js": "const router = require('express').Router();\nconst ctl = require('../ctl');\n"
                           "router.get('/files/new', (req, res) => res.end());\nrouter.get('/files/:name', ctl.show);\n"
                           "router.post('/files/:name', (req, res) => {\n  res.end();\n});\nmodule.exports = router;\n",
        "ctl.js": "exports.show = (req, res) => {\n  res.sendFile('/srv/' + req.params.name); // WEAK\n};\nexports.other = (req, res) => { res.end(); };\n"},
        "path", "/api/files/" + DOTS, ["/files/" + DOTS, "/api/files/new?x=" + DOTS, "/api/files/a/" + DOTS, "/api/filesx/" + DOTS, "/old/files/" + DOTS]),
    "flask": ({
        "requirements.txt": "flask\n",
        "main.py": "from flask import Flask\nfrom shop.views import bp\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix='/shop')\n",
        "shop/__init__.py": "",
        "shop/views.py": "from flask import Blueprint, request\nbp = Blueprint('shop', __name__, url_prefix='/unused')\n\n"
                         "@bp.route('/item/<int:n>')\ndef number(n):\n    return 'x'\n\n"
                         "@bp.route('/item/<name>')\ndef item(name):\n    return look_it_up(name)\n\n"
                         "def look_it_up(name):\n    return db.execute('select ' + name)  # WEAK\n"},
        "sql", "/shop/item/" + SQL, ["/item/" + SQL, "/unused/item/" + SQL, "/shop/item/12?q=" + SQL, "/shop/items/" + SQL, "/shop/item/x/?q=" + SQL]),
    "django": ({
        "manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import include, path\nurlpatterns = [path('books/', include('books.urls'))]\n",
        "books/__init__.py": "",
        "books/urls.py": "from django.urls import path, re_path\nfrom . import views\nurlpatterns = [\n    path('latest/', views.latest),\n"
                         "    path('<str:title>/', views.Detail.as_view()),\n    re_path(r'^y/(?P<y>[0-9]{4})/$', views.latest),\n]\n",
        "books/views.py": "from django.views import View\n\ndef latest(request, y=0):\n    return None\n\nclass Detail(View):\n    def get(self, request, title):\n"
                          "        cursor.execute('select ' + request.GET['q'])  # WEAK\n"},
        "sql", "/books/dune/?q=" + SQL, ["/dune/?q=" + SQL, "/books/latest/?q=" + SQL, "/books/dune?q=" + SQL, "/books/y/2020/?q=" + SQL]),
    "laravel": ({
        "composer.json": "{}", "artisan": "",
        "routes/web.php": "<?php\nuse App\\Http\\Controllers\\UserController;\nRoute::get('/users/{id}', [UserController::class, 'other']);\n"
                          "Route::prefix('admin')->middleware('auth')->group(function () {\n    Route::get('/users/me', [UserController::class, 'other']);\n"
                          "    Route::get('/users/{id}', [UserController::class, 'show']);\n});\n",
        "app/Http/Controllers/UserController.php": "<?php\nclass UserController {\n  public function other($id) { return 1; }\n  public function show(Request $r, $id)\n  {\n"
                                                   "    return DB::select('select ' . $r->q); // WEAK\n  }\n}\n"},
        "sql", "/admin/users/5?q=" + SQL, ["/users/5?q=" + SQL, "/admin/users/me?q=" + SQL, "/admin/users?q=" + SQL, "/api/admin/users/5?q=" + SQL]),
    "rails": ({
        "Gemfile": "",
        "config/routes.rb": "Rails.application.routes.draw do\n  resources :posts, only: [:index, :show]\n  namespace :admin do\n    resources :posts do\n"
                            "      collection do\n        get :export\n      end\n    end\n  end\n  get '/find', to: 'posts#index'\nend\n",
        "app/controllers/posts_controller.rb": "class PostsController\n  def index\n  end\n  def show\n  end\nend\n",
        "app/controllers/admin/posts_controller.rb": "class Admin::PostsController\n  def export\n  end\n  def show\n    Post.where(\"id = #{params[:q]}\") # WEAK\n  end\nend\n"},
        "sql", "/admin/posts/5.json?q=" + SQL, ["/posts/5?q=" + SQL, "/admin/posts/export?q=" + SQL, "/admin/posts?q=" + SQL, "/admin/posts/5/edit?q=" + SQL, "/find?q=" + SQL]),
    "spring": ({
        "pom.xml": "",
        "src/main/resources/application.properties": "server.servlet.context-path=/shop\n",
        "src/main/java/A.java": "@RestController\n@RequestMapping(\"/orders\")\npublic class A {\n  @GetMapping(\"/recent\")\n  public String recent() { return \"\"; }\n\n"
                                "  @GetMapping(value = \"/{id}\", produces = \"text/plain\")\n  public String one(@PathVariable(\"id\") String id) {\n"
                                "    return db.query(\"select \" + id); // WEAK\n  }\n}\n"},
        "sql", "/shop/orders/" + SQL, ["/orders/" + SQL, "/shop/orders/recent?q=" + SQL, "/shop/orders?q=" + SQL, "/shop/orders/1/lines?q=" + SQL]),
    "go": ({
        "go.mod": "module x\n",
        "main.go": "package main\n\nimport (\n\t\"net/http\"\n)\n\nfunc main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"GET /run/{name}\", run)\n"
                   "\tmux.HandleFunc(\"GET /run/list\", list)\n\thttp.ListenAndServe(\":80\", mux)\n}\n\nfunc list(w http.ResponseWriter, r *http.Request) {\n}\n\n"
                   "func run(w http.ResponseWriter, r *http.Request) {\n\texec.Command(\"sh\", \"-c\", r.FormValue(\"c\")).Run() // WEAK\n}\n"},
        "command", "/run/a?c=x%3Bid", ["/run/list?c=x%3Bid", "/run?c=x%3Bid", "/running/a?c=x%3Bid", "/run/a/b?c=x%3Bid"]),
}
WHAT = {"path": "request input chooses a file path", "sql": "request input is built into a database query", "command": "request input reaches a system command"}


def stamp(ago):
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(time.time() - ago))


def combined(target, method="GET", status=200, ago=3600, client="198.51.100.7", agent="curl"):
    return '%s - - [%s] "%s %s HTTP/1.1" %d 12 "-" "%s"\n' % (client, stamp(ago), method, target, status, agent)


def caddy(target, method="GET", status=200, ago=3600):
    return json.dumps({"level": "info", "ts": time.time() - ago, "logger": "http.log.access", "status": status,
                       "request": {"remote_ip": "198.51.100.7", "method": method, "host": "example.com", "uri": target,
                                   "headers": {"Authorization": ["Bearer " + CANARY]}}}) + "\n"


class Hits(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def put(self, name, text):
        path = os.path.join(self.d, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        return path

    def app(self, kind, what=None, sev="MEDIUM", tail=""):
        files, aim = APPS[kind][:2]
        for name, text in files.items():
            path = self.put("apps/%s/%s" % (kind, name), text)
            if FLAG in text:
                line = text[:text.index(FLAG)].count("\n") + 1
                self.finds = "FIND\tcode\t%s\t%s:%d\t%s\tw\tfix it%s\n" % (sev, path, line, what or WHAT[aim], tail)

    def run_it(self, *args, env=None, seconds=60):
        finds = self.put("finds.txt", self.finds)
        e = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        e.update(env or {})
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-hits")] + list(args) + [finds],
                           env=e, capture_output=True, text=True, timeout=seconds)
        self.assertIn("OK\tself-test", r.stdout, r.stdout + r.stderr)
        self.out = r.stdout
        return [x.split("\t") for x in r.stdout.splitlines() if x.startswith("FIND\t")]

    def test_every_framework_and_its_look_alikes(self):
        for kind, (_, _, hit, others) in APPS.items():
            with self.subTest(kind):
                self.app(kind)
                log = self.put("a.log", "".join(combined(t, status=404) for t in others) + combined(hit, "POST" if kind != "django" else "GET", ago=99 * 86400))
                self.assertEqual(self.run_it("--log", log), [], self.out)
                self.assertNotIn("ERR", self.out)
                self.assertNotIn("could not be tied to a route", self.out)
                with open(log, "a") as f:
                    f.write(combined(hit) + combined(hit, status=500, client="203.0.113.9"))
                got = self.run_it("--log", log)
                self.assertEqual(len(got), 1, self.out)
                self.assertEqual(got[0][2], "HIGH")
                self.assertIn("probed 2 time(s) in 7 days", got[0][5])
                self.assertIn("from 2 address(es)", got[0][5])
                self.assertIn("not a breach", got[0][5])

    def test_caddy_and_packed_logs(self):
        self.app("express")
        hit = APPS["express"][2]
        log = self.put("access.log", caddy(hit) + caddy("/api/files/new?x=" + DOTS) + "{broken\n")
        self.put("access.log.1.gz", gzip.compress(combined(hit, ago=2 * 86400).encode()))
        got = self.run_it("--log", log)
        self.assertIn("probed 2 time(s)", got[0][5])
        self.assertNotIn(CANARY, self.out)

    def test_ordinary_requests_are_not_probes(self):
        self.app("flask")
        log = self.put("a.log", "".join(combined("/shop/item/" + x) for x in ("O%27Brien", "a%20or%20b", "tom%20%26%20cat%20toys", "%22x%22%20or%20%22y%22", "d%27Orsay")))
        self.assertEqual(self.run_it("--log", log), [], self.out)
        self.assertIn("5 request(s), none that looks like an attempt", self.out)

    def test_nothing_from_the_log_is_printed(self):
        self.app("flask", tail="")
        log = self.put("a.log", combined("/shop/item/%s?token=%s&q=%s" % ("bob@example.com", CANARY, SQL)) + "junk \x1b[31m" + CANARY + "\n")
        self.assertEqual(len(self.run_it("--log", log)), 1, self.out)
        for text in (CANARY, "bob@", "198.51", "' or", "%27", "\x1b"):
            self.assertNotIn(text, self.out)

    def test_off_until_switched_on(self):
        self.app("flask")
        self.assertEqual(self.run_it(), [])
        self.assertIn("STAT\tnot run", self.out)
        self.put("sys/var/log/nginx/access.log", combined(APPS["flask"][2]))
        self.assertEqual(len(self.run_it(env={"VORWATCH_HIT_LOGS": "auto", "VORWATCH_SYS_ROOT": os.path.join(self.d, "sys")})), 1, self.out)

    def test_extra_tier_stays_there_and_low_goes_up_one_step(self):
        log = self.put("a.log", combined(APPS["flask"][2]))
        self.app("flask", sev="LOW")
        self.assertEqual(self.run_it("--log", log)[0][2], "MEDIUM")
        self.app("flask", sev="LOW", tail="\textra tier: x\t-")
        got = self.run_it("--log", log)[0]
        self.assertEqual((got[2], got[7]), ("LOW", "extra tier: x"))

    def test_unreadable_routes_are_not_guessed(self):
        self.put("apps/x/package.json", "{}")
        path = self.put("apps/x/r.js", "const router = require('express').Router();\nrouter.get('/a/:b', (req, res) => {\n  eval(req.query.c);\n});\nmodule.exports = router;\n")
        self.finds = "FIND\tcode\tHIGH\t%s:3\tinput is run as code\tw\tf\n" % path
        self.assertEqual(self.run_it("--log", self.put("a.log", combined("/a/b?c=eval(1)"))), [])
        self.assertIn("could not be tied to a route", self.out)
        self.assertIn("1 not understood", self.out)

    def test_crafted_logs_do_not_stall(self):
        self.app("express")
        hit = combined(APPS["express"][2]).encode()
        nasty = [b"[" * 3000000, b"[10/Oct/2026:10:10:10 +0000] \"GET /" * 60000, b"{\"request\":" * 200000, b"{" + b"[" * 60000, b"{\"ts\":1e999,\"status\":200,\"request\":{\"uri\":\"/\",\"method\":\"GET\"}}",
                 b"{\"ts\":" + b"9" * 60000 + b",\"status\":200,\"request\":{}}", b"\x00\xff" * 1000, b"x [99/Zzz/9999:99:99:99 +9999] \"GET / HTTP/1.1\" 200 1",
                 combined("/api/files/" + "%27(" * 1300 + "?q=" + "'or " * 1000).encode().strip(), combined("/" * 4000).encode().strip()]
        log = self.put("a.log", b"\n".join(nasty) + b"\n" + hit * 3000)
        start = time.time()
        got = self.run_it("--log", log, seconds=50)
        self.assertLess(time.time() - start, 30)
        self.assertIn("probed 3000 time(s)", got[0][5], self.out)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_a_named_pipe_is_named_and_left_alone(self):
        self.app("express")
        log = self.put("access.log", combined(APPS["express"][2]))
        os.mkfifo(log + ".1")
        os.mkfifo(os.path.join(self.d, "apps", "express", "pipe.js"))
        self.assertEqual(len(self.run_it("--log", log, seconds=30)), 1, self.out)
        self.assertIn("is a pipe or a device", self.out)

    def test_crafted_source_does_not_stall(self):
        self.app("express")
        self.put("apps/express/z.js", "require('express');\n" + "a" * 300000 + "\n" + "/*" * 100000)
        self.put("apps/express/y.js", "app.get('/a', " * 20000)
        self.put("apps/express/x.js", "`${" * 60000 + "\"\\" * 60000)
        self.put("apps/express/w.php", "<?php " + "class a{" * 40000 + "Route::get(" * 20000)
        self.put("apps/express/v.go", "r := r.Group(\"/a\")\n" * 20000 + "\"" * 50001)
        self.put("apps/express/config/routes.rb", "resources :a do\n" * 20000)
        start = time.time()
        self.run_it("--log", self.put("a.log", combined("/")), seconds=55)
        self.assertLess(time.time() - start, 50)

    def test_unclosed_calls_do_not_stall(self):
        """every call left open once made each one read the rest of the file: minutes, not seconds"""
        self.app("express")
        self.put("apps/express/y.js", "app.get('/a', " * 20000)
        self.put("apps/express/u.js", "app.use(" * 20000)
        self.run_it("--log", self.put("a.log", combined("/")), seconds=55)

    @unittest.skipIf(os.name == "nt", "the vorwatch command is a shell script for Linux")
    def test_from_the_command_and_an_ignored_finding(self):
        self.app("flask")
        self.put("data/app-raw.txt", self.finds)
        log = self.put("a.log", combined(APPS["flask"][2]))
        env = dict({k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}, VORWATCH_DIR=self.d + "/data", VORWATCH_CONFIG=self.d + "/none", HOME=self.d)

        def vw(*args):
            return subprocess.run(["bash", os.path.join(ROOT, "bin", "vorwatch")] + list(args), env=env, capture_output=True, text=True, timeout=120).stdout
        self.assertIn("not run", vw("hits"))
        env["VORWATCH_HIT_LOGS"] = log
        self.assertIn("being probed", vw("hits"))
        ident = json.loads(vw("triage", "--json"))
        ident = (ident["findings"] if isinstance(ident, dict) else ident)[0]["id"]
        vw("triage", "ignore", ident, "--days", "5", "--reason", "test")
        self.assertNotIn("being probed", vw("hits"))


if __name__ == "__main__":
    unittest.main()
