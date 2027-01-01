#!/usr/bin/env python3
"""false patterns moved to the extra tier or dropped; the real shape beside each one must stay. Synthetic code only."""
import importlib.machinery
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


rules = load("vorwatch-coderules")
app = load("vorwatch-appscan")

PATH_WHAT = "input chooses a file path [file]"
HEAD = "const express = require('express');\n"


def path_tier(body):
    lines = (HEAD + body).split("\n")
    line = max(i for i, l in enumerate(lines, 1) if "sendFile" in l)
    return rules.tier("/x/a.js", line, PATH_WHAT, lines)


class Tiers(unittest.TestCase):
    def test_express_refuses_dotdot_after_a_fixed_folder(self):
        for body in ("const top = '/opt/demo/pages/';\nconst p = req.params.n;\nconst f = top + p + '.html';\nif (ok(f)) return res.sendFile(f);",
                     "res.sendFile('/opt/demo/' + req.params.n);",
                     "const f = `/opt/demo/${req.params.n}`;\nres.sendFile(f);"):
            self.assertEqual(path_tier(body), "extra", body)

    def test_open_paths_stay(self):
        for body in ("res.sendFile(req.query.f);",
                     "const f = req.query.f;\nres.sendFile(f);",
                     "const f = req.query.dir + '/a.html';\nres.sendFile(f);",
                     "const f = path.join('/opt/demo/', req.params.n);\nres.sendFile(f);",
                     "const f = '/opt/demo/' + decode(req.params.n);\nres.sendFile(f);",
                     "let f = '/opt/demo/' + req.params.n;\nif (x) f = req.query.f;\nres.sendFile(f);",
                     "res.sendFile(req.params.n, { root: '/opt/demo' });"):
            self.assertEqual(path_tier(body), "default", body)

    def test_certificate_check_off_for_this_machine_only(self):
        what = "certificate checking is turned off [shell-tls]"
        tier = lambda line: rules.tier("/x/a.sh", 1, what, [line])
        for line in ("curl -k https://localhost:8443/ping", "curl -sk https://127.0.0.1/ -w '%{http_code}'"):
            self.assertEqual(tier(line), "extra", line)
        for line in ("curl -k https://example.com/x", "curl -k https://localhost.example.com/", "curl -k https://localhost@example.com/",
                     "curl -k https://localhost/a https://example.com/b", "curl -k \"$URL\"", "curl -k https://$HOST/"):
            self.assertEqual(tier(line), "default", line)

    def test_a_number_looked_up_is_not_a_path(self):
        safe = "const row = lookup(db, parseInt(req.params.id) || 0);\nres.sendFile(row.file);\n"
        bad = "const row = lookup(db, req.params.id);\nres.sendFile(row.file);\n"
        both = "const row = lookup(parseInt(req.params.id), req.query.name);\nres.sendFile(row.file);\n"
        hit = lambda t: any(r == "pathtraver" for r, _, _ in rules.check_file("a.js", t))
        self.assertFalse(hit(safe))
        self.assertTrue(hit(bad))
        self.assertTrue(hit(both))


class Scans(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def write(self, rel, text="x\n"):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def scan(self, check, *extra, folder=""):
        s = app.Scan(20, 1000, os.path.join(self.root, "nosys"))
        check(s, [os.path.join(self.root, folder) if folder else self.root], *extra)
        return s

    def test_files_meant_to_be_handed_out(self):
        self.write("web/index.html", '<a href="/guide.md">g</a> <a href="dl/kit%20one.zip">k</a>')
        self.write("web/guide.md")
        self.write("web/dl/kit one.zip")
        self.write("web/LICENCE.md")
        self.write("web/packs/index.json", '{"items": [{"file": "pack.zip"}]}')
        self.write("web/packs/pack.zip")
        self.write("web/plan.md")
        self.write("web/packs/site-copy.zip")
        self.write("web/other/guide.md")
        self.write("web/.env", "A=1")
        self.write("web/index.json", '["dump.sql"]')
        self.write("web/dump.sql")
        s = self.scan(app.check_public_files, folder="web")
        shown = {os.path.relpath(f[2], self.root).replace(os.sep, "/"): (f[0], f[2], f[3]) in s.lower for f in s.finds}
        self.assertEqual(shown, {"web/guide.md": True, "web/dl/kit one.zip": True, "web/LICENCE.md": True, "web/packs/pack.zip": True,
                                 "web/plan.md": False, "web/packs/site-copy.zip": False, "web/other/guide.md": False,
                                 "web/.env": False, "web/dump.sql": False})

    def test_pm2_file_of_any_name_sets_values(self):
        self.write("a/package.json", "{}")
        self.write("a/run.js", "use(process.env.DEMO_SECRET)\n")
        self.write("a/ecosystem-hooks.config.js", "module.exports = { env: {\n  DEMO_SECRET: 'v',\n} }\n")
        self.assertEqual(self.scan(app.check_env, []).finds, [])

    def test_unused_typescript_reader(self):
        self.write("a/package.json", '{"main": "run.js"}')
        self.write("a/.env", "OTHER=1\n")
        self.write("a/run.js", "use(process.env.LIVE_SECRET)\n")
        self.write("a/old.ts", "use(process.env.OLD_SECRET)\n")
        s = self.scan(app.check_env, [])
        lower = {f[3].split()[0]: (f[0], f[2], f[3]) in s.lower for f in s.finds}
        self.assertEqual(lower, {"LIVE_SECRET": False, "OLD_SECRET": True})
        self.write("a/run.js", "require('./old')\nuse(process.env.LIVE_SECRET)\n")
        self.assertEqual(self.scan(app.check_env, []).lower, set())

    def test_the_key_of_an_outside_service(self):
        self.write("a/package.json", "{}")
        self.write("a/.env", "OTHER=1\n")
        self.write("a/run.js", "use(process.env.OPENAI_API_KEY, process.env.GEMINI_API_KEY_2, process.env.ACCESS_API_KEY, process.env.ADMIN_SECRET)\n")
        got = {(f[1], f[3]) for f in self.scan(app.check_env, []).finds}
        self.assertEqual({w.split()[0] for sev, w in got if sev == "HIGH"}, {"ACCESS_API_KEY", "ADMIN_SECRET"})
        self.assertIn(("LOW", "also unset: GEMINI_API_KEY_2, OPENAI_API_KEY"), got)

    def test_a_script_that_nothing_loads(self):
        self.write("a/package.json", '{"main": "run.js"}')
        self.write("a/.env", "OTHER=1\n")
        self.write("a/run.js", "use(process.env.LIVE_SECRET)\n")
        self.write("a/old-run.js", "use(process.env.OLD_SECRET || '')\n")

        class Live:
            problems, sys_root = [], os.path.join(self.root, "nosys")
            paths = {app.context.norm(os.path.join(self.root, "a", "run.js")): {"1"}}

            def level(self, folder):
                return "public", "it runs"

        def lower(live):
            s = self.scan(lambda scan, roots, files: app.check_env(scan, roots, files, live), [])
            return {f[3].split()[0]: (f[0], f[2], f[3]) in s.lower for f in s.finds}
        self.assertEqual(lower(Live()), {"LIVE_SECRET": False, "OLD_SECRET": True})
        self.assertEqual(lower(None), {"LIVE_SECRET": False, "OLD_SECRET": False})      # not known what runs
        self.write("a/start.sh", "node old-run.js\n")
        self.assertEqual(lower(Live()), {"LIVE_SECRET": False, "OLD_SECRET": False})
        self.write("a/start.sh", "")
        for load_it in ("require(file)", "require('./' + n + '-run')", "import(`./${n}.js`)", "fork(__dirname + '/' + n)", "new Worker('./' + n)", "spawn('node', [n])", "execFile(process.execPath, [n])"):       # a name worked out as it runs
            self.write("a/run.js", load_it + "\nuse(process.env.LIVE_SECRET)\n")
            self.assertEqual(lower(Live()), {"LIVE_SECRET": False, "OLD_SECRET": False}, load_it)
        self.write("a/run.js", "use(process.env.LIVE_SECRET)\n")
        self.assertTrue(lower(Live())["OLD_SECRET"])
        self.write("a/dist/go.js", "require('../old-run')\n")       # named by built code
        self.assertFalse(lower(Live())["OLD_SECRET"])
        self.write("a/dist/go.js", "execFile('pdftotext', [n])\n")
        self.assertTrue(lower(Live())["OLD_SECRET"])
        Live.problems = ["the list of running programs could not be read"]
        self.assertFalse(lower(Live())["OLD_SECRET"])
        Live.problems = ["some running programs could not be inspected (run as root)"]
        self.assertTrue(lower(Live())["OLD_SECRET"])
        self.write("nosys/proc/7/cmdline", "node\0old-run.js\0")       # another account runs it
        self.assertFalse(lower(Live())["OLD_SECRET"])


CONTEXT = app.context
conf = load("vorwatch-confscan")


class MoreNoise(Scans):
    def nginx(self, server):
        self.write("sys/etc/nginx/nginx.conf", "http {\n access_log /var/log/nginx/access.log;\n %s\n}\n" % server)

    def web(self):
        return CONTEXT.Web(os.path.join(self.root, "sys"))

    def log(self, *lines, day=None):
        day = day or time.strftime("%d/%b/%Y", time.localtime(time.time() - 30 * 86400))
        self.write("sys/var/log/nginx/access.log", "".join(
            '1.2.3.4 - - [%s:00:00:00 +0000] "%s %s HTTP/1.1" %s 2 "-" "x"\n' % ((day,) + l) for l in (("GET", "/", 200),) + lines))

    PROXY = "server { location /hook { proxy_pass http://127.0.0.1:3000; } }"

    def unused(self):
        return CONTEXT.unused_routes(self.web(), {3000}, ["/hook"])

    def test_route_with_no_successful_call_appears_unused(self):
        self.nginx(self.PROXY)
        self.log(("POST", "/hook", 401), ("POST", "/other", 200))
        self.assertTrue(self.unused())

    def test_route_unchanged_when_called_or_unsure(self):
        self.nginx(self.PROXY)
        self.assertIsNone(self.unused())                                 # no log
        self.log(("POST", "/hook", 200))
        self.assertIsNone(self.unused())
        self.log(day=time.strftime("%d/%b/%Y"))
        self.assertIsNone(self.unused())                                 # too short a history
        self.log()
        self.nginx(self.PROXY + " server { server_name other.test; return 410; }")
        self.log(("POST", "/hook?a=1", 200))                             # another host, same log
        self.assertIsNone(self.unused())
        self.log()
        for server in ("server { access_log off; location /hook { proxy_pass http://127.0.0.1:3000; } }",
                       "server { location /in { proxy_pass http://127.0.0.1:3000/hook; } }",
                       "server { location / { return 404; } }"):
            self.nginx(server)
            self.assertIsNone(self.unused(), server)

    def test_value_read_only_by_routes(self):
        self.write("a/index.js", "app.post('/hook', (req, res) => {\n  const s = process.env.DEMO_SECRET;\n});\n")
        s = app.Scan(20, 1000, os.path.join(self.root, "nosys"))
        path = os.path.join(self.root, "a", "index.js")
        self.assertEqual(app.only_web_routes(s, self.root, "DEMO_SECRET", {path}), ["/hook"])
        self.write("a/index.js", "const s = process.env.DEMO_SECRET;\napp.post('/hook', (req, res) => {});\n")
        self.assertIsNone(app.only_web_routes(app.Scan(20, 1000, "x"), self.root, "DEMO_SECRET", {path}))

    def test_type_the_web_server_names_is_published(self):
        self.write("sys/srv/pub/docs/a.md")
        self.write("sys/srv/pub/other/a.md")
        self.nginx('server { root /srv/pub; location ~* "^/docs/.+[.](md|zip)$" { try_files $uri =404; } }')
        web = self.web()
        self.assertTrue(web.publishes(os.path.join(self.root, "sys", "srv", "pub", "docs", "a.md")))
        self.assertFalse(web.publishes(os.path.join(self.root, "sys", "srv", "pub", "other", "a.md")))

    def test_checksum_list_and_site_notes(self):
        self.write("web/engine/kit.tar.gz")
        self.write("web/engine/SHA256SUMS", "a" * 64 + "  kit.tar.gz\n")
        self.write("web/engine/private.tar.gz")
        self.write("web/notes/index.html")
        s = self.scan(app.check_public_files, folder="web")
        lower = {os.path.basename(w) for _, w, _ in s.lower}
        self.assertEqual(lower, {"kit.tar.gz", "notes"})
        self.assertEqual(len(s.finds), 3)

    def test_backup_copy(self):
        self.assertTrue(app.BACKUP_COPY.search("/home/u/backups/x/index.js:3"))
        self.assertFalse(app.BACKUP_COPY.search("/home/u/releases/20261223/index.js:3"))

    def test_allowed_results_leave_the_record(self):
        ledger = os.path.join(self.root, "l.json")
        find = ("files", "LOW", "/x/a.zip", "archive in a web folder")
        app.update_ledger(ledger, [find], set(), [], set())
        self.assertEqual(app.update_ledger(ledger, [], set(), [], set(), lambda f: True), [])
        with open(ledger, encoding="utf-8") as f:
            self.assertEqual(f.read(), "{}")

    def test_header_constant_and_idle_config(self):
        what = "certificate checking is turned off [c-tls]"
        self.assertEqual(rules.tier("/x/ssl.h", 1, what, ["# define SSL_VERIFY_NONE 0x00"]), "extra")
        self.assertEqual(rules.tier("/x/a.c", 1, what, ["SSL_set_verify(s, SSL_VERIFY_NONE, 0);"]), "default")
        self.write("sys/etc/nginx/sites-available/old", "x")
        self.write("sys/etc/nginx/sites-enabled/live", "x")
        sys_root = os.path.join(self.root, "sys")
        old = sys_root + "/etc/nginx/sites-available/old"
        live = sys_root + "/etc/nginx/sites-enabled/live"
        self.assertTrue(conf.not_in_use(sys_root, old, old, "nginx", ""))
        self.assertFalse(conf.not_in_use(sys_root, live, live, "nginx", ""))


class Paths(unittest.TestCase):
    WHAT = "request input chooses a file path through another function"
    ROW = "const row = db.prepare('SELECT t FROM a WHERE k = ?').get(req.params.k);\n"

    def tier(self, body):
        lines = (HEAD + body).split("\n")
        line = max(i for i, l in enumerate(lines, 1) if "res.download" in l or "readFileSync" in l or "sendFile" in l)
        return rules.tier("/x/a.js", line, self.WHAT, lines)

    def test_paths_made_of_our_own_values(self):
        for body in (self.ROW + "const file = path.join(RELEASES_DIR, `kit-${row.t}.tgz`);\nres.download(file, 'k.tgz');",
                     "const file = path.join(process.env.HOME, 'downloads', 'k.tgz');\nres.download(file);",
                     self.ROW + "const name = row.t === 'a' ? 'a.sh' : 'b.sh';\nfs.readFileSync(path.join(__dirname, '../i', name), 'utf8');",
                     "const file = path.join(D, req.query.n);\nconst other = 1;\n{\nconst file = `/var/www/c${req.path}`;\nif (ok) return res.sendFile(file);\n}"):
            self.assertEqual(self.tier(body), "extra", body)

    def test_paths_with_input_stay(self):
        for body in (self.ROW + "res.download(row.file);",
                     self.ROW + "const file = path.join(D, `${row.t}`);\nres.download(file);",
                     "const file = path.join(D, req.query.n);\nres.download(file);",
                     "let name = 'a';\nname = req.query.n;\nres.download(path.join(D, name));",
                     "const row = req.body;\nres.download(path.join(D, `kit-${row.t}.tgz`));"):
            self.assertEqual(self.tier(body), "default", body)

    def test_page_function_arguments_are_data(self):
        what = "input chooses what this server or its browser loads [headless browser]"
        self.assertEqual(rules.tier("/x/a.js", 1, what, ["await page.evaluate((sel) => {"]), "extra")
        for line in ("await page.goto(url);", "await page.evaluate(code);"):
            self.assertEqual(rules.tier("/x/a.js", 1, what, [line]), "default", line)


class Bugs(unittest.TestCase):
    PACKAGE = os.path.join(BIN, "..")

    def test_no_script_leaves_a_cache_folder(self):
        for name in os.listdir(BIN):
            path = os.path.join(BIN, name)
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            loads = [m.start() for m in re.finditer(r"(?m)exec_module\(|^\s*import vorwatch", text)]
            if loads and text.startswith("#!") and "python" in text.split("\n", 1)[0]:
                self.assertIn("dont_write_bytecode = True", text, name)

    @unittest.skipIf(os.name == "nt", "file owners are not checked on Windows")
    def test_config_of_the_person_behind_sudo_is_believed(self):
        store = load("vorwatch_state.py")
        info = os.stat_result((0o100644, 0, 0, 1, 4242, 4242, 0, 0, 0, 0))
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["SUDO_UID"] = "4242"
            try:
                self.assertTrue(store._believed(os.path.join(tmp, "c"), info))
            finally:
                del os.environ["SUDO_UID"]
            if os.getuid() not in (0, 4242):
                self.assertFalse(store._believed(os.path.join(tmp, "c"), info))

    @unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum") and os.name != "nt", "needs a POSIX shell")
    def test_changed_logrotate_file_is_kept(self):
        with open(os.path.join(self.PACKAGE, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        block = text[text.index("ROTATE_FILE=/etc"):text.index("# what was installed, so the file watch")]
        with tempfile.TemporaryDirectory() as tmp:
            block = block.replace("/etc/logrotate.d/vorwatch", tmp + "/rotate").replace("/etc/vorwatch/", tmp + "/")
            run = lambda folder: subprocess.run(["bash", "-c", block], env=dict(os.environ, LOGROTATE_DIR=folder), check=True, capture_output=True)
            read = lambda: open(tmp + "/rotate", encoding="utf-8").read()
            run("/a")
            run("/b")
            self.assertIn("/b/alerts.log", read())      # still the installer's own: replaced
            with open(tmp + "/rotate", "a", encoding="utf-8") as f:
                f.write("# mine\n")
            run("/c")
            self.assertIn("# mine", read())
            self.assertNotIn("/c/alerts.log", read())


if __name__ == "__main__":
    unittest.main()
