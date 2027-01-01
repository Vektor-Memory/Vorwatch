#!/usr/bin/env python3
"""Offline: new-software diff, API checks on a local server, wider malware coverage, exclusions, rule explanations."""
import contextlib, http.server, importlib.machinery, importlib.util, io, json, os, sys, tempfile, threading, unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_t", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def said(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = fn(*args)
    return code, out.getvalue()


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = dict(os.environ)
        os.environ.update(VORWATCH_DIR=os.path.join(self.tmp, "state"), VORWATCH_NEW_SYSTEM="false",
                          VORWATCH_CLOUD_CONF=os.path.join(self.tmp, "cloud.conf"), VORWATCH_CLOUD_LEDGER=os.path.join(self.tmp, "ledger"),
                          VORWATCH_HOME_DIRS=os.path.join(self.tmp, "home"), VORWATCH_LIB_ROOTS=os.path.join(self.tmp, "src"))
        os.environ.pop("VORWATCH_OFFLINE", None)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def extension(self, name, version="1.0.0"):
        write(os.path.join(self.home, ".vscode", "extensions", name, "package.json"),
              json.dumps({"publisher": "Acme", "name": name, "version": version}))


class NewThings(Env):
    def test_baseline_then_diff(self):
        new = load("vorwatch-newthings")
        config = os.path.join(self.home, ".claude.json")
        write(config, json.dumps({"mcpServers": {"notes": {"command": "node", "args": ["a.js"], "env": {"K": "hidden-value"}}}}))
        self.extension("one")
        code, out = said(new.main, [])
        self.assertEqual(code, 0, out)
        self.assertNotIn("NEW\t", out)
        self.extension("two")
        write(config, json.dumps({"mcpServers": {"notes": {"command": "sh", "args": ["b.sh"]}, "extra": {"url": "http://x"}}}))
        _, out = said(new.main, [])
        self.assertIn("NEW\textension\tacme.two", out)
        self.assertIn("NEW\tMCP server\textra", out)
        self.assertIn("CHANGED\tMCP server\tnotes", out)
        self.assertNotIn("acme.one", out)
        self.assertNotIn("hidden-value", out + read(new.state_path()))
        _, out = said(new.main, [])
        self.assertNotIn("NEW\t", out)
        # an unreadable settings file is said, and what it held is not forgotten
        write(config, "{broken")
        _, out = said(new.main, [])
        self.assertIn("ERR\tMCP server", out)
        write(config, json.dumps({"mcpServers": {"extra": {"url": "http://x"}}}))
        _, out = said(new.main, [])
        self.assertNotIn("NEW\t", out)

    def test_damaged_baseline_is_not_replaced(self):
        new = load("vorwatch-newthings")
        write(new.state_path(), "{broken")
        code, out = said(new.main, [])
        self.assertEqual(code, 1)
        self.assertNotIn("OK\t", out)


class Api(Env):
    def test_reads_only_and_judges(self):
        api = load("vorwatch-apicheck")
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.command, self.path, self.headers.get("Authorization"), self.headers.get("Content-Length")))
                self.send_response(500 if self.path == "/v1/boom" else 302 if self.path == "/v1/moved" else 200)
                self.send_header("Location", "/v1/elsewhere")
                self.end_headers()

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        get = {"get": {}}
        spec = os.path.join(self.tmp, "api.json")
        write(spec, json.dumps({"openapi": "3.0.0", "security": [{"key": []}], "paths": {
            "/users": get, "/health": {"get": {"security": []}}, "/boom": get, "/moved": get, "/users/{id}": get,
            "//evil.example/x": get, "/save": {"post": {}},
            "/find": {"get": {"parameters": [{"name": "q", "in": "query", "required": True}]}}}}))
        os.environ.update(VORWATCH_API_SPEC=spec, VORWATCH_API_BASE="http://127.0.0.1:%d/v1" % server.server_address[1], VORWATCH_API_DELAY="0.05")
        code, out = said(api.main, [])
        self.assertEqual((code, seen), (2, []), out)        # off by default
        code, out = said(api.main, ["--list"])
        self.assertEqual((code, seen), (0, []), out)
        os.environ["VORWATCH_API_CHECK"] = "true"
        code, out = said(api.main, [])
        self.assertEqual(code, 1, out)
        self.assertEqual(sorted(p for _, p, _, _ in seen), ["/v1/boom", "/v1/health", "/v1/moved", "/v1/users"])
        self.assertTrue(all(m == "GET" and a is None and n is None for m, _, a, n in seen))
        self.assertIn("HIGH   /users", out)
        self.assertIn("MEDIUM /boom", out)
        self.assertNotIn("HIGH   /health", out)
        self.assertIn("api-check", read(os.environ["VORWATCH_CLOUD_LEDGER"]))

    def test_other_hosts_are_refused(self):
        api = load("vorwatch-apicheck")
        for base in ("http://example.com", "http://127.0.0.1@example.com/", "ftp://127.0.0.1"):
            self.assertRaises(ValueError, api.target, base, [])
        self.assertEqual(api.target("https://api.mine.test", ["API.mine.test"]).hostname, "api.mine.test")


class Malware(Env):
    def test_extensions_actions_requirements(self):
        mal = load("vorwatch-malware")
        self.extension("bad")
        src = os.path.join(self.tmp, "src", "app")
        write(os.path.join(src, ".github", "workflows", "ci.yml"), "steps:\n  - uses: acme/act@v3\n  - uses: acme/fine@v1.2.3\n")
        write(os.path.join(src, "requirements-dev.txt"), "evilpkg>=1\npartly\nfine==2.0\n")
        write(os.path.join(src, "requirements.txt"), "covered==1.0\n")
        asked = []

        def post(path, body, timeout=0):
            results = []
            for q in body["queries"]:
                name = q["package"]["name"]
                asked.append(name)
                if name == "evilpkg" and "page_token" not in q:
                    results.append({"vulns": [{"id": "GHSA-ordinary"}], "next_page_token": "t"})
                elif name in ("evilpkg", "partly", "acme.bad"):
                    results.append({"vulns": [{"id": "MAL-" + name}]})
                elif name == "acme/act":
                    results.append({"vulns": [{"id": "GHSA-act"}]})
                else:
                    results.append({})
            return {"results": results}

        def get(path, timeout=0):
            vid = path.rsplit("/", 1)[1]
            events = [{"introduced": "0"}] + ([{"fixed": "2"}] if vid == "MAL-partly" else [])
            return {"id": vid, "database_specific": {"cwe_ids": ["CWE-506"]} if vid == "GHSA-act" else {},
                    "affected": [{"package": {"name": vid[4:]}, "ranges": [{"events": events}]}]}

        mal.libscan.post, mal.libscan.get = post, get
        run = mal.vwp.Run()
        mal.scan(run)
        found = {(f[1], f[3].split(" (")[0]) for f in run.finds}
        text = str(run.finds)
        self.assertEqual(run.errors, [])
        self.assertNotIn("covered", asked)
        for name in ("MAL-evilpkg", "MAL-partly", "MAL-acme.bad", "GHSA-act"):
            self.assertIn(name, text, found)
        self.assertEqual([f[1] for f in run.finds if "MAL-partly" in f[3]], ["MEDIUM"])
        self.assertNotIn("GHSA-ordinary", text)

    def test_switched_off_asks_nothing(self):
        mal = load("vorwatch-malware")
        self.extension("bad")
        os.environ["VORWATCH_OFFLINE"] = "true"
        mal.libscan.post = lambda *a, **k: self.fail("asked while offline")
        run = mal.vwp.Run()
        mal.scan(run)
        self.assertIn("not checked", str(run.stats))


class Exclusions(Env):
    def test_vendored_and_generated_are_named(self):
        app = load("vorwatch-appscan")
        root = os.path.join(self.tmp, "src")
        bad = "from flask import request\nimport os\ndef f():\n    os.system('ping ' + request.args['h'])\n"
        for name in ("own.py", "third_party/dep.py", "made.py", "mine/skip.py"):
            write(os.path.join(root, name), ("# Code generated by tool. DO NOT EDIT.\n" if name == "made.py" else "") + bad)
        os.environ["VORWATCH_EXCLUDE"] = "*/mine/*"
        scan = app.Scan(300, 100000)
        app.check_code(scan, [root], [])
        where = " ".join(f[2] for f in scan.finds).replace("\\", "/")
        self.assertIn("own.py", where)
        for gone in ("dep.py", "made.py", "skip.py"):
            self.assertNotIn(gone, where)
        listed = " ".join("%s %s" % x for x in list(scan.excluded.items()) + list(scan.skipped.items()) if x[1])
        for named in ("third_party", "made.py", "skip.py"):
            self.assertIn(named, listed)


class Explain(Env):
    def test_every_rule_is_explained(self):
        explain, rules = load("vorwatch-explain"), load("vorwatch-coderules")
        more, js = load("vorwatch-coderules-more"), load("vorwatch-jsflow")
        for name in list(rules.canaries()) + list(more.INFO) + list(js.TEXT):
            self.assertIsNotNone(explain.find(name), name)
        self.assertEqual(explain.find("[java-sql]"), "sqli")
        self.assertEqual(said(explain.main, ["nothing"])[0], 2)

    def test_python_examples_behave(self):
        explain, rules = load("vorwatch-explain"), load("vorwatch-coderules")
        head = "from flask import request, escape, render_template_string, session, redirect\n"
        for name in ("sqli", "pathtraver", "deserialization", "weakrand", "debug", "tls", "jwt", "tempfile", "securecookie", "sshkey"):
            _, lang, bad, good = explain.RULES[name]
            self.assertEqual(lang, "py")
            wrap = lambda code: head + "def f():\n" + "".join("    " + l + "\n" for l in code.split("\n"))
            found = lambda code: [r for r, _, _ in rules.check_file("a.py", wrap(code)) if r == name]
            self.assertTrue(found(bad), name)
            self.assertFalse(found(good), name)


if __name__ == "__main__":
    unittest.main()
