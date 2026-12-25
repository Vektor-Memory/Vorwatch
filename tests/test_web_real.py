"""Public files and admin URLs on a realistic site layout (G9), and passive page checks (G21).
Real commands against servers on 127.0.0.1 only; every planted value is made up here."""
import functools
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
PLANTED = "not-a-real-value-" + "Zq9x" * 3     # test data, written to throwaway folders
ASKED = []


def run(tool, **env):
    r = subprocess.run([sys.executable, os.path.join(BIN, tool)], capture_output=True, text=True, timeout=240,
                       env=dict(os.environ, **env))
    return r.stdout + r.stderr


def write(root, name, text="x\n"):
    path = os.path.join(root, *name.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


def serve(case, handler, context=None):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    s.handle_error = lambda *a: None
    if context:
        s.socket = context.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    case.addCleanup(s.server_close)
    case.addCleanup(s.shutdown)
    return s.server_address[1]


class Site(http.server.SimpleHTTPRequestHandler):
    """serves the web folder as a web server would, with the usual guards on some addresses"""
    GUARDS = {"/wp-admin/": (302, "/wp-login.php"), "/staff/": (401, None), "/phpmyadmin/": (403, None)}

    def do_GET(self):
        ASKED.append((self.command, self.path, self.headers.get("Authorization"), self.headers.get("Cookie")))
        status, to = self.GUARDS.get(self.path, (403 if self.path.startswith("/.git") else 0, None))
        if not status:
            return super().do_GET()
        self.send_response(status)
        if to:
            self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class PublicFilesAndAdmin(unittest.TestCase):
    def test_realistic_layout(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top, True)
        site = os.path.join(top, "srv", "shop")
        public = os.path.join(site, "public")
        for name in ("index.html", "assets/css/site.css", "assets/js/app.min.js", "uploads/2026/photo.jpg", "robots.txt",
                     ".well-known/security.txt", ".htaccess", "admin/index.html", "wp-login.php"):
            write(public, name)
        planted = [".env", "wp-config.php.bak", "assets/js/app.js.map", "uploads/2026/export.sql", "uploads/site.zip",
                   "logs/error.log"]
        for name in planted:
            write(public, name, "DB_PASSWORD=%s\n" % PLANTED)
        write(public, ".git/config", "[core]\n")
        write(site, ".env", "DB_PASSWORD=%s\n" % PLANTED)          # beside the web folder, not in it
        write(site, "app/config/database.sql", "select 1;\n")
        port = serve(self, functools.partial(Site, directory=public))
        write(top, "etc/nginx/sites-enabled/shop",
              "server {\n  listen %d;\n  server_name shop.test;\n  root /srv/shop/public;\n}\n" % port)
        base = "http://127.0.0.1:%d" % port
        del ASKED[:]
        out = run("vorwatch-appscan", VORWATCH_SYS_ROOT=top, VORWATCH_APP_DIRS=os.path.join(top, "srv"), VORWATCH_WEB_ROOTS="",
                  VORWATCH_DIR=os.path.join(top, "state"), VORWATCH_APP_EXTERNAL="false", VORWATCH_APP_LOGS="false",
                  VORWATCH_ADMIN_URLS=" ".join(base + p for p in ("/admin/", "/wp-admin/", "/staff/", "/phpmyadmin/", "/manager/"))
                  + " http://192.0.2.1/admin")
        finds = [line.split("\t") for line in out.splitlines() if line.startswith("FIND\t")]
        files = {f[3].replace(os.sep, "/").split("/srv/shop/", 1)[-1]: f for f in finds if f[1] == "files"}
        self.assertEqual(sorted(files), sorted(["public/" + n for n in planted + [".git"]]), out)
        for name in planted:
            self.assertEqual(files["public/" + name][2], "HIGH", out)
            self.assertIn("PROVEN", files["public/" + name][7], out)
        self.assertNotIn("PROVEN", files["public/.git"][7], out)     # the server refuses it
        self.assertEqual([f[3] for f in finds if f[1] == "admin"], [base + "/admin/"], out)
        errors = [line for line in out.splitlines() if line.startswith("ERR\tadmin")]
        self.assertEqual(len(errors), 2, out)                        # the missing page and the outside address
        self.assertIn("1 web folder(s)", out)
        self.assertNotIn(PLANTED, out)
        self.assertEqual({(a[0], a[2], a[3]) for a in ASKED}, {("GET", None, None)}, ASKED)


BAD = (b'<html><head><title>Index of /files</title>'
       b'<script src="http://cdn.example.test/a.js"></script>'
       b'<link rel="stylesheet" href="http://cdn.example.test/a.css">'
       b'<link rel="canonical" href="http://shop.test/"></head><body>'
       b'<img src="http://cdn.example.test/a.png"><a href="http://example.test/">a link is not content</a>'
       b'<form action="http://shop.test/login"><input type="password" name="p"></form>'
       b'<pre>\nTraceback (most recent call last):\n</pre></body></html>')
GOOD = (b'<html><head><title>Shop</title><script src="/a.js"></script>'
        b'<script src="https://cdn.example.test/a.js" integrity="sha384-abc" crossorigin></script></head>'
        b'<body><a href="http://example.test/">link</a><img src="http://127.0.0.1/a.png">'
        b'<!-- <script src="http://cdn.example.test/b.js"></script> -->'
        b'<form action="/login"><input type="password"></form></body></html>')
BAD_HEADS = [("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"),
             ("Strict-Transport-Security", "max-age=60"), ("Referrer-Policy", "unsafe-url"),
             ("Access-Control-Allow-Origin", "null"), ("Set-Cookie", "__Host-id=VALUEHIDDEN; HttpOnly; SameSite=None")]
GOOD_HEADS = [("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r' 'unsafe-inline'; frame-ancestors 'none'"),
              ("Strict-Transport-Security", "max-age=31536000"), ("Referrer-Policy", "no-referrer"),
              ("Set-Cookie", "__Host-id=VALUEHIDDEN; Secure; HttpOnly; SameSite=Lax; Path=/")]


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ASKED.append((self.command, self.path))
        heads, body = (BAD_HEADS, BAD) if self.path == "/bad" else (GOOD_HEADS, GOOD)
        self.send_response(200)
        for k, v in [("Content-Type", "text/html"), ("X-Content-Type-Options", "nosniff")] + heads:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "web"

    def log_message(self, *a):
        pass


@unittest.skipUnless(shutil.which("openssl"), "no openssl to make a throwaway certificate")
class PassivePage(unittest.TestCase):
    def test_https(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top, True)
        key, crt = os.path.join(top, "k.pem"), os.path.join(top, "c.pem")
        cnf = write(top, "ssl.cnf", "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:shop.test\n")
        subprocess.run(["openssl", "req", "-config", cnf, "-extensions", "ext", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "90", "-subj", "/CN=shop.test", "-keyout", key, "-out", crt], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        url = "https://127.0.0.1:%d/" % serve(self, Page, ctx)
        del ASKED[:]
        out = run("vorwatch-webprobe", VORWATCH_PROBE_URLS=url + "bad|shop.test")
        for part in ("3 script, frame, style or form", "1 image or media", "password form", "integrity check", "lists a folder",
                     "error trace", "injected scripts run", "under 180 days", "full addresses", "null origin",
                     "SameSite=None without Secure", "name prefix"):
            self.assertIn(part, out)
        self.assertNotIn("does not name the host", out)
        self.assertNotIn("VALUEHIDDEN", out)
        self.assertEqual(ASKED, [("GET", "/bad")])
        out = run("vorwatch-webprobe", VORWATCH_PROBE_URLS=url + "good|shop.test")
        self.assertNotIn("FIND", out)
        self.assertNotIn("ERR", out)
        out = run("vorwatch-webprobe", VORWATCH_PROBE_URLS=url + "good|other.test")
        self.assertEqual([l.split("\t")[4] for l in out.splitlines() if l.startswith("FIND")],
                         ["the certificate does not name the host"], out)


if __name__ == "__main__":
    unittest.main()
