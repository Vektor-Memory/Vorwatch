"""Real runs of the shipped commands on planted input: user flow records, personal data, web files,
admin URLs, passive web checks. Local servers only; every planted value is made up here."""
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def check(name, ok, seen=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(seen)[:1500])


def run(tool, *args, **env):
    r = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, text=True,
                       timeout=240, env=dict(os.environ, **env))
    return r.returncode, r.stdout + r.stderr


def write(root, name, text):
    path = os.path.join(root, *name.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


top = tempfile.mkdtemp()

# ---- your own data-flow records, every language: flagged, then silenced by the sanitiser
CODE = {
    "python": ("a.py", "def f():\n    v = readit()\n    danger(v)\n", "def g():\n    danger(scrub(readit()))\n"),
    "js": ("a.js", "const lib = require('mylib');\nconst v = lib.readit();\nlib.danger(v);\n",
           "const lib = require('mylib');\nlib.danger(lib.scrub(lib.readit()));\n"),
    "go": ("a.go", "package m\nfunc f() {\n\tv := readit()\n\tdanger(v)\n}\n", "package m\nfunc f() {\n\tdanger(scrub(readit()))\n}\n"),
    "ruby": ("a.rb", "def f\n  v = readit()\n  danger(v)\nend\n", "def g\n  danger(scrub(readit()))\nend\n"),
    "php": ("a.php", "<?php\nfunction f() {\n  $v = readit();\n  danger($v);\n}\n", "<?php\nfunction g() {\n  danger(scrub(readit()));\n}\n"),
}
for lang, (name, bad, good) in CODE.items():
    records = [dict({"lang": lang, "role": role, "call": call}, **({"class": "command"} if role == "sink" else {}),
                    **({"package": "mylib"} if lang == "js" else {}))
               for role, call in (("source", "readit"), ("sink", "danger"), ("sanitiser", "scrub"))]
    rec = write(top, "rec-%s.json" % lang, json.dumps({"records": records}))
    for label, code, want in (("flow", bad, 1), ("sanitised", good, 0)):
        folder = os.path.join(top, lang + label)
        write(folder, name, code)
        rc, out = run("vorwatch-userflow", rec, folder)
        check("%s %s" % (lang, label), rc == want and (("%s:" % name) in out) == bool(want), (rc, out))


# ---- personal data: one file per kind, plus a clean one
def luhn_fill(prefix, n):
    for d in range(10):
        s = prefix + "0" * (n - len(prefix) - 1) + str(d)
        t = sum(sum(divmod(int(c) * (2 if i % 2 else 1), 10)) for i, c in enumerate(reversed(s)))
        if t % 10 == 0:
            return s


card = luhn_fill("453201571238", 16)
data = os.path.join(top, "data")
write(data, "card.log", "payment card %s declined\n" % card * 40)
write(data, "ssn.csv", "name,ssn\nA,%s\n" % "-".join(("219", "09", "9999")))
write(data, "iban.csv", "iban\nGB82 WEST 1234 5698 7654 32\nDE89 3704 0044 0532 0130 00\nFR14 2004 1010 0505 0001 3M02 606\n")
write(data, "hash.sql", "".join("INSERT INTO u VALUES ('$6$saltsalt$%s');\n" % (c * 40) for c in "abc"))
write(data, "mail.csv", "".join("p%d,person%d@corp-mail.org\n" % (i, i) for i in range(8)))
write(data, "clean.log", "order 1234567890123456 shipped\nversion 1.2.3\n")
rc, out = run("vorwatch-dataclass", data, "--json")
for name, kind in (("card.log", "payment card"), ("ssn.csv", "social security"), ("iban.csv", "IBAN"), ("hash.sql", "password hashes"), ("mail.csv", "email")):
    check("data: " + name, rc == 1 and any(f[3].endswith(name) and kind in f[4] for f in json.loads(out) if f[0] == "FIND"), (rc, out))
check("data: clean file quiet, values never shown", "clean.log" not in out and card not in out and "corp-mail" not in out, out)


# ---- web folder files and admin URLs, against a live local server
class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response({"/admin": 200, "/locked": 401}.get(self.path, 200))
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sessionid=madeupvalue123")
        self.send_header("X-Powered-By", "Thing")
        self.end_headers()
        self.wfile.write(b"<p>hi</p>")

    def log_message(self, *a):
        pass


def serve(context=None):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    s.handle_error = lambda *a: None
    if context:
        s.socket = context.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


plain = serve()
base = "http://127.0.0.1:%d" % plain.server_port
web = os.path.join(top, "web")
write(web, "index.html", "<p>hi</p>\n")
write(web, ".env", "DB_PASSWORD=" + "Zq9" * 6 + "\n")
write(web, "backup.sql", "INSERT INTO t VALUES (1);\n")
rc, out = run("vorwatch-appscan", VORWATCH_WEB_ROOTS=web, VORWATCH_APP_DIRS=web, VORWATCH_DIR=os.path.join(top, "state"),
              VORWATCH_ADMIN_URLS=base + "/admin " + base + "/locked", VORWATCH_APP_EXTERNAL="false")
check("web: public .env and dump", "web" in out and ".env" in out and "backup.sql" in out, out)
check("web: open admin URL found, locked one quiet", "/admin\t" in out.replace(" answers", "\t") and "/locked" not in out, out)

# ---- passive web checks, HTTP and HTTPS
rc, out = run("vorwatch-webprobe", VORWATCH_PROBE_URLS=base + "/")
check("probe http: headers and cookie", "cookie sessionid lacks HttpOnly" in out and "X-Powered-By" in out and "madeupvalue" not in out, out)
openssl = shutil.which("openssl")
if openssl:
    key, crt = os.path.join(top, "k.pem"), os.path.join(top, "c.pem")
    cnf = write(top, "ssl.cnf", "[req]\ndistinguished_name=dn\n[dn]\n")
    made = subprocess.run([openssl, "req", "-config", cnf, "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5", "-subj", "/CN=localhost",
                    "-keyout", key, "-out", crt], capture_output=True, text=True)
    check("probe https: throwaway certificate made", made.returncode == 0, made.stderr)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(crt, key)
    tls = serve(ctx)
    rc, out = run("vorwatch-webprobe", VORWATCH_PROBE_URLS="https://127.0.0.1:%d/" % tls.server_port)
    check("probe https: HSTS and expiring certificate", "Strict-Transport-Security" in out and "certificate ends in" in out, out)
    tls.shutdown()
else:
    print("SKIP  probe https: no openssl")
plain.shutdown()
print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
