"""Fixture tests for vorwatch-appscan and its wiring. Run: python test_appscan.py"""
import gzip
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, "bin", "vorwatch-appscan")
MAIN = os.path.join(HERE, "bin", "vorwatch")
BASH = shutil.which("bash")
failed = []


def check(label, ok):
    print(("pass  " if ok else "FAIL  ") + label)
    if not ok:
        failed.append(label)


def put(base, rel, text):
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", newline="\n") as f:
        f.write(text)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response({"/admin": 200, "/closed": 403, "/moved": 302}.get(self.path, 404))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def run(env, *args):
    r = subprocess.run([sys.executable, HELPER, *args], env=dict(os.environ, **env), capture_output=True, text=True, timeout=180)
    return r.stdout


tmp = tempfile.mkdtemp(prefix="appscan-test-").replace("\\", "/")
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % srv.server_address[1]
token = "gh" + "p_" + "Zz9" * 12
key = "sk_" + "live_" + "Ab3" * 10
try:
    bad, web = tmp + "/apps/bad", tmp + "/web"
    put(bad, ".git/config", "[remote \"o\"]\n\turl = https://x:%s@example.invalid/r.git\n" % token)
    put(bad, "package.json", "{}")
    put(bad, ".env", "PRESENT=1\nEMPTY_TOKEN=\n")
    put(bad, "server.js", "if (supplied !== process.env.ADMIN_SECRET) no();\n"
        "const {SESSION_KEY, MODE='x'} = process.env;\nlet a = process.env.EMPTY_TOKEN || '';\n"
        "let b = process.env.OK_TOKEN || 'd'; let c = process.env.PRESENT;\n")
    put(bad, "w.py", "import os\nx=os.environ['PY_SECRET']\ny=os.getenv('FALLBACK_KEY', 'z')\nz=os.environ.get('PY_TOKEN')\n")
    put(web, "conf.js", "const k = '%s';\n" % key)
    for f in (".env", "a.bak", "app.js.map", "NOTES.md", "dump.sql", "site.zip", "_dev/x.txt", ".git/config", "index.html", ".well-known/security.txt"):
        put(web, f, "x\n")
    # the bad app is running and listens on every interface, so its findings stay HIGH
    proc = tmp + "/nosys/proc"
    put(proc, "7/cmdline", "node\0server.js\0")
    put(proc, "7/cwd", bad)
    put(proc, "7/fd/3", "socket:[55]")
    put(proc, "net/tcp", "head\n 0: 00000000:0BB8 00000000:0000 0A 0 0 0 0 0 55\n")
    base = {"VORWATCH_APP_DIRS": tmp + "/apps", "VORWATCH_WEB_ROOTS": web, "VORWATCH_SYS_ROOT": tmp + "/nosys",
            "VORWATCH_ADMIN_URLS": "%s/admin %s/closed %s/moved" % (url, url, url), "VORWATCH_APP_ALLOW": ""}
    out = run(base)
    print(out)
    finds = [l for l in out.splitlines() if l.startswith("FIND")]
    text = "\n".join(finds)
    check("all seven self-tests pass", all("OK\tself-test " + c in out for c in ("secrets", "env", "files", "admin", "code", "context", "proof")))
    check("no errors on a readable fixture", "\nERR" not in "\n" + out)
    check("git credential found", "git remote URL" in text)
    check("web secret found, by type", "payment live secret key" in text)
    check("no secret value printed", token not in out and key not in out)
    for n in ("ADMIN_SECRET", "SESSION_KEY", "EMPTY_TOKEN", "PY_SECRET", "PY_TOKEN"):
        check("unset %s reported" % n, n in text)
    for n in ("OK_TOKEN", "FALLBACK_KEY", "PRESENT", "MODE"):
        check("%s quiet" % n, n not in text)
    for n in (".env", "a.bak", "app.js.map", "NOTES.md", "dump.sql", "site.zip", "_dev", ".git"):
        check("public file %s flagged" % n, any(l.split("\t")[3].replace("\\", "/").endswith("/web/" + n) for l in finds))
    check("normal files quiet", "index.html" not in text and "security.txt" not in text)
    check("open admin URL flagged, others not", "/admin\t" in text and "/closed" not in text and "/moved" not in text)

    clean, cweb = tmp + "/clean/app", tmp + "/cweb"
    put(clean, "package.json", "{}")
    put(clean, ".env", "ADMIN_SECRET=s\n")
    put(clean, "server.js", "process.env.ADMIN_SECRET;\n")
    put(cweb, "index.html", "<p>hi</p>\n")
    out = run(dict(base, VORWATCH_APP_DIRS=tmp + "/clean", VORWATCH_WEB_ROOTS=cweb, VORWATCH_ADMIN_URLS=url + "/closed"))
    check("clean fixture is silent", "FIND" not in out and "\nERR" not in "\n" + out)

    out = run(dict(base, VORWATCH_ADMIN_URLS="", VORWATCH_WEB_ROOTS=tmp + "/missing"))
    check("unconfigured URLs and a missing folder are reported", "no admin URLs" in out and "does not exist" in out)
    out = run(dict(base, VORWATCH_ADMIN_URLS="http://example.invalid/admin %s/nothing http://127.0.0.1:1/x" % url))
    check("non-loopback refused, 404 and dead port reported", out.count("could not be tested") == 3)
    out = run(dict(base, VORWATCH_APP_TIMEOUT="-1"))
    check("time limit is reported", "time or file limit" in out)
    put(tmp, "allow", "files *a.bak *\n")
    out = run(dict(base, VORWATCH_APP_ALLOW=tmp + "/allow"))
    check("allowlist silences one finding", "a.bak" not in out and "1 allowlisted" in out)

    # ---- 0.17: private key needs a body
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDAbc123456789"
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    kw = tmp + "/keys"
    put(kw, "docs.html", "<pre>%s\n...\n-----END PRIVATE KEY-----</pre> Paste the text after %s here.\n" % (begin, begin))
    put(kw, "real.txt", "%s\n%s\n" % (begin, body))
    put(kw, "account.json", '{"private_key":"%s\\n%s\\n"}\n' % (begin, body))
    put(kw, "old.txt", "-----BEGIN RSA " + "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n%s\n" % body)
    out = run(dict(base, VORWATCH_WEB_ROOTS=kw, VORWATCH_APP_DIRS=tmp + "/clean0" if os.makedirs(tmp + "/clean0") else tmp + "/clean0", VORWATCH_ADMIN_URLS="none"))
    hit = [l.split("\t")[3].replace("\\", "/").rsplit("/", 1)[1] for l in out.splitlines() if "private key" in l]
    check("real private keys found (plain, escaped, with headers)", sorted(hit) == ["account.json", "old.txt", "real.txt"])
    check("documentation BEGIN line stays quiet", "docs.html" not in out)

    # ---- context, proof, tried, fixed: a small server with one site
    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            f = sysr + "/var/www/site/leak.sql"       # the only file served; the request never builds a path
            ok = self.path == "/leak.sql" and os.path.isfile(f)
            data = open(f, "rb").read() if ok else b""
            self.send_response(200 if ok else 403)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    site = http.server.HTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    sysr = tmp + "/sys"
    put(sysr, "etc/nginx/sites-enabled/a", "server {\n listen %d;\n server_name shop.invalid;\n root /var/www/site;\n"
        " location /api { proxy_pass http://127.0.0.1:3000; }\n}\n" % site.server_address[1])
    put(sysr, "var/www/site/leak.sql", "insert 1\n")
    put(sysr, "var/www/site/kept.sql", "insert 2\n")
    put(sysr, "var/www/site/index.html", "hi\n")
    hook = "const express = require('express');\napp.post('/webhook/pay', (req, res) => { ship(req.body) });\n" \
           "app.get('/admin/list', (req, res) => { res.json(all()) });\n"
    for name in ("live", "local", "old"):
        put(sysr, "srv/%s/package.json" % name, "{}")
        put(sysr, "srv/%s/app.js" % name, hook)
    # live: a systemd unit plus a process behind the proxy; local: PM2 entry only; old: nothing
    put(sysr, "etc/systemd/system/live.service", "[Service]\nWorkingDirectory=/srv/live\nExecStart=/usr/bin/node app.js\n")
    put(sysr, "etc/systemd/system/multi-user.target.wants/live.service", "x")
    put(sysr, "proc/9/cmdline", "node\0app.js\0")
    put(sysr, "proc/9/cwd", sysr + "/srv/live")
    put(sysr, "proc/9/fd/1", "socket:[77]")
    put(sysr, "proc/net/tcp", "head\n 0: 0100007F:0BB8 00000000:0000 0A 0 0 0 0 0 77\n")
    put(sysr, "root/.pm2/dump.pm2", '[{"pm_cwd": "/srv/local", "status": "online"}]')
    line = '203.0.113.9 - - [%s:10:00:00 +0000] "%s HTTP/1.1" %s 5 "-" "curl"\n'
    put(sysr, "var/log/nginx/access.log", line % ("03/Feb/2026", "GET /leak.sql?token=SEKRETQUERY", "200") +
        line % ("05/Feb/2026", "POST /api/webhook/pay", "404"))
    with gzip.open(sysr + "/var/log/nginx/access.log.2.gz", "wt") as f:
        f.write(line % ("10/Jan/2026", "GET /leak.sql", "403") + line % ("09/Jan/2026", "GET /index.html", "200"))
    s17 = {"VORWATCH_APP_DIRS": sysr + "/srv", "VORWATCH_WEB_ROOTS": "", "VORWATCH_SYS_ROOT": sysr, "VORWATCH_ADMIN_URLS": "none",
           "VORWATCH_APP_ALLOW": "", "VORWATCH_GITLEAKS": "", "VORWATCH_APP_EXTERNAL": "true"}
    ledger, snap = tmp + "/ledger.json", tmp + "/snap.txt"
    args = ("--ledger", ledger, "--snapshot", snap)

    def rows(out):
        return [l.split("\t") for l in out.splitlines() if l.startswith("FIND")]

    def pick(out, where, what=""):
        return next((r for r in rows(out) if where in r[3].replace("\\", "/") and what in r[4]), [""] * 9)

    out = run(s17, *args)
    print(out)
    check("no errors on the site fixture", "\nERR" not in "\n" + out)
    check("running and proxied code stays HIGH", pick(out, "/srv/live/", "webhook")[2] == "HIGH" and pick(out, "/srv/live/", "admin")[2] == "HIGH")
    check("running without a public route is MEDIUM", pick(out, "/srv/local/", "webhook")[2] == "MEDIUM")
    check("dormant folder drops to LOW", pick(out, "/srv/old/", "webhook")[2] == "LOW")
    served, blocked = pick(out, "leak.sql"), pick(out, "kept.sql")
    check("served file is proven, HIGH", served[2] == "HIGH" and "PROVEN" in served[7] and "shop.invalid/leak.sql" in served[7])
    check("blocked file drops to LOW", blocked[2] == "LOW" and "blocked" in blocked[7])
    check("every finding says why and how", all(len(r) == 9 and r[5] and r[6] for r in rows(out)))
    check("tried: count, dates, codes, success, across .gz", "2 request(s) from 2026-01-10 to 2026-02-03" in served[8]
          and "200 x1" in served[8] and "403 x1" in served[8] and "1 SUCCEEDED" in served[8])
    check("tried: says how far the logs go", "logs go back to 2026-01-09" in blocked[8])
    check("tried: route under a proxy prefix", "1 request(s)" in pick(out, "/srv/live/", "webhook")[8])
    check("no query string printed", "SEKRETQUERY" not in out)
    exp = open(tmp + "/app-scan.json", encoding="utf-8").read()
    got = {e["where"].replace("\\", "/").rsplit("/", 1)[-1]: e for e in json.loads(exp)["findings"]}
    check("JSON export: exposure, advice, no query string", got["leak.sql"]["exposure"] == "served" and got["kept.sql"]["exposure"] == "blocked"
          and all(e["why"] and e["fix"] for e in got.values()) and "SEKRETQUERY" not in exp)
    check("JSON export: one history line per scan", '"high"' in open(tmp + "/app-history.jsonl").read())
    os.utime(sysr + "/var/www/site/kept.sql", (1600000000, 1600000000))
    check("tried: old file, short logs, said plainly", "not far enough" in pick(run(s17), "kept.sql")[8])

    out = run(s17, "--new", "--text", *args)
    check("--new is quiet when nothing changed", "nothing new since the last run" in out)
    os.remove(sysr + "/var/www/site/leak.sql")
    put(sysr, "var/www/site/extra.sql", "x")
    put(sysr, "var/www/site/refused.bak", "x")
    out = run(s17, "--new", "--text", *args)
    check("--new shows only the change", "extra.sql" in out and "kept.sql" not in out.split("FIXED")[0])
    check("a low file the web server refuses is not listed", "refused.bak" not in out)
    check("a removed problem is reported fixed and dated", "FIXED  files" in out and "leak.sql" in out and "verified 20" in out)
    put(sysr, "var/www/site/leak.sql", "insert 1\n")
    out = run(s17, *args)
    check("a returning problem is not listed as fixed", not any(l.startswith("FIXED") and "leak.sql" in l for l in out.splitlines()))
    os.remove(sysr + "/var/www/site/leak.sql")
    out = run(dict(s17, VORWATCH_APP_TIMEOUT="-1"), *args)
    check("a partial scan never says fixed", not any(l.startswith("FIXED") for l in out.splitlines()))

    # ---- a publishing folder with no .env that reads no secrets is not an error
    put(tmp, "pub/site/package.json", "{}")
    put(tmp, "pub/site/build.js", "const b = process.env.BASE_PATH;\n")
    put(sysr, "etc/systemd/system/multi-user.target.wants/live.service", "x")
    out = run(dict(s17, VORWATCH_APP_DIRS=tmp + "/pub"))
    check("no environment error without secrets", "cannot tell what environment" not in out)

    # ---- another scanner, only when installed
    put(tmp, "fake.py", "import json,sys\na=sys.argv\nsrc=a[a.index('--source')+1]\n"
        "json.dump([{'File':src+'/app.js','RuleID':'fake-rule','Secret':'HIDDENVALUE'}],open(a[a.index('--report-path')+1],'w'))\n")
    out = run(dict(s17, VORWATCH_GITLEAKS="%s %s" % (sys.executable.replace("\\", "/"), tmp + "/fake.py")))
    check("installed scanner is used and ranked, value not printed", "reported by gitleaks (fake-rule)" in out and "HIDDENVALUE" not in out)
    check("dormant folders are not sent to it", not any("external" in r[1] and "/old/" in r[3] for r in rows(out)))
    site.shutdown()
    site.server_close()

    # wiring: run the real script; alerts must appear once, then not repeat
    if BASH:
        data = tmp + "/data"
        env = dict(os.environ, **base)
        env.update(VORWATCH_DIR=data, VORWATCH_CONFIG=tmp + "/none.conf", VORWATCH_APP_HOURS="0",
                   VORWATCH_OFFLINE="true", VORWATCH_CLOUD_CONF=tmp + "/cloud.conf")   # no test may call out
        sh = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; '

        def bash(cmd):
            # load every function without running a command; $0 is the real script so helpers are found
            return subprocess.run([BASH, "-c", sh + cmd, MAIN.replace("\\", "/")], env=env, capture_output=True, text=True, errors="replace", timeout=300)

        def alerts():
            with open(data + "/alerts.log", encoding="utf-8", errors="replace") as f:
                return f.read()

        r = bash("check_app")
        first = alerts()
        check("check_app raises alerts", "APP-WATCH: admin" in first and "APP-WATCH: secrets" in first)
        check("check_app raises no errors", "APP-SCAN-ERROR" not in first)
        os.utime(data + "/app-stamp", (0, 0))
        bash("check_app")
        check("alerts do not repeat", alerts() == first)
        r = bash("report_app_text; cmd_app")
        check("report and app command print findings", "Application Checks" in r.stdout and "ADMIN_SECRET" in r.stdout)
        r = subprocess.run([BASH, MAIN.replace("\\", "/"), "report"], env=env, capture_output=True, text=True, errors="replace", timeout=300)
        check("full report includes the section", "Application Checks" in r.stdout)
        r = subprocess.run([BASH, MAIN.replace("\\", "/"), "app"], env=env, capture_output=True, text=True, errors="replace", timeout=300)
        check("vorwatch app runs", "open" not in r.stderr and "ADMIN_SECRET" in r.stdout)
        r = subprocess.run([BASH, MAIN.replace("\\", "/"), "app", "--new"], env=env, capture_output=True, text=True, errors="replace", timeout=300)
        check("vorwatch app --new runs", "nothing new" in r.stdout)
        r = bash("report_app_text")
        check("report shows why and how", "why it matters" in r.stdout and "how to fix" in r.stdout)
        os.remove(web + "/a.bak")
        os.utime(data + "/app-stamp", (0, 0))
        bash("check_app")
        r = bash("report_app_text")
        check("daily check records a fix", "FIXED files" in r.stdout and "a.bak" in r.stdout)
        os.utime(data + "/app-stamp", (0, 0))
        env["VORWATCH_ADMIN_URLS"] = ""
        bash("check_app")
        check("cannot-run raises APP-SCAN-ERROR", "APP-SCAN-ERROR: admin" in alerts())
finally:
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(tmp, ignore_errors=True)

print("\n%d failed" % len(failed))
sys.exit(1 if failed else 0)
