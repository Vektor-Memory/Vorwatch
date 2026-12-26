"""sbom --online and the second certificate source, against a local stand-in."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed, seen = [], []


def check(name, ok, got=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(got)[:1500])


class Api(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append(self.path)
        code, body = 200, None
        if self.path.startswith("/ct1"):
            body = [{"name_value": "a.example.com"}]
        elif self.path.startswith("/ct2"):
            after = self.path.partition("after=")[2]
            body = {"": [{"id": "1", "dns_names": ["b.example.com", "other.org"]}], "1": [{"id": "2", "dns_names": ["c.example.com"]}]}.get(after, [])
        elif "/packages/lodash/" in self.path:
            body = {"licenses": ["MIT"]}
        elif "/packages/flask/" in self.path:
            body = {"licenses": ["non-standard"]}     # what the real service answers for flask 3.0.0
        else:
            code, body = 404, {}
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % srv.server_port
top = tempfile.mkdtemp()
with open(os.path.join(top, "requirements.txt"), "w") as f:
    f.write("lodash==4.17.15\nnope==1.0\nflask==3.0.0\n")
env = dict(os.environ, VORWATCH_DIR=top, VORWATCH_CLOUD_CONF=os.path.join(top, "cloud.conf"), VORWATCH_CONFIG=os.path.join(top, "none"),
           VORWATCH_PAR_ROOTS=top, VORWATCH_PAR_NO_PIP="1", VORWATCH_DEPSDEV_BASE=url, VORWATCH_DOMAINS="example.com",
           VORWATCH_CT_BASE=url + "/ct1", VORWATCH_CT2_BASE=url + "/ct2")


def run(tool, *args, **more):
    r = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, text=True, timeout=120,
                       env=dict(env, **more), cwd=top)
    return r.stdout + r.stderr


def report():
    with open(os.path.join(top, "licences.txt")) as f:
        return f.read()


out = run("vorwatch-sbom")
check("no lookup without --online", not seen and "MIT" not in report(), (seen, out))
out = run("vorwatch-sbom", "--online", VORWATCH_OFFLINE="true")
check("offline blocks the lookup", not seen and "offline" in out, (seen, out))
out = run("vorwatch-sbom", "--online")
check("licence filled in", "MIT" in report() and "1 package(s) without a licence" in out, (out, report()))
check("a licence the service cannot name is said, not dropped quietly", "deps.dev does not name" in out and "flask 3.0.0" in out, out)
out = run("vorwatch-cloud", "ct")
check("ct is off until turned on", "ct is off" in out, out)
run("vorwatch-cloud", "on", "ct")
out = run("vorwatch-cloud", "ct")
words = set(out.split())     # whole names, not substrings
check("both sources merged", {"a.example.com", "b.example.com", "c.example.com"} <= words and not {"other.org"} & words, out)
out = run("vorwatch-cloud", "ct", VORWATCH_CT_BASE="http://127.0.0.1:1/")
check("one source down is said, other used", "could not be looked up at crt.sh" in out and {"b.example.com"} <= set(out.split()), out)
srv.shutdown()
# the real service, only when asked for: VORWATCH_LIVE_TESTS=1 (sends these public names to api.deps.dev)
if os.environ.get("VORWATCH_LIVE_TESTS") == "1":
    with open(os.path.join(top, "requirements.txt"), "w") as f:
        f.write("requests==2.31.0\nflask==3.0.0\nvw-made-up-pkg-zzq==1.0.0\n")
    del env["VORWATCH_DEPSDEV_BASE"]
    out = run("vorwatch-sbom", "--online")
    check("live: licence named", "Apache-2.0" in report(), (out, report()))
    check("live: unnamed licence and unpublished name are said", "deps.dev does not name" in out and "1 package(s) without a licence" in out, out)
print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
