"""Closing library tickets against a local mock. Nothing leaves this machine."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ticketclose")
seen = []
T = "Vorwatch on web1: LIB-VULN-WATCH: npm %s 1.0 has GHSA-%s (HIGH), fixed in 2.0"
TITLES = {1: T % ("gone", "a"), 2: T % ("still", "b"), 3: "Vorwatch on other: LIB-VULN-WATCH: npm x 1 has Y (LOW)",
          4: "Vorwatch on web1: CRITICAL: something else", 5: T.replace("npm", "PyPI") % ("unscanned", "c")}


class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        seen.append((self.command, self.path.split("?")[0], self.rfile.read(n).decode()))
        data = {}
        if "search" in self.path:
            data = {"issues": [{"key": "OPS-%d" % k, "fields": {"summary": v}} for k, v in TITLES.items()]}
        elif self.path.split("?")[0].endswith("/transitions") and self.command == "GET":
            data = {"transitions": [{"id": "31", "to": {"statusCategory": {"key": "done"}}}]}
        elif self.path == "/repos/me/ops":
            data = {"private": True}
        elif self.command == "GET":
            data = [{"number": k, "title": v, "body": ""} for k, v in TITLES.items()]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = do_PATCH = answer


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % server.server_port
tmp = tempfile.mkdtemp(prefix="vwtc-")
conf = os.path.join(tmp, "cloud.conf")
env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
env.update(VORWATCH_CLOUD_CONF=conf, VORWATCH_DIR=tmp, VORWATCH_CONFIG=os.path.join(tmp, "none"),
           VORWATCH_NOTIFY_NAME="web1", VORWATCH_JIRA_URL=base, VORWATCH_JIRA_PROJECT="OPS", VORWATCH_JIRA_TOKEN="t",
           VORWATCH_JIRA_EMAIL="a@example.com", VORWATCH_GITHUB_ISSUES_REPO="me/ops", VORWATCH_GITHUB_ISSUES_TOKEN="t",
           VORWATCH_GITHUB_API_BASE=base)
SCAN = "STAT\tnpm\t3\t1\nFIND\tnpm\tstill\t1.0\tGHSA-b\tHIGH\t2.0\t/srv/x\t\nOK\tcomplete\n"


def run(text, *args):
    del seen[:]
    r = subprocess.run([sys.executable, TOOL, *args], input=text, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


run(SCAN)
assert not seen, "off by default"
for name in ("jira", "github-issues"):
    subprocess.run([sys.executable, os.path.join(os.path.dirname(TOOL), "vorwatch-cloud"), "on", name], env=env,
                   capture_output=True, check=True, timeout=60)
for bad in (SCAN.replace("OK\tcomplete\n", ""), SCAN + "GAP\tsomething\n", SCAN + "ERR\tboom\n"):
    assert "no ticket touched" in run(bad) and not seen, bad
assert "would update" in run(SCAN, "--dry-run") and all(c == "GET" for c, _, _ in seen), seen
out = run(SCAN)
assert "jira: closed OPS-1" in out and "github-issues: closed 1" in out and out.count("closed") == 2, out
writes = sorted((c, p) for c, p, _ in seen if c != "GET")
assert writes == [("PATCH", "/repos/me/ops/issues/1"), ("POST", "/repos/me/ops/issues/1/comments"),
                  ("POST", "/rest/api/2/issue/OPS-1/comment"), ("POST", "/rest/api/2/issue/OPS-1/transitions")], writes
server.shutdown()
print("ok  ticketclose")
