"""Signed webhook, Google Chat, Jira and GitHub issues against a local mock. Nothing leaves this machine."""
import hashlib
import hmac
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
TOOL = os.path.join(BIN, "vorwatch-notify-more")
failed = []
seen, issues, gh, private, code = [], {}, {}, [True], [200]


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(detail)


class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, body):
        u = urllib.parse.urlsplit(self.path)
        seen.append((self.command, u.path, dict(self.headers), body))
        data = {}
        labels = json.loads(body) if body else {}
        if "search" in u.path:
            label = urllib.parse.parse_qs(u.query)["jql"][0].split('labels = "')[1].split('"')[0]
            data = {"issues": [{"key": issues[label]}] if label in issues else []}
        elif u.path == "/rest/api/2/issue":
            data = {"key": "OPS-%d" % (len(issues) + 1)}
            issues[labels["fields"]["labels"][1]] = data["key"]
        elif u.path == "/repos/me/ops":
            data = {"private": private[0]}
        elif u.path == "/repos/me/ops/issues" and self.command == "GET":
            label = urllib.parse.parse_qs(u.query)["labels"][0]
            data = [{"number": gh[label]}] if label in gh else []
        elif u.path == "/repos/me/ops/issues":
            data = {"number": len(gh) + 1}
            gh[labels["labels"][1]] = data["number"]
        self.send_response(code[0])
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        self.answer(b"")

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers["Content-Length"])))


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % server.server_port
tmp = tempfile.mkdtemp(prefix="vwnm-")
SECRET, TOKEN = "signing-secret-0123456789", "tokentokentoken123"
env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
env.update(VORWATCH_RETRY_WAITS="", VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_DIR=tmp, VORWATCH_CONFIG=os.path.join(tmp, "none"),
           VORWATCH_NOTIFY_NAME="web1", VORWATCH_SIGNED_WEBHOOK_URL=base + "/signed", VORWATCH_SIGNED_WEBHOOK_SECRET=SECRET,
           VORWATCH_GOOGLE_CHAT_WEBHOOK_URL=base + "/chat", VORWATCH_JIRA_URL=base, VORWATCH_JIRA_PROJECT="OPS",
           VORWATCH_JIRA_TOKEN=TOKEN, VORWATCH_JIRA_EMAIL="a@example.com", VORWATCH_GITHUB_ISSUES_REPO="me/ops",
           VORWATCH_GITHUB_ISSUES_TOKEN=TOKEN, VORWATCH_GITHUB_API_BASE=base)
ALERTS = "CRITICAL: bad login by bob@corp.com from 10.1.2.3 <!here>\nminor thing\n"


def run(*args, text=ALERTS):
    return subprocess.run([sys.executable, TOOL, *args], input=text, env=env, capture_output=True, text=True, timeout=60)


def posts(path):
    return [s for s in seen if s[0] == "POST" and s[1] == path]


r = run()
report("off by default: nothing sent", r.returncode == 0 and not seen, r.stderr)
for name in ("signed-webhook", "google-chat", "jira", "github-issues"):
    subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-cloud"), "on", name], env=env, check=True, capture_output=True)
r = run("--test")
report("--test creates no ticket", r.returncode == 0 and not issues and not posts("/rest/api/2/issue"), r.stdout + r.stderr)
seen.clear()
os.replace(os.path.join(tmp, "outbound.jsonl"), os.path.join(tmp, "outbound.test"))
r = run()
report("all four run", r.returncode == 0 and len(issues) == 1 and len(gh) == 1, r.stdout + r.stderr)
_, _, h, body = posts("/signed")[0]
want = "sha256=" + hmac.new(SECRET.encode(), h["X-Vorwatch-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
report("signature covers timestamp and body", h["X-Vorwatch-Signature"] == want)
sent = b" ".join(s[3] for s in seen).decode()
report("redacted, urgent only", not any(x in sent for x in ("bob@corp.com", "10.1.2.3", "minor", SECRET, TOKEN)), sent)
report("no chat mention syntax", "<" not in posts("/chat")[0][3].decode())
with open(os.path.join(tmp, "outbound.jsonl"), encoding="utf-8") as f:
    book = f.read()
report("every call recorded, without secrets", book.count("\n") == len(seen) and SECRET not in book and TOKEN not in book, book)
seen.clear()
r = run()
report("no second ticket (local record)", len(issues) == 1 and not posts("/rest/api/2/issue") and "1 already filed" in r.stdout, r.stdout)
os.replace(os.path.join(tmp, "tickets.json"), os.path.join(tmp, "tickets.old"))
r = run()
report("no second ticket when the record is lost", len(issues) == 1 and not posts("/rest/api/2/issue")
       and not posts("/repos/me/ops/issues"), r.stdout)
r = run(text="".join("CRITICAL: item %s\n" % c for c in "abcdefg"))
report("at most 5 new tickets a run", len(posts("/rest/api/2/issue")) == 5 and "2 left" in r.stdout, r.stdout)
seen.clear()
r = run(text="CRITICAL: later one\n")
report("the ones over the limit are filed next run", len(posts("/rest/api/2/issue")) == 3, r.stdout)
seen.clear()
private[0] = False
r = run(text="CRITICAL: another\n")
report("a public repository gets nothing", not posts("/repos/me/ops/issues") and "not private" in r.stdout, r.stdout)
seen.clear()
code[0] = 500
r = run(text="CRITICAL: fresh one\n")
report("errors create nothing and hide secrets", r.returncode == 1 and not posts("/rest/api/2/issue")
       and SECRET not in r.stderr + r.stdout and TOKEN not in r.stderr + r.stdout, r.stdout + r.stderr)
seen.clear()
env["VORWATCH_OFFLINE"] = "true"
run()
report("offline blocks all", not seen)
server.shutdown()
server.server_close()
shutil.rmtree(tmp)
sys.exit(1 if failed else 0)
