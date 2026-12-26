"""Every outbound alert channel with planted fake secrets, against local stand-ins. Nothing leaves this machine."""
import base64
import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
if os.name == "nt":
    print("skipped: the vorwatch script runs on Linux")
    sys.exit(0)
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed, seen, mode = [], [], ["ok"]


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(str(detail)[:600])


# made up, and put together here so that no scanner takes them for real ones
SECRETS = {"aws": "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYFAKEKEY99", "password": "Sup3r" + "FakePassw0rd",
           "ghp": "ghp_" + "FAKE1234567890abcdefFAKE1234567890ab", "postgres": "pgFake" + "Pass77",
           "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJlZmFrZTEyMw",
           "stripe": "sk_live_" + "FAKE51abcdefghij1234567890", "slack": "xoxb-" + "1111111111-2222222222-FAKEfakeFAKE"}
LINES = ["CRITICAL: env AWS_SECRET_ACCESS_KEY=%(aws)s", "CRITICAL: config password=%(password)s",
         "CRITICAL: log holds %(ghp)s", "CRITICAL: url postgres://app:%(postgres)s@db.internal:5432/x",
         "CRITICAL: cookie %(jwt)s", "CRITICAL: threat blocklist key %(stripe)s", "Rootkit scan (rkhunter) reported: %(slack)s",
         "CRITICAL: " + "x" * 1400 + " token=%(ghp)s"]
ALERTS = "".join(l % SECRETS + "\n" for l in LINES)


class Stand(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        seen.append((self.path, body.decode("utf-8", "replace")))
        if mode[0] == "drop":
            self.close_connection = True
            return
        status = int(mode[0]) if mode[0] != "ok" else 200
        data = {}
        if "search" in self.path:
            data = {"issues": []}
        elif self.path.startswith("/rest/"):
            data = {"key": "OPS-1"}
        elif self.path == "/repos/me/ops":
            data = {"private": True}
        elif "/issues?" in self.path:
            data = []
        elif "/issues" in self.path:
            data = {"number": 1}
        self.send_response(status)
        self.send_header("Content-Length", str(len(json.dumps(data))))
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = answer


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % server.server_port
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 0))
udp.settimeout(5)
tmp = tempfile.mkdtemp(prefix="vwleak-")
CONF = os.path.join(tmp, "cloud.conf")
SWITCHES = "slack telegram alert-webhook discord teams ntfy pagerduty signed-webhook google-chat jira github-issues webhook email"
with open(CONF, "w") as f:
    f.write("".join("VORWATCH_CLOUD_%s=on\n" % n.upper().replace("-", "_") for n in SWITCHES.split()))
env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
env.update(
    VORWATCH_CLOUD_CONF=CONF, VORWATCH_DIR=tmp, VORWATCH_CONFIG=os.path.join(tmp, "none"), VORWATCH_NOTIFY_NAME="web1",
    VORWATCH_RETRY_WAITS="0 0 0", VORWATCH_SLACK_WEBHOOK_URL=base + "/slack", VORWATCH_TELEGRAM_BOT_TOKEN="123:abc",
    VORWATCH_TELEGRAM_CHAT_ID="1", VORWATCH_TELEGRAM_API_BASE=base, VORWATCH_ALERT_WEBHOOK_URL=base + "/hook",
    VORWATCH_DISCORD_WEBHOOK_URL=base + "/discord", VORWATCH_TEAMS_WEBHOOK_URL=base + "/teams",
    VORWATCH_NTFY_URL=base + "/topic", VORWATCH_PAGERDUTY_ROUTING_KEY="a" * 32, VORWATCH_PAGERDUTY_URL=base + "/pager",
    VORWATCH_SIGNED_WEBHOOK_URL=base + "/signed", VORWATCH_SIGNED_WEBHOOK_SECRET="signing-secret-0123456789",
    VORWATCH_GOOGLE_CHAT_WEBHOOK_URL=base + "/gchat", VORWATCH_JIRA_URL=base, VORWATCH_JIRA_PROJECT="OPS",
    VORWATCH_JIRA_TOKEN="t" * 20, VORWATCH_GITHUB_ISSUES_REPO="me/ops", VORWATCH_GITHUB_ISSUES_TOKEN="t" * 20,
    VORWATCH_GITHUB_API_BASE=base, VORWATCH_WEBHOOK_URL=base + "/primary", VORWATCH_EMAIL_TO="ops@example.com",
    VORWATCH_RESEND_API_KEY="fake-key", VORWATCH_EMAIL_API_URL=base + "/email")


def leaks(text):
    return [name for name, value in SECRETS.items() if value in text]


def state(service):
    return os.path.exists(os.path.join(tmp, "notify-state", service))


def tool(name, text=ALERTS, *args, **extra):
    return subprocess.run([sys.executable, os.path.join(BIN, name), *args], input=text, env=dict(env, **extra),
                          capture_output=True, text=True, timeout=120)


def shell(code, **extra):
    """the script's own functions, without running a command"""
    load = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; '
    script = load + '_SELF_DIR="%s"; RUN_ALERTS="$ALERTS_IN"; %s' % (BIN, code)
    return subprocess.run(["bash", "-c", script, os.path.join(BIN, "vorwatch")], env=dict(env, ALERTS_IN=ALERTS, **extra),
                          capture_output=True, text=True, timeout=120)


def sent(start=""):
    return [(p, b) for p, b in seen if p.startswith(start)]


def decoded(body):
    out = body
    for a in json.loads(body).get("attachments", []):
        if "content" in a and isinstance(a["content"], str):
            out += base64.b64decode(a["content"]).decode("utf-8", "replace")
    return out


def check(label, path, result):
    got = sent(path)
    text = "".join(decoded(b) if b else "" for _, b in got)
    report(label + ": sent, no secret", bool(got) and not leaks(text), (leaks(text), len(got), result.stdout, result.stderr))


# ---- every channel, secrets planted
for name, paths in (("vorwatch-notify", ("/slack", "/bot", "/hook")),
                    ("vorwatch-notify-chat", ("/discord", "/teams", "/pager", "/")),
                    ("vorwatch-notify-more", ("/signed", "/gchat", "/rest/api/2/issue", "/repos/me/ops/issues"))):
    seen.clear()
    r = tool(name)
    for path in paths:
        check(name + " " + path, path, r)
seen.clear()
r = shell("notify_webhook")
check("primary webhook", "/primary", r)
report("primary webhook keeps the alert words", "Rootkit scan" in "".join(b for _, b in seen), seen)
seen.clear()
r = shell("check_urgent_and_notify")
check("urgent email", "/email", r)
seen.clear()
r = shell('send_report_email "Vorwatch Digest %s" "$ALERTS_IN"' % SECRETS["ghp"])
check("digest email", "/email", r)
seen.clear()
r = shell('send_email "s %s" "$ALERTS_IN"' % SECRETS["ghp"])
check("plain email", "/email", r)
r = tool("vorwatch-export", ALERTS, "syslog", "--plain-alerts", VORWATCH_SYSLOG_ADDR="udp://127.0.0.1:%d" % udp.getsockname()[1])
got = "".join(udp.recv(65000).decode() for _ in LINES)
report("syslog: sent, no secret", not leaks(got), (leaks(got), r.stderr))

# scheduled reports
os.environ.update({k: v for k, v in env.items() if k.startswith("VORWATCH_")})
loader = importlib.machinery.SourceFileLoader("sched", os.path.join(BIN, "vorwatch-schedule"))
sched = importlib.util.module_from_spec(importlib.util.spec_from_loader("sched", loader))
loader.exec_module(sched)
blocks = [("title", "Report"), ("h2", "Summary"), ("p", " ".join(l % SECRETS for l in LINES[:7]))]
for channel, path in (("slack", "/slack"), ("telegram", "/bot"), ("webhook", "/hook"), ("email", "/email")):
    seen.clear()
    sched.deliver({"name": "w", "to": [{"address": "a@example.com", "content": "all", "format": "html"}]}, channel, blocks)
    text = "".join(decoded(b) for _, b in sent(path))
    report("scheduled %s: sent, no secret" % channel, bool(sent(path)) and not leaks(text), leaks(text))

# the redactor leaves Vorwatch's own words alone
cloud = sys.modules.get("vorwatch-cloud") or sched.rv.vwg.load("vorwatch-cloud")
for line in ("TOKEN-WATCH: Cloudflare API token expires in 3 day(s)", "APP-WATCH: secrets: /srv/app/config.js:3",
             "Critical file hash changed: /etc/ssh/sshd_config from 203.0.113.9"):
    report("kept: " + line[:30], cloud.redact_secrets(line) == line, cloud.redact_secrets(line))

# ---- failures: retried, kept for status, then cleared
ONE = "CRITICAL: x\n"


def only(channel):
    keys = [k for k in env if k.endswith(("_WEBHOOK_URL", "ROUTING_KEY", "NTFY_URL", "BOT_TOKEN", "CHAT_ID"))]
    keep = {"slack": "VORWATCH_SLACK_WEBHOOK_URL"}[channel]
    return {k: "" for k in keys if k != keep}


for answer, tries in (("500", 4), ("429", 4), ("drop", 4), ("401", 1)):
    seen.clear()
    mode[0] = answer
    r = tool("vorwatch-notify", ONE, **only("slack"))
    report("slack %s: %d request(s), marked" % (answer, tries), len(sent("/slack")) == tries and state("slack") and r.returncode == 1,
           (len(seen), r.stderr))
    seen.clear()
    r = shell("notify_webhook")
    report("primary %s: %d request(s), marked" % (answer, tries), len(sent("/primary")) == tries and state("webhook"), (len(seen), r.stderr))
    for name in os.listdir(os.path.join(tmp, "notify-state")):
        os.remove(os.path.join(tmp, "notify-state", name))

mode[0] = "500"
tool("vorwatch-notify", ONE, **only("slack"))
shell("notify_webhook")
r = shell("cmd_status")
report("status warns for each", "not delivered by slack" in r.stdout and "not delivered by webhook" in r.stdout
       and base not in r.stdout, r.stdout + r.stderr)
mode[0] = "ok"
tool("vorwatch-notify", ONE, **only("slack"))
shell("notify_webhook")
report("cleared by a send that works", not state("slack") and not state("webhook"))

# ---- urgent email: muted only once it has gone
urgent = os.path.join(tmp, "email-urgent-state.txt")
for path in (urgent, os.path.join(tmp, "alerts.log")):
    if os.path.exists(path):
        os.remove(path)
for answer in ("500", "drop"):
    mode[0] = answer
    seen.clear()
    r = shell("check_urgent_and_notify")
    with open(os.path.join(tmp, "alerts.log")) as f:
        log = f.read()
    report("email %s: 4 tries, not muted, logged" % answer, len(sent("/email")) == 4 and os.path.getsize(urgent) == 0
           and "EMAIL-ERROR" in log and state("email") and r.returncode == 0, (len(seen), log, r.stderr))
mode[0] = "ok"
seen.clear()
shell("check_urgent_and_notify")
report("email sends again, then mutes", len(sent("/email")) == 1 and os.path.getsize(urgent) > 0 and not state("email"), seen)
seen.clear()
shell("check_urgent_and_notify")
report("muted after a send", not sent("/email"), seen)

r = tool("vorwatch-notify-chat", ONE, VORWATCH_PAGERDUTY_ROUTING_KEY="a" * 30)
report("short PagerDuty key is explained", "32 letters and digits" in r.stderr and "a" * 30 not in r.stderr, r.stderr)

server.shutdown()
udp.close()
shutil.rmtree(tmp, ignore_errors=True)
print("%d failed" % len(failed) if failed else "all passed")
sys.exit(1 if failed else 0)
