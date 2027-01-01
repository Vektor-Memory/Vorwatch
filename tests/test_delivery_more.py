"""The signed webhook, Google Chat, Jira, GitHub, ping, syslog and scheduled-report sends write a delivery log line,
against a local stand-in with made-up keys. Nothing leaves this machine."""
import contextlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
TOKEN, HOOK = "faketoken0123456789abcdef", "fakehookpath0123456789"
sys.dont_write_bytecode = True


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_t", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Stand(http.server.BaseHTTPRequestHandler):
    fail = False

    def log_message(self, *a):
        pass

    def reply(self, data, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if Stand.fail:
            return self.reply(b"no", 403)
        if "/search" in self.path:
            return self.reply(b'{"issues": []}')
        if "/issues?" in self.path:
            return self.reply(b"[]")
        if "/repos/" in self.path:
            return self.reply(b'{"private": true}')
        if "/api/push/" in self.path:
            return self.reply(b'{"ok": true}')
        self.reply(b"OK")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if Stand.fail:
            return self.reply(b"no", 403)
        if self.path.endswith("/issue"):
            return self.reply(b'{"id": "10000", "key": "VW-7"}', 201)
        if self.path.endswith("/issues"):
            return self.reply(b'{"id": 99, "number": 12}', 201)
        self.reply(b"ok")


class Lines(unittest.TestCase):
    def setUp(self):
        Stand.fail = False
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = base = "http://127.0.0.1:%d" % srv.server_port
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        conf = os.path.join(self.d, "cloud.conf")
        names = "SIGNED_WEBHOOK GOOGLE_CHAT JIRA GITHUB_ISSUES HEALTHCHECKS UPTIME_KUMA SLACK ALERT_WEBHOOK TELEGRAM SYSLOG"
        with open(conf, "w") as f:
            f.write("".join("VORWATCH_CLOUD_%s=on\n" % n for n in names.split()))
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
        env.update(VORWATCH_CLOUD_CONF=conf, VORWATCH_DIR=self.d, VORWATCH_CONFIG=os.path.join(self.d, "none.conf"),
                   VORWATCH_RETRY_WAITS="", VORWATCH_NOTIFY_NAME="box", HOME=self.d,
                   VORWATCH_SIGNED_WEBHOOK_URL=base + "/hooks/" + HOOK, VORWATCH_SIGNED_WEBHOOK_SECRET=TOKEN,
                   VORWATCH_GOOGLE_CHAT_WEBHOOK_URL=base + "/chat?token=" + TOKEN,
                   VORWATCH_JIRA_URL=base, VORWATCH_JIRA_PROJECT="VW", VORWATCH_JIRA_TOKEN=TOKEN,
                   VORWATCH_GITHUB_ISSUES_REPO="o/r", VORWATCH_GITHUB_ISSUES_TOKEN=TOKEN, VORWATCH_GITHUB_API_BASE=base,
                   VORWATCH_HEALTHCHECKS_URL=base + "/" + HOOK, VORWATCH_UPTIME_KUMA_URL=base + "/api/push/" + HOOK,
                   VORWATCH_SLACK_WEBHOOK_URL=base + "/s/" + HOOK, VORWATCH_ALERT_WEBHOOK_URL=base + "/a/" + HOOK,
                   VORWATCH_TELEGRAM_BOT_TOKEN="1:" + TOKEN, VORWATCH_TELEGRAM_CHAT_ID="5",
                   VORWATCH_TELEGRAM_API_BASE=base)
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def quiet(self, fn, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            return fn(*args), err.getvalue()

    def lines(self):
        path = os.path.join(self.d, "deliveries.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for secret in (TOKEN, HOOK, "CRITICAL", "Rootkit"):
            self.assertNotIn(secret, text)
        return [(e["service"], e["to"], e["id"]) for e in map(json.loads, text.splitlines())]

    def alerts(self, module):
        stdin = mock.Mock(buffer=io.BytesIO(b"CRITICAL: Rootkit scan x\n"))
        with mock.patch.object(sys, "stdin", stdin):
            return self.quiet(module.main, [])

    def test_webhook_chat_and_tickets(self):
        more = load("vorwatch-notify-more")
        code, err = self.alerts(more)
        self.assertEqual(code, 0, err)
        h = "127.0.0.1"
        self.assertEqual(self.lines(), [("signed-webhook", h, "accepted"), ("google-chat", h, "accepted"),
                                        ("jira", h, "VW-7"), ("github-issues", h, "12")])
        self.alerts(more)   # tickets already filed: nothing sent to them, so no line
        self.assertEqual([s for s, _, _ in self.lines()[4:]], ["signed-webhook", "google-chat"])

    def test_a_refused_send_writes_nothing(self):
        Stand.fail = True
        self.assertEqual(self.alerts(load("vorwatch-notify-more"))[0], 1)
        self.quiet(load("vorwatch-notify-chat").main, ["--ping", "ok"])
        self.assertEqual(self.lines(), [])

    def test_ping(self):
        code, err = self.quiet(load("vorwatch-notify-chat").main, ["--ping", "ok"])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.lines(), [("healthchecks", "127.0.0.1", "accepted"), ("uptime-kuma", "127.0.0.1", "accepted")])

    def test_scheduled_report(self):
        schedule = load("vorwatch-schedule")
        for channel in ("slack", "telegram", "webhook"):
            self.quiet(schedule.deliver, {"name": "w"}, channel, [("title", "Rootkit report")])
        self.assertEqual([s for s, _, _ in self.lines()], ["slack", "telegram", "alert-webhook"])

    def test_syslog(self):
        export = load("vorwatch-export")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            os.environ["VORWATCH_SYSLOG_ADDR"] = "udp://127.0.0.1:%d" % s.getsockname()[1]
            stdin = mock.Mock(buffer=io.BytesIO(b"CRITICAL: x\n"))
            with mock.patch.object(sys, "stdin", stdin):
                self.assertEqual(self.quiet(export.main, ["syslog", "--plain-alerts"])[0], 0)
        self.assertEqual(self.lines(), [("syslog", "127.0.0.1", "sent")])


if __name__ == "__main__":
    unittest.main()
