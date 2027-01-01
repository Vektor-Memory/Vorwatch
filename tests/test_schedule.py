"""Schedules: times, quiet hours, no duplicates, filters and switches. Fake local services only."""
import datetime
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
loader = importlib.machinery.SourceFileLoader("sched", os.path.join(BIN, "vorwatch-schedule"))
sched = importlib.util.module_from_spec(importlib.util.spec_from_loader("sched", loader))
loader.exec_module(sched)
UTC = datetime.timezone.utc


def at(*a):
    return datetime.datetime(*a, tzinfo=UTC).timestamp()


class Api(http.server.BaseHTTPRequestHandler):
    got, status = [], 200

    def do_POST(self):
        Api.got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(Api.status)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class Schedules(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        server = http.server.HTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Api.got, Api.status = [], 200
        url = "http://127.0.0.1:%d" % server.server_port
        env = {"VORWATCH_DIR": self.dir.name, "VORWATCH_CLOUD_CONF": os.path.join(self.dir.name, "cloud.conf"),
               "VORWATCH_RESEND_API_KEY": "k", "VORWATCH_EMAIL_API_URL": url + "/emails", "VORWATCH_RETRY_WAITS": "",
               "VORWATCH_SLACK_WEBHOOK_URL": url + "/slack", "VORWATCH_OFFLINE": ""}
        old = dict(os.environ)
        os.environ.update(env)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        self.write("cloud.conf", "VORWATCH_CLOUD_SLACK=on\n")
        self.scan("HIGH\t/srv/a.js:4\tshell call\twhy\tfix", "LOW\t/srv/b.js:1\tsmall thing\twhy\tfix")

    def write(self, name, text):
        with open(os.path.join(self.dir.name, name), "w", encoding="utf-8") as f:
            f.write(text)

    def scan(self, *rows):
        self.write("app-raw.txt", "OK\tx\n" + "".join("FIND\tcode\t%s\n" % r for r in rows))

    def cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = sched.main(list(args))
        return code, out.getvalue()

    def add(self, *args):
        code, out = self.cli("add", "s", "--tz", "UTC", "--every", "daily", "--time", "08:00", *args)
        self.assertEqual(code, 0, out)
        data = sched.load("schedules.json", list)
        data[0]["added"] = at(2026, 1, 1, 0, 0)
        sched.save("schedules.json", data)

    def run_at(self, *when):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return sched.run(at(*when))

    def test_times(self):
        self.assertEqual(sched.slot("0 8 * * mon", "UTC", at(2026, 1, 7, 0, 0)), at(2026, 1, 5, 8, 0))
        self.assertEqual(sched.slot("0 8 1 1,4,7,10 *", "UTC", at(2026, 3, 9, 0, 0), ahead=True), at(2026, 4, 1, 8, 0))
        self.assertEqual(sched.slot("*/20 9-10 * * *", "UTC", at(2026, 1, 1, 9, 45)), at(2026, 1, 1, 9, 40))
        for bad in ("* * *", "61 * * * *", "*/0 * * * *"):
            self.assertRaises(ValueError, sched.parse_cron, bad)

    def test_due_once_even_after_missed_runs(self):
        self.add("--to", "a@example.test")
        self.assertEqual(self.run_at(2026, 1, 1, 7, 0), 0)
        self.assertEqual(Api.got, [])
        self.run_at(2026, 1, 5, 12, 0)
        self.run_at(2026, 1, 5, 12, 15)
        self.assertEqual(len(Api.got), 1)

    def test_a_failed_send_is_retried(self):
        self.add("--to", "a@example.test")
        Api.status = 500
        self.assertEqual(self.run_at(2026, 1, 1, 9, 0), 1)
        Api.status = 200
        self.run_at(2026, 1, 1, 9, 15)
        self.run_at(2026, 1, 1, 9, 30)
        self.assertEqual(len(Api.got), 2)

    def test_recipients_severity_and_only_new(self):
        self.add("--to", "boss@example.test:summary:text", "--to", "dev@example.test:technical:html",
                 "--min-severity", "high", "--only-new", "--only-if-findings")
        self.run_at(2026, 1, 1, 9, 0)
        boss, dev = (b for _, b in Api.got)
        self.assertNotIn("html", boss)
        self.assertNotIn("attachments", boss)
        self.assertIn("TOP ACTIONS", boss["text"])
        self.assertNotIn("FINDINGS\n--------", boss["text"])
        self.assertIn("shell call", dev["html"])
        self.assertNotIn("small thing", dev["html"])
        self.assertNotIn("Top actions", dev["html"])
        self.run_at(2026, 1, 2, 9, 0)
        self.assertEqual(len(Api.got), 2, "nothing new, nothing sent")

    def test_quiet_hours_delay_and_pause_stops(self):
        self.add("--to", "a@example.test", "--quiet", "07:00-10:00")
        self.run_at(2026, 1, 1, 9, 0)
        self.assertEqual(Api.got, [])
        self.run_at(2026, 1, 1, 10, 0)
        self.assertEqual(len(Api.got), 1)
        self.assertEqual(self.cli("pause", "s")[0], 0)
        self.run_at(2026, 1, 2, 11, 0)
        self.assertEqual(len(Api.got), 1)

    def test_slack_folder_offline_and_bad_input(self):
        folder = os.path.join(self.dir.name, "out")
        self.add("--channel", "slack,folder", "--folder", folder)
        self.run_at(2026, 1, 1, 9, 0)
        self.assertEqual([p for p, _ in Api.got], ["/slack"])
        self.assertEqual(sorted(os.path.splitext(n)[1] for n in os.listdir(folder)), [".html", ".md", ".txt"])
        os.environ["VORWATCH_OFFLINE"] = "true"
        self.assertEqual(self.cli("test", "s")[0], 1)
        self.assertEqual(len(Api.got), 1)
        for bad in (["add", "../x", "--to", "a@example.test"], ["add", "y", "--to", "nobody"], ["add", "y"],
                    ["add", "y", "--to", "a@example.test", "--tz", "Mars/Base"]):
            self.assertEqual(self.cli(*bad)[0], 1, bad)
        self.write("schedules.json", "{broken")
        self.assertEqual(self.cli("add", "z", "--to", "a@example.test")[0], 1)


if __name__ == "__main__":
    unittest.main()
