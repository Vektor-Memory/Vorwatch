"""Tickets: an alert whose ticket could not be opened (tracker down, or over the 5 a run limit) was lost or
stayed waiting until some other alert happened to come. Stand-in on this machine only; synthetic data."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class Tracker(http.server.BaseHTTPRequestHandler):
    down, made = False, []

    def log_message(self, *a):
        pass

    def reply(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if Tracker.down:
            self.reply(503, {})
        elif "/issues" in self.path:
            self.reply(200, [])
        else:
            self.reply(200, {"private": True})

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if Tracker.down:
            return self.reply(503, {})
        Tracker.made.append(sent["title"])
        self.reply(201, {"number": len(Tracker.made)})


class T(unittest.TestCase):
    def setUp(self):
        Tracker.down, Tracker.made = False, []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.dir = tempfile.mkdtemp()
        conf = os.path.join(self.dir, "cloud.conf")
        with open(conf, "w") as f:
            f.write("VORWATCH_CLOUD_GITHUB_ISSUES=on\n")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_DIR=self.dir, VORWATCH_CLOUD_CONF=conf, VORWATCH_RETRY_WAITS="",
                        VORWATCH_GITHUB_ISSUES_REPO="o/r", VORWATCH_GITHUB_ISSUES_TOKEN="test-token",
                        VORWATCH_GITHUB_API_BASE="http://127.0.0.1:%d" % self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_it(self, text):
        return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-notify-more")],
                              input=text.encode(), env=self.env, capture_output=True, timeout=60)

    def test_tracker_down_then_back(self):
        Tracker.down = True
        self.assertEqual(self.run_it("Critical file hash changed: /etc/example\n").returncode, 1)
        Tracker.down = False
        self.run_it("")   # the alert is not raised a second time
        self.assertEqual(len(Tracker.made), 1, Tracker.made)
        self.run_it("")
        self.assertEqual(len(Tracker.made), 1, Tracker.made)

    def test_over_the_limit_without_new_alerts(self):
        self.run_it("".join("Critical file hash changed: /etc/example-%s\n" % c for c in "abcdefgh"))
        self.assertEqual(len(Tracker.made), 5)
        self.run_it("")
        self.assertEqual(len(Tracker.made), 8, Tracker.made)

    def test_check_runs_the_helper_while_alerts_wait(self):
        with open(os.path.join(ROOT, "bin", "vorwatch"), encoding="utf-8") as f:
            code = f.read()
        start = code.index("\nnotify_more() {")
        func = code[start:code.index("\n}\n", start) + 3]
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs a Unix bash")
        script = ('_helper_bin() { [ "$1" = vorwatch-notify-more ] && echo x; }\n_with_conf() { echo called; }\n'
                  'python3() { :; }\nDIR="$1"; RUN_ALERTS=""\n' + func.replace(" >/dev/null 2>>", " 2>>") + "notify_more\n")
        run = lambda: subprocess.run([bash, "-c", script, "x", self.dir], capture_output=True, timeout=30).stdout
        self.assertEqual(run().strip(), b"")
        with open(os.path.join(self.dir, "tickets.json"), "w") as f:
            json.dump({"pending:jira": [["vorwatch-x", "y"]]}, f)
        self.assertEqual(run().strip(), b"called")


if __name__ == "__main__":
    unittest.main()
