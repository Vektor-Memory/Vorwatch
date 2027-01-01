"""A ticket that ticket-close closed, which a person then reopened or closed as not planned, is theirs: when the
finding comes back no second ticket is filed. Local mock only."""
import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
ALERT = "CRITICAL: test finding on box"
STATE = {}
posts = []


class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        p = self.path.split("?")[0]
        data = {}
        if p == "/repos/me/ops":
            data = {"private": True}
        elif p == "/repos/me/ops/issues" and self.command == "GET":
            data = [dict(number=1, title="x", **STATE)]
        elif p == "/repos/me/ops/issues" and self.command == "POST":
            posts.append(p)
            data = {"number": 2}
        elif p.startswith("/rest/api/2/search"):
            data = {"issues": [{"key": "OPS-1", "fields": STATE.get("jira", {})}]}
        elif p == "/rest/api/2/issue" and self.command == "POST":
            posts.append(p)
            data = {"key": "OPS-2"}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = do_PATCH = answer


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_case(self, service, state):
        base = "http://127.0.0.1:%d" % self.server.server_port
        tmp = tempfile.mkdtemp(prefix="vwqc1-")
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_DIR=tmp,
                   VORWATCH_CONFIG=os.path.join(tmp, "none"), VORWATCH_NOTIFY_NAME="box", VORWATCH_RETRY_WAITS="")
        if service == "jira":
            env.update(VORWATCH_JIRA_URL=base, VORWATCH_JIRA_PROJECT="OPS", VORWATCH_JIRA_TOKEN="t")
            ref = "OPS-1"
        else:
            env.update(VORWATCH_GITHUB_ISSUES_REPO="me/ops", VORWATCH_GITHUB_ISSUES_TOKEN="t",
                       VORWATCH_GITHUB_API_BASE=base)
            ref = "1"
        subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-cloud"), "on", service], env=env,
                       capture_output=True, check=True, timeout=60)
        # ticket-close closed ticket 1 earlier: recorded as closed by Vorwatch
        with open(os.path.join(tmp, "tickets.json"), "w") as f:
            json.dump({"closed:" + service: [ref]}, f)
        STATE.clear()
        STATE.update(state)
        del posts[:]
        r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-notify-more")], input=ALERT + "\n", env=env,
                           capture_output=True, text=True, timeout=60)
        return r, list(posts)

    def test_github_reopened_by_person(self):
        r, made = self.run_case("github-issues", {"state": "open", "state_reason": "reopened"})
        self.assertEqual(made, [], r.stdout + r.stderr)

    def test_github_closed_not_planned_by_person(self):
        r, made = self.run_case("github-issues", {"state": "closed", "state_reason": "not_planned"})
        self.assertEqual(made, [], r.stdout + r.stderr)

    def test_github_still_closed_as_fixed_gets_new(self):
        r, made = self.run_case("github-issues", {"state": "closed", "state_reason": "completed"})
        self.assertEqual(made, ["/repos/me/ops/issues"], r.stdout + r.stderr)

    def test_jira_reopened_by_person(self):
        r, made = self.run_case("jira", {"jira": {"status": {"statusCategory": {"key": "indeterminate"}}}})
        self.assertEqual(made, [], r.stdout + r.stderr)

    def test_jira_wont_do_by_person(self):
        r, made = self.run_case("jira", {"jira": {"status": {"statusCategory": {"key": "done"}},
                                                  "resolution": {"name": "Won't Do"}}})
        self.assertEqual(made, [], r.stdout + r.stderr)

    def test_jira_still_done_gets_new(self):
        r, made = self.run_case("jira", {"jira": {"status": {"statusCategory": {"key": "done"}},
                                                  "resolution": {"name": "Done"}}})
        self.assertEqual(made, ["/rest/api/2/issue"], r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
