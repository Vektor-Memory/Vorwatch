"""python test_review.py - a fake site and a fake model on this machine. No network."""
import base64
import datetime
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "bin", "vorwatch-review")
SEEN = []
ANSWER = "Likely real.\n```diff\n-a\n+b\n```"
PLAN = []    # (status, reply body) for the next model requests, before the usual good answer


class Fake(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        SEEN.append(("HEAD", self.path, self.headers.get("Host"), None))
        self.send_response(405 if self.path == "/nohead" else 404 if self.path == "/gone" else 200)
        self.end_headers()

    def do_GET(self):
        SEEN.append(("GET", self.path, self.headers.get("Host"), None))
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        SEEN.append(("POST", self.path, self.headers.get("Host"), body))
        status, reply = PLAN.pop(0) if PLAN else (200, {"choices": [{"message": {"content": ANSWER}}]})
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())

    def log_message(self, *a):
        pass


class Review(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        SEEN.clear()
        PLAN.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.env = {"VORWATCH_DIR": self.dir, "VORWATCH_PROBE_URLS": self.base + "/|example.test",
                    "VORWATCH_CLOUD_CONF": os.path.join(self.dir, "cloud.conf"), "VORWATCH_CONFIG": os.path.join(self.dir, "none"),
                    "VORWATCH_CLOUD_LEDGER": os.path.join(self.dir, "out.jsonl"), "VORWATCH_OFFLINE": "",
                    "VORWATCH_AI_URL": self.base + "/v1/chat/completions", "VORWATCH_AI_KEY": ""}

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", TOOL] + list(args), capture_output=True, encoding="utf-8",
                              env=dict(os.environ, **self.env), timeout=120)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def scan(self, *wheres):
        return self.write("scan.txt", "OK\tself-test\n" + "".join(
            "FIND\tweb\tHIGH\t%s\tissue %d\twhy\tfix\n" % (w, n) for n, w in enumerate(wheres)))

    def test_confirm_needs_yes_and_stays_on_listed_sites(self):
        scan = self.scan(self.base + "/admin?cmd=1", self.base + "/nohead (host example.test)", self.base + "/gone",
                         self.base + "/user/delete", "http://127.0.0.1:1/x", "http://outside.test/x",
                         self.base + "/a%27b", "/srv/app/x.js:4")
        r = self.run_tool("confirm", scan)
        self.assertEqual((r.returncode, SEEN), (0, []), r.stderr)
        r = self.run_tool("confirm", scan, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([(m, p) for m, p, _, _ in SEEN],
                         [("HEAD", "/admin"), ("HEAD", "/nohead"), ("GET", "/nohead"), ("HEAD", "/gone")])
        self.assertEqual({h for _, _, h, _ in SEEN}, {"example.test"})
        self.assertIn("5 not checked", r.stdout)
        report = self.run_tool("evidence", scan).stdout
        self.assertIn("answers HEAD", report)
        self.assertIn("not found", report)
        self.assertIn("sounds like an action", report)

    def test_confirm_refuses_a_site_that_is_not_loopback(self):
        self.env["VORWATCH_PROBE_URLS"] = "http://outside.test/"
        r = self.run_tool("confirm", self.scan("http://outside.test/x"), "--yes")
        self.assertIn("1 not checked", r.stdout)
        self.assertEqual(SEEN, [])

    def test_opinion_is_opt_in_redacted_recorded_and_not_applied(self):
        scan = self.write("scan.txt", "OK\tx\nFIND\tcode\tHIGH\t/srv/app/x.js:4\tshell call with token=abc123def456\twhy\tfix\n")
        out = os.path.join(self.dir, "op.md")
        r = self.run_tool("opinion", scan, "--out", out)
        self.assertEqual((r.returncode, SEEN, os.path.exists(out)), (1, [], False), r.stdout)
        self.write("cloud.conf", "VORWATCH_CLOUD_AI=on\n")
        r = self.run_tool("opinion", scan, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("abc123", SEEN[0][3])
        self.assertNotIn("/srv/app", SEEN[0][3])
        with open(out, encoding="utf-8") as f:
            self.assertIn("not applied", f.read())
        with open(self.env["VORWATCH_CLOUD_LEDGER"], encoding="utf-8") as f:
            self.assertIn('"service": "ai"', f.read())
        self.assertEqual(self.run_tool("opinion", scan, "--out", scan).returncode, 1)
        self.assertEqual(len(SEEN), 1)

    def opinion(self):
        self.write("cloud.conf", "VORWATCH_CLOUD_AI=on\n")
        self.env["VORWATCH_RETRY_WAITS"] = "0 0"
        out = os.path.join(self.dir, "op.md")
        r = self.run_tool("opinion", self.write("scan.txt", "OK\tx\nFIND\tcode\tHIGH\t/a.js:4\tshell call\twhy\tfix\n"), "--out", out)
        text = ""
        if os.path.exists(out):
            with open(out, encoding="utf-8") as f:
                text = f.read()
        return r, text

    def test_busy_model_is_asked_again_and_the_reply_has_a_limit(self):
        PLAN.extend([(429, {"error": {"message": "slow down"}})])
        r, text = self.opinion()
        self.assertEqual((r.returncode, len(SEEN)), (0, 2), r.stderr)
        self.assertEqual(json.loads(SEEN[0][3])["max_tokens"], 4000)
        self.assertNotIn("cut off", text)

    def test_the_servers_reason_is_shown(self):
        PLAN.extend([(410, {"detail": "that model is retired, token=abc123def456"})])
        r, _ = self.opinion()
        self.assertEqual((r.returncode, len(SEEN)), (1, 1))
        self.assertIn("HTTP 410: that model is retired", r.stderr)
        self.assertNotIn("abc123", r.stderr)

    def test_a_server_that_refuses_the_limit_is_asked_without_it(self):
        PLAN.extend([(400, {"error": {"message": "unknown field max_tokens"}})])
        r, _ = self.opinion()
        self.assertEqual((r.returncode, len(SEEN)), (0, 2), r.stderr)
        self.assertNotIn("max_tokens", json.loads(SEEN[1][3]))

    def test_no_answer_is_an_error_and_a_cut_answer_says_so(self):
        PLAN.extend([(200, {"choices": [{"message": {"content": None}, "finish_reason": "length"}]})])
        r, text = self.opinion()
        self.assertEqual((r.returncode, text), (1, ""))
        self.assertIn("no answer", r.stderr)
        PLAN.extend([(200, {"choices": [{"message": {"content": "Likely"}, "finish_reason": "length"}]})])
        r, text = self.opinion()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("cut off", text)

    def test_import_strix(self):
        item = {"id": "vuln-0001", "title": "SQL\tinjection ![x](http://evil.test)", "severity": "critical",
                "target": self.base, "endpoint": "/search?q=PAYLOADMARK", "method": "POST", "cwe": "CWE-89",
                "impact": "data\ncan be read", "poc_script_code": "POCMARK", "remediation_steps": "use parameters"}
        self.write("vulnerabilities.json", json.dumps([item, "junk"]))
        self.write("run.json", json.dumps({"status": "completed"}))
        r = self.run_tool("import-strix", self.dir)
        self.assertEqual(r.returncode, 2, r.stdout)   # one entry unreadable
        with open(os.path.join(self.dir, "imported-strix.txt"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("POCMARK", text)
        self.assertNotIn("PAYLOADMARK", text)
        row = [l.split("\t") for l in text.split("\n") if l.startswith("FIND")][0]
        self.assertEqual((row[1], row[2], row[3]), ("strix", "HIGH", self.base + "/search"))
        report = self.run_tool("evidence").stdout
        self.assertIn("could not be read", report)
        self.assertIn("SQL injection ![x](http://evil.test) [CWE-89]`", report)

    def test_report_formats_are_escaped_complete_and_wrapped(self):
        scan = self.write("s.txt", "OK\tx\nFIND\tcode\tHIGH\t/srv/a.js:4\t<script>x</script> [a](b) token=abc123def456 " + "word " * 30 +
                          "\twhy\tfix it\n")
        out = {f: self.run_tool("evidence", scan, "--format", f).stdout for f in ("text", "md", "html")}
        for f, report in out.items():
            self.assertNotIn("abc123def456", report, f)
            self.assertIn("not a certification", report, f)
            for head in ("summary", "severity", "top actions", "findings", "not checked", "fixes verified", "accepted risks", "method and limits"):
                self.assertIn(head, report.lower(), f)
        self.assertNotIn("<script>", out["html"])
        self.assertNotIn("<script>", out["md"])
        self.assertNotIn("[a](b)", out["md"])
        self.assertLessEqual(max(len(l) for l in out["text"].split("\n") if len(l.split()) > 2), 78)
        self.assertEqual(self.run_tool("evidence", scan, "--format", "pdf").returncode, 1)

    def test_accepted_risk_shows_reason_and_expiry(self):
        scan = self.write("s.txt", "OK\tx\nFIND\tcode\tHIGH\t/srv/a.js:4\tshell call\twhy\tfix\n")
        code = ("import sys,importlib.machinery as m,importlib.util as u;sys.dont_write_bytecode=True;"
                "l=m.SourceFileLoader('t',sys.argv[1]);t=u.module_from_spec(u.spec_from_loader('t',l));l.exec_module(t);"
                "print(t.fingerprint(t.vwg.read_inputs([sys.argv[2]])[0][0]))")
        ident = subprocess.run([sys.executable, "-c", code, os.path.join(os.path.dirname(TOOL), "vorwatch-triage"), scan],
                               capture_output=True, text=True, env=dict(os.environ, **self.env)).stdout.strip()
        until = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
        self.env["VORWATCH_DECISIONS"] = self.write("decisions.json", json.dumps(
            [{"id": ident, "state": "accepted", "detail": "planned for later", "expires": until}]))
        report = self.run_tool("evidence", scan).stdout
        self.assertIn("planned for later", report)
        self.assertIn(until, report)

    def mail(self, **env):
        import http.server
        import threading
        got = []

        class Api(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append((dict(self.headers), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"id":"1"}')

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        e = dict(self.env, SYSTEMROOT=os.environ.get("SYSTEMROOT", ""), VORWATCH_EMAIL_TO="a@example.test, b@example.test", VORWATCH_RESEND_API_KEY="test-key",
                 VORWATCH_EMAIL_API_URL="http://127.0.0.1:%d/emails" % server.server_port,
                 VORWATCH_CLOUD_CONF=os.path.join(self.env["VORWATCH_DIR"], "cloud.conf"), **env)
        r = subprocess.run([sys.executable, TOOL, "mail", "--subject", "Vorwatch Digest - host - 7d"], env=e,
                           input="-- Alert Summary (7d) --\n  Total alerts:  3\n  <b>x</b> token=abc123def456\n",
                           capture_output=True, text=True, timeout=60)
        return r, got

    def test_weekly_email_has_report_and_digest_and_is_recorded(self):
        self.write("app-raw.txt", "OK\tx\nFIND\tcode\tHIGH\t/srv/a.js:4\t<img src=x>\twhy\tfix it\n")
        r, got = self.mail()
        self.assertEqual(r.returncode, 0, r.stderr)
        headers, body = got[0]
        self.assertEqual(body["to"], ["a@example.test", "b@example.test"])
        self.assertEqual(headers["Authorization"], "Bearer test-key")
        attached = base64.b64decode(body["attachments"][0]["content"]).decode()
        for part in (body["html"], body["text"], attached):
            self.assertIn("Total alerts:  3", part)
            self.assertIn("top actions", part.lower())
            self.assertNotIn("abc123def456", part)
        self.assertNotIn("<img", body["html"])
        self.assertNotIn("<b>x", body["html"])
        with open(self.env["VORWATCH_CLOUD_LEDGER"], encoding="utf-8") as f:
            self.assertIn('"email"', f.read())

    def test_weekly_email_goes_out_before_any_scan(self):
        r, got = self.mail()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Total alerts:  3", got[0][1]["text"])

    def test_weekly_email_respects_offline_and_the_switch(self):
        r, got = self.mail(VORWATCH_OFFLINE="true")
        self.assertEqual((r.returncode, got), (1, []), r.stderr)
        self.write("cloud.conf", "VORWATCH_CLOUD_EMAIL=off\n")
        r, got = self.mail()
        self.assertEqual((r.returncode, got), (1, []), r.stderr)

    def test_bad_input(self):
        self.assertEqual(self.run_tool("import-strix", self.write("a.json", "{}")).returncode, 1)
        self.assertEqual(self.run_tool("evidence").returncode, 1)
        self.assertEqual(self.run_tool("confirm", "--force").returncode, 2)


if __name__ == "__main__":
    unittest.main()
