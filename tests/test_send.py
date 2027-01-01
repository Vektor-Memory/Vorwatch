"""vorwatch-send against local stand-ins for DefectDojo and GitHub, with made-up tokens. Nothing leaves this machine."""
import email
import http.server
import importlib.machinery
import importlib.util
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
TOOL = os.path.join(BIN, "vorwatch-send")
_l = importlib.machinery.SourceFileLoader("vwsend", TOOL)
tool = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwsend", _l))
_l.exec_module(tool)
DD, GH = "made-up-dojo-value", "made-up-hub-value"
PW = "Tr0ub4dor" + "Horse9x"   # a made-up secret inside a finding


class StandIn(http.server.BaseHTTPRequestHandler):
    seen, issues, private, redirect, keep_label, status, docs = [], [], True, "", True, 200, set()

    def log_message(self, *a):
        pass

    def answer(self):
        me = StandIn
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        me.seen.append((self.command, self.path, dict(self.headers), body))
        if me.redirect:
            self.send_response(302)
            self.send_header("Location", me.redirect)
            self.end_headers()
            return
        data = {}
        if self.path == "/sp/services/collector/event":
            data = {"text": "Success", "code": 0}
        elif self.path == "/es/vorwatch-findings/_bulk":
            items = []
            for action in body.decode().split("\n")[:-1:2]:
                key = json.loads(action)["create"]["_id"]
                items.append({"create": {"status": 409 if key in me.docs else 201}})
                me.docs.add(key)
            data = {"errors": False, "items": items}
        elif self.path == "/dd/api/v2/events":
            me.status, data = 202, {"data": {"type": "event"}}
        elif self.path == "/dojo/api/v2/reimport-scan/":
            data = {"test_id": 7}
        elif self.path == "/repos/me/ops":
            data = {"private": me.private}
        elif self.path.startswith("/repos/me/ops/issues?"):
            page = int(re.search(r"&page=(\d+)", self.path).group(1))
            data = me.issues[(page - 1) * 100:page * 100]
        elif self.path == "/repos/me/ops/issues":
            new = json.loads(body)
            data = {"number": len(me.issues) + 1, "body": new["body"], "title": new["title"],
                    "labels": [{"name": n} for n in new["labels"]] if me.keep_label else []}
            me.issues.append(data)
        self.send_response(me.status)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = answer


def result(rule, text, path, line=3, level="error", **more):
    return dict({"ruleId": "vorwatch/" + rule, "level": level, "message": {"text": text}, "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line, "snippet": {"text": PW}}}}]}, **more)


def sarif(results, ok=True, name="Vorwatch"):
    return {"runs": [{"tool": {"driver": {"name": name}}, "results": results, "invocations": [{"executionSuccessful": ok}]}]}


class Send(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = t.name
        s = StandIn
        s.seen, s.issues, s.private, s.redirect, s.keep_label, s.status, s.docs = [], [], True, "", True, 200, set()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_CLOUD_CONF=os.path.join(self.t, "cloud.conf"), VORWATCH_DIR=self.t,
                        VORWATCH_CONFIG=os.path.join(self.t, "none"), VORWATCH_RETRY_WAITS="",
                        VORWATCH_DEFECTDOJO_URL=self.base + "/dojo/", VORWATCH_DEFECTDOJO_TOKEN=DD,
                        VORWATCH_DEFECTDOJO_PRODUCT="shop", VORWATCH_DEFECTDOJO_ENGAGEMENT="weekly",
                        VORWATCH_GITHUB_ISSUES_REPO="me/ops", VORWATCH_GITHUB_ISSUES_TOKEN=GH, VORWATCH_GITHUB_API_BASE=self.base)

    def on(self, *names):
        with open(self.env["VORWATCH_CLOUD_CONF"], "w") as f:
            f.write("".join("%s=on\n" % tool.vwc.switch_key(n) for n in names))

    def run_tool(self, what, doc, *args, code=0):
        path = os.path.join(self.t, "in.sarif")
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))
        r = subprocess.run([sys.executable, "-I", TOOL, what, path, *args], env=self.env, capture_output=True, text=True, timeout=60)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, code, out)
        for value in (DD, GH, PW):
            self.assertNotIn(value, out)
        return out

    def ledger(self):
        with open(os.path.join(self.t, "outbound.jsonl")) as f:
            return f.read()

    def upload(self):
        _, path, headers, body = StandIn.seen[-1]
        msg = email.message_from_bytes(b"Content-Type: " + headers["Content-Type"].encode() + b"\r\n\r\n" + body)
        parts = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True).decode() for p in msg.get_payload()}
        return path, headers, parts, body.decode()

    ONE = [result("code/a1", "SQL text built from input. Fix: bind values", "app/a.py")]

    def test_off_by_default_and_offline(self):
        for what in ("defectdojo", "issues"):
            self.assertIn("is off", self.run_tool(what, sarif(self.ONE), code=1))
        self.on("github-issues")   # the switch for alerts does not open this one
        self.run_tool("issues", sarif(self.ONE), code=1)
        self.on("defectdojo", "finding-issues")
        self.env["VORWATCH_OFFLINE"] = "true"
        for what in ("defectdojo", "issues"):
            self.assertIn("offline", self.run_tool(what, sarif(self.ONE), code=1))
        self.assertEqual(StandIn.seen, [])

    def test_dry_run_makes_no_call_and_needs_no_token(self):
        for name in ("VORWATCH_DEFECTDOJO_TOKEN", "VORWATCH_GITHUB_ISSUES_TOKEN"):
            del self.env[name]
        self.on("defectdojo", "finding-issues")
        for what in ("defectdojo", "issues"):
            out = self.run_tool(what, sarif(self.ONE), "--dry-run")
            self.assertIn("nothing sent", out)
            self.assertIn("app/a.py", out)
        self.assertEqual(StandIn.seen, [])
        self.assertFalse(os.path.exists(os.path.join(self.t, "outbound.jsonl")))

    def test_defectdojo_upload(self):
        self.on("defectdojo")
        doc = sarif(self.ONE + [result("secrets/b2", "password=%s in config, %s" % (PW, DD), "app/my file.env", level="note"),
                                result("code/c3", "set aside", "app/c.py", suppressions=[{"kind": "inSource"}])])
        self.assertIn("uploaded 2 finding(s) to test 7", self.run_tool("defectdojo", doc))
        path, headers, parts, body = self.upload()
        self.assertEqual(headers["Authorization"], "Token " + DD)
        for value in (PW, DD, "set aside", "snippet"):
            self.assertNotIn(value, body)
        self.assertEqual({k: v for k, v in parts.items() if k != "file"}, {
            "product_name": "shop", "engagement_name": "weekly", "test_title": "Vorwatch", "scan_type": "SARIF",
            "minimum_severity": "Info", "auto_create_context": "false", "close_old_findings": "false"})
        run = json.loads(parts["file"])["runs"][0]
        self.assertEqual([r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]],
                         ["app/a.py", "app/my%20file.env"])
        first = [r["partialFingerprints"] for r in run["results"]]
        moved = json.loads(json.dumps(doc).replace('"startLine": 3', '"startLine": 44'))
        self.run_tool("defectdojo", moved, "--create", "--close-old")
        parts = self.upload()[2]
        self.assertEqual([r["partialFingerprints"] for r in json.loads(parts["file"])["runs"][0]["results"]], first)
        self.assertEqual((parts["auto_create_context"], parts["close_old_findings"]), ("true", "true"))
        self.assertNotIn(DD, self.ledger())

    def test_incomplete_scan(self):
        self.on("defectdojo", "finding-issues")
        self.assertIn("refused", self.run_tool("defectdojo", sarif(self.ONE, ok=False), "--close-old", code=1))
        self.assertEqual(StandIn.seen, [])
        self.assertIn("incomplete", self.run_tool("defectdojo", sarif(self.ONE, ok=False), code=1))
        self.assertEqual(len(StandIn.seen), 1)

    def test_redirects_are_not_followed(self):
        self.on("defectdojo", "finding-issues")
        caught = []

        class Other(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                caught.append(dict(self.headers))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
            do_POST = do_GET
        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        StandIn.redirect = "http://127.0.0.1:%d/x" % other.server_port
        for what in ("defectdojo", "issues"):
            self.assertIn("HTTP 302", self.run_tool(what, sarif(self.ONE), code=1))
        other.shutdown()
        other.server_close()
        self.assertEqual(caught, [])
        self.assertEqual(len(StandIn.seen), 2)

    def test_addresses_that_are_refused(self):
        self.on("defectdojo", "finding-issues")
        for bad in ("http://dojo.example.invalid", "https://user:pw@dojo.example.invalid", "https://dojo.example.invalid/?a=b", "ftp://127.0.0.1", ""):
            self.env["VORWATCH_DEFECTDOJO_URL"] = bad
            self.run_tool("defectdojo", sarif(self.ONE), code=1)
        for bad in ("https://api.github.com.example.invalid", "https://api.github.com@example.invalid", "http://api.github.com"):
            self.env["VORWATCH_GITHUB_API_BASE"] = bad
            self.run_tool("issues", sarif(self.ONE), code=1)
        self.env["VORWATCH_GITHUB_API_BASE"] = self.base
        for bad in ("me", "me/..", "me/ops/../../x", "me/ops?x"):
            self.env["VORWATCH_GITHUB_ISSUES_REPO"] = bad
            self.run_tool("issues", sarif(self.ONE), code=1)
        self.assertEqual(StandIn.seen, [])
        self.assertFalse(os.path.exists(os.path.join(self.t, "outbound.jsonl")))

    def test_issues_once_with_and_without_the_local_record(self):
        self.on("finding-issues")
        doc = sarif(self.ONE + [result("code/a1", "SQL text built from input. Fix: bind values", "app/a.py", 19)])
        self.assertIn("1 new issue(s), 0 already filed", self.run_tool("issues", doc))
        self.assertIn("lines 3, 19", StandIn.issues[0]["body"])
        self.assertIn("0 new issue(s), 1 already filed", self.run_tool("issues", doc))
        os.remove(os.path.join(self.t, "tickets.json"))   # a new CI machine
        StandIn.issues = [{"number": n, "body": None} for n in range(100)] + StandIn.issues   # ours is on page 2
        self.assertIn("0 new issue(s), 1 already filed", self.run_tool("issues", doc))
        self.assertEqual(sum(m == "POST" for m, *_ in StandIn.seen), 1)
        self.assertNotIn(GH, self.ledger())

    def test_a_checkout_in_another_folder_is_not_filed_again(self):
        self.on("finding-issues")
        for n, top in enumerate(("/tmp/build-1", "/tmp/build-2")):
            out = self.run_tool("issues", sarif([result("code/a", "problem", top + "/app/a.py")]))
            self.assertIn("%d new issue(s), %d already" % (1 - n, n), out)

    def test_cap_and_selection(self):
        self.on("finding-issues")
        many = [result("code/r%d" % n, "problem", "app/a.py") for n in range(8)]
        many += [result("code/m", "medium one", "app/a.py", level="warning"), result("code/x", "extra one", "app/a.py", properties={"tier": "extra"}),
                 result("code/s", "ignored one", "app/a.py", suppressions=[{"kind": "inSource"}])]
        self.assertIn("5 new issue(s), 0 already filed, 3 left", self.run_tool("issues", sarif(many)))
        self.assertIn("3 new issue(s), 5 already filed", self.run_tool("issues", sarif(many)))
        self.assertIn("1 new issue(s), 8 already filed", self.run_tool("issues", sarif(many), "--min", "LOW", "--max", "50"))
        self.assertFalse([i for i in StandIn.issues if "extra one" in i["body"] or "ignored one" in i["body"]])
        for bad in ("0", "51", "-1", "x"):
            self.run_tool("issues", sarif(many), "--max", bad, code=2)

    def test_public_repository(self):
        self.on("finding-issues")
        for private in (False, None, "false"):
            StandIn.private = private
            self.assertIn("not private", self.run_tool("issues", sarif(self.ONE), code=1))
        StandIn.private = False
        self.run_tool("issues", sarif(self.ONE), "--allow-public", "me/other", code=1)
        self.assertEqual(StandIn.issues, [])
        self.assertIn("1 new", self.run_tool("issues", sarif(self.ONE), "--allow-public", "me/ops"))
        StandIn.private = None   # an answer that does not say is never taken as public and allowed
        self.run_tool("issues", sarif(self.ONE), "--allow-public", "me/ops", code=1)

    def test_no_secret_in_issue_text(self):
        self.on("finding-issues")
        rows = [result("secrets/a", "may contain a thing " + PW, "app/a.py"), result("code/b", "hard-coded value %s" % PW, "app/b.py"),
                result("code/c", "@owner fixes #1 ~~~~ \u202e see https://in.example.com/x by a@b.example.com token=%s" % PW, "app/~~~~@c.py"),
                result("code/d", "x " + GH, "app/password=%s/d.py" % PW), result("code/e", "y", "/home/alice/shop/e.py")]
        self.run_tool("issues", sarif(rows))
        sent = b"".join(b for m, _, _, b in StandIn.seen if m == "POST").decode()
        self.assertEqual(len(StandIn.issues), 5)
        for value in (PW, GH, "in.example.com", "b.example.com", "alice", "\\u202e"):
            self.assertNotIn(value, sent)
        for i in StandIn.issues:
            self.assertEqual(i["body"].count("~~~~"), 2, i["body"])
            self.assertNotIn("@", i["title"])

    def test_a_token_that_cannot_label_stops_after_one(self):
        self.on("finding-issues")
        StandIn.keep_label = False
        self.assertIn("stopped after issue 1", self.run_tool("issues", sarif(
            [result("code/r%d" % n, "problem", "app/a.py") for n in range(4)]), code=1))
        self.assertEqual(len(StandIn.issues), 1)

    def test_a_lost_answer_is_not_tried_again(self):
        self.on("defectdojo")
        self.env["VORWATCH_RETRY_WAITS"] = "0 0"
        StandIn.status = 503
        self.assertIn("HTTP 503", self.run_tool("defectdojo", sarif(self.ONE), code=1))
        self.assertEqual(len(StandIn.seen), 1)

    def test_files_that_are_refused(self):
        self.on("defectdojo", "finding-issues")
        for bad in ("", "[1]", "[" * 100000, "{}", '{"runs": [1]}', sarif(self.ONE, name="Other")):
            self.assertIn("SARIF", self.run_tool("defectdojo", bad, code=1))
        self.assertEqual(StandIn.seen, [])
        self.run_tool("issues", sarif([None, 1, {"locations": [None]}, {"message": 3, "level": [], "locations": {}}]), "--dry-run")

    def test_reads_what_vorwatch_sarif_writes(self):
        rows = os.path.join(self.t, "rows.txt")
        with open(rows, "w") as f:
            f.write("FIND\tcode\tHIGH\tapp/a.py:4\tSQL text built from input\twhy\tbind values\nOK\tcomplete\n")
        made = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-sarif"), rows], capture_output=True, text=True, timeout=60)
        self.assertIn("app/a.py, line 4", self.run_tool("issues", made.stdout, "--dry-run"))

    KEYS = ("made-up-splunk-value", "made-up-elastic-value", "made-up-dd-value")
    MIXED = [result("code/a1", "SQL text built from input. Fix: bind values", "app/a.py"),
             result("secrets/s", "may contain a thing " + PW, "app/b.py"),
             result("code/x", "extra one", "app/x.py", properties={"tier": "extra"}),
             result("code/i", "ignored one", "app/i.py", suppressions=[{"kind": "inSource"}])]

    def exports(self):
        self.env.update(VORWATCH_SPLUNK_HEC_URL=self.base + "/sp", VORWATCH_SPLUNK_HEC_TOKEN=self.KEYS[0],
                        VORWATCH_ELASTIC_URL=self.base + "/es", VORWATCH_ELASTIC_API_KEY=self.KEYS[1],
                        VORWATCH_DATADOG_API_KEY=self.KEYS[2], VORWATCH_DATADOG_API_BASE=self.base + "/dd")

    def test_exports_are_off_and_dry_run_is_silent(self):
        self.exports()
        for what in ("splunk", "elastic", "datadog"):
            self.assertIn("is off", self.run_tool(what, sarif(self.MIXED), code=1))
            self.assertIn("dry run", self.run_tool(what, sarif(self.MIXED), "--dry-run"))
        self.assertEqual(StandIn.seen, [])

    def test_exports_send_no_secret_and_print_no_key(self):
        self.exports()
        self.on("splunk", "elasticsearch", "datadog")
        out = ""
        for what, auth, value in (("splunk", "Authorization", "Splunk " + self.KEYS[0]),
                                  ("elastic", "Authorization", "ApiKey " + self.KEYS[1]), ("datadog", "DD-API-KEY", self.KEYS[2])):
            out += self.run_tool(what, sarif(self.MIXED))
            headers = {k.lower(): v for k, v in StandIn.seen[-1][2].items()}
            self.assertEqual(headers[auth.lower()], value)
            body = StandIn.seen[-1][3].decode()
            self.assertIn("SQL text built from input", body)
            for never in (PW, "extra one", "ignored one"):
                self.assertNotIn(never, body)
        self.assertIn("0 document(s) added, 2 already there", self.run_tool("elastic", sarif(self.MIXED)))
        for key in self.KEYS:
            self.assertNotIn(key, out + self.ledger())
        event = json.loads(StandIn.seen[-2][3])["data"]["attributes"]
        self.assertEqual((event["category"], event["attributes"]["status"]), ("alert", "error"))

    def test_export_redirects_are_not_followed_and_hosts_are_checked(self):
        self.exports()
        self.on("splunk", "elasticsearch", "datadog")
        StandIn.redirect = self.base + "/elsewhere"
        for what in ("splunk", "elastic", "datadog"):
            self.assertIn("HTTP 302", self.run_tool(what, sarif(self.ONE), code=1))
        self.assertEqual([p for _, p, _, _ in StandIn.seen if p == "/elsewhere"], [])
        StandIn.seen.clear()
        self.env.update(VORWATCH_DATADOG_API_BASE="https://example.com", VORWATCH_SPLUNK_HEC_URL="http://example.com")
        self.assertIn("this machine", self.run_tool("datadog", sarif(self.ONE), code=1))
        self.assertIn("https", self.run_tool("splunk", sarif(self.ONE), code=1))
        self.env.update(VORWATCH_DATADOG_API_BASE="", VORWATCH_DATADOG_SITE="example.com")
        self.assertIn("must be one of", self.run_tool("datadog", sarif(self.ONE), code=1))
        self.assertEqual(StandIn.seen, [])

    def test_sonarqube_file(self):
        out = os.path.join(self.t, "sonar.json")
        self.run_tool("sonarqube", sarif(self.MIXED), "--out", out)
        with open(out, encoding="utf-8") as f:
            text = f.read()
        doc = json.loads(text)
        self.assertNotIn(PW, text)
        self.assertEqual(sorted(i["primaryLocation"]["filePath"] for i in doc["issues"]), ["app/a.py", "app/b.py"])
        for r in doc["rules"]:
            self.assertEqual((r["engineId"], r["impacts"][0]["softwareQuality"]), ("vorwatch", "SECURITY"))
            self.assertTrue(r["id"] and r["name"] and r["description"])
        self.assertEqual({i["ruleId"] for i in doc["issues"]}, {r["id"] for r in doc["rules"]})
        self.assertIn("--out", self.run_tool("sonarqube", sarif(self.ONE), code=1))
        self.assertEqual(StandIn.seen, [])


if __name__ == "__main__":
    unittest.main()
