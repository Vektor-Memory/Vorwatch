"""tests on temporary fixtures and a fake EPSS server: python -I test_dtrack.py"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
ROW = "FIND\tnpm\t%s\t%s\t%s\t%s\t2.0.0\t/srv/a\t%s\n"
LIBS = ("OK\tself-test\n" + ROW % ("a", "1.0.0", "GHSA-a", "LOW", "CVE-2024-0001")
        + ROW % ("b", "1.0.0", "GHSA-b", "CRITICAL", "CVE-2024-0002")
        + ROW % ("c", "1.0.0", "GHSA-c", "LOW", "CVE-2024-0003"))
HITS = []


class Fake(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        HITS.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"data": [{"cve": "CVE-2024-0003", "epss": "0.5"}]}).encode())

    def log_message(self, *a):
        pass


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = dict(os.environ, VORWATCH_DIR=self.tmp.name, VORWATCH_CLOUD_CONF=self.path("cloud.conf"),
                        VORWATCH_CLOUD_LEDGER=self.path("out.jsonl"), VORWATCH_OFFLINE="", VORWATCH_CONFIG=self.path("none.conf"))
        self.put("libs", LIBS)
        self.put("kev-cache.txt", "# cached at 1\nCVE-2024-0001\n")

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, n):
        return os.path.join(self.tmp.name, n)

    def put(self, n, data):
        with open(self.path(n), "w", encoding="utf-8") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        return self.path(n)

    def run_(self, tool, *args):
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-" + tool), *args],
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        return r.stdout

    def prio(self, out):
        return [x.split("\t")[2] for x in out.splitlines() if x.startswith("PRIO")]

    def order(self, out):
        return [e["package"] for e in json.loads(out)["findings"] if not e["ignored"]]

    def test_epss_off_by_default_then_logged(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.env["VORWATCH_EPSS_URL"] = "http://127.0.0.1:%d/epss" % srv.server_port
        try:
            out = self.run_("triage", self.path("libs"), "--json")
            self.assertEqual(self.order(out), ["a", "b", "c"])
            self.assertIn("epss is off", out)
            self.assertEqual(HITS, [])
            self.run_("cloud", "on", "epss")
            out = self.run_("triage", self.path("libs"), "--json")
            self.assertEqual(self.order(out), ["a", "c", "b"])
            self.run_("triage", self.path("libs"))
            self.assertEqual(len(HITS), 1)
            with open(self.path("out.jsonl")) as f:
                self.assertIn('"epss"', f.read())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_decisions(self):
        self.run_("triage", "decide", "GHSA-b", "npm:b", "not_affected", "--detail", "x")
        self.assertFalse(os.path.exists(self.path("decisions.json")))
        self.run_("triage", "decide", "CVE-2024-0002", "npm:b", "not_affected",
                  "--justification", "code_not_reachable", "--detail", "unused")
        self.run_("triage", "decide", "GHSA-c", "npm:c", "false_positive", "--detail", "old", "--expires", "2000-01-01")
        out = self.run_("triage", self.path("libs"))
        self.assertIn("2 problem(s), 1 ignored", out)
        self.assertIn("ran out", out)
        left = self.run_("triage", "filter", self.path("libs"))
        self.assertTrue("self-test" in left and "GHSA-b" not in left and "GHSA-c" in left)
        self.put("decisions.json", "{broken")
        self.assertIn("nothing was set aside", self.run_("triage", self.path("libs")))
        self.assertIn("GHSA-b", self.run_("triage", "filter", self.path("libs")))

    def test_vex_import(self):
        a = {"state": "not_affected", "justification": "code_not_present", "detail": "d"}
        vex = self.put("vex", {"bomFormat": "CycloneDX", "vulnerabilities": [
            {"id": "CVE-2024-0002", "analysis": a, "affects": [{"ref": "pkg:npm/b@1.0.0"}]},
            {"id": "CVE-2024-0003", "analysis": a}]})
        self.assertIn("names no package", self.run_("triage", "import-vex", vex))
        self.assertEqual(sorted(self.order(self.run_("triage", self.path("libs"), "--json"))), ["a", "c"])

    def sbom(self, *comps):
        return {"bomFormat": "CycloneDX", "components": [
            {"name": n, "version": v, "purl": "pkg:npm/%s@%s" % (n, v),
             "licenses": [{"license": {"name": lic}}] if lic else []} for n, v, lic in comps]}

    def test_where_and_policy(self):
        self.run_("inventory", "add", "web1",
                  self.put("1", self.sbom(("b", "1.0.0", "AGPL-3.0"), ("d", "2.0.0-rc1", "MIT OR AGPL-3.0"))))
        self.run_("inventory", "add", "web2", self.put("2", self.sbom(("b", "3.0.0", ""), ("d", "weird", "MIT"))))
        out = self.run_("inventory", "where", "b", "--below", "2.0")
        self.assertIn("USE\tweb1\tnpm:b\t1.0.0", out)
        self.assertNotIn("web2\tnpm:b", out)
        rules = self.put("r", [{"name": "agpl", "level": "HIGH", "licence": ["AGPL*"]},
                               {"name": "old-d", "level": "LOW", "package": "d", "below": "2.0.0"},
                               {"name": "nolic", "level": "LOW", "licence_unknown": True},
                               {"name": "crit", "level": "HIGH", "severity": "HIGH"},
                               {"name": "typo", "level": "LOW", "licens": []}])
        out = self.run_("inventory", "policy", rules, "--findings", "web1=" + self.path("libs"))
        for want in ("b 1.0.0 breaks rule agpl", "d 2.0.0-rc1 breaks rule old-d", "b 3.0.0 breaks rule nolic",
                     "b 1.0.0 breaks rule crit", "could not be compared", "not checked on web2", "unknown keys"):
            self.assertIn(want, out)
        self.assertNotIn("d 2.0.0-rc1 breaks rule agpl", out)
        self.assertIn("server names", self.run_("inventory", "add", "../x", self.path("1")))

    def test_trend_ignores_broken_scans(self):
        self.run_("inventory", "trend", "record", "web1", self.path("libs"))
        bad = self.put("bad", "ERR\tOSV.dev could not be reached\n")
        self.assertIn("not recorded", self.run_("inventory", "trend", "record", "web1", bad))
        self.assertIn("advisories 3", self.run_("inventory", "trend", "show"))

    def test_sbom_from_vorwatch_sbom_shape(self):
        bom = {"bomFormat": "CycloneDX", "components": [{"name": "Foo_Bar", "version": "1", "purl": "pkg:pypi/foo-bar@1"}]}
        self.run_("inventory", "add", "s", self.put("s.json", bom))
        self.assertIn("USE\ts\tPyPI:foo-bar\t1", self.run_("inventory", "where", "foo-bar"))


if __name__ == "__main__":
    unittest.main()
