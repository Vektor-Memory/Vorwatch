"""python test_cloud.py  - cloud switches, ledger, optional checks and SARIF, against local fake servers only."""
import http.server
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SEEN = []


class Fake(http.server.BaseHTTPRequestHandler):
    mode = "bad"

    def reply(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        SEEN.append((self.path, self.headers.get("Authorization")))
        bad = Fake.mode == "bad"
        if Fake.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/x")
            self.end_headers()
        elif "settings/ssl" in self.path:
            self.reply({"success": True, "result": {"value": "flexible" if bad else "strict"}})
        elif "min_tls" in self.path:
            self.reply({"success": True, "result": {"value": "1.0" if bad else "1.2"}})
        elif "always_use" in self.path:
            self.reply({"success": True, "result": {"value": "off" if bad else "on"}})
        elif "settings/security_header" in self.path:
            self.reply({"success": True, "result": {"value": {"strict_transport_security": {"enabled": not bad, "max_age": 31536000}}}})
        elif "settings/" in self.path:
            name = self.path.rsplit("/", 1)[1]
            good = {"tls_1_3": "on", "automatic_https_rewrites": "on", "browser_check": "on", "security_level": "medium", "development_mode": "off"}
            worse = {"tls_1_3": "off", "automatic_https_rewrites": "off", "browser_check": "off", "security_level": "essentially_off", "development_mode": "on"}
            self.reply({"success": True, "result": {"value": (worse if bad else good)[name]}})
        elif "dnssec" in self.path:
            self.reply({"success": True, "result": {"status": "disabled" if bad else "active"}})
        elif "universal" in self.path:
            self.reply({"success": True, "result": {"enabled": not bad}})
        elif "bot_management" in self.path:
            self.reply({"success": True, "result": {"fight_mode": not bad}})
        elif "rulesets" in self.path:
            if bad:
                self.reply({}, 404)
            else:
                action = "execute" if "managed" in self.path else "block"
                self.reply({"success": True, "result": {"rules": [{"enabled": True, "action": action}]}})
        elif "dns_records" in self.path:
            self.reply({"success": True, "result": [{"type": "A", "name": "direct.example.com", "proxiable": True, "proxied": not bad}]
                        + ([] if bad else [{"type": "CAA", "name": "example.com"}])})
        else:
            self.reply([{"name_value": "example.com\n" + ("old.example.com" if bad else "www.example.com")}])

    def do_POST(self):
        SEEN.append((self.path, self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.reply({"choices": [{"message": {"content": "Use a list.\x1b[31m"}}]})

    def log_message(self, *a):
        pass


def dns_server(records):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                q, who = s.recvfrom(512)
            except OSError:
                return
            pos, labels = 12, []
            while q[pos]:
                labels.append(q[pos + 1:pos + 1 + q[pos]].decode())
                pos += q[pos] + 1
            found = records.get(".".join(labels), [])
            out = q[:2] + struct.pack(">HHHHH", 0x8180, 1, len(found), 0, 0) + q[12:pos + 5]
            for t in found:
                out += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(t) + 1) + bytes([len(t)]) + t.encode()
            s.sendto(out, who)

    threading.Thread(target=loop, daemon=True).start()
    return s


class Cloud(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_CLOUD_CONF=self.file("cloud.conf"), VORWATCH_CLOUD_LEDGER=self.file("out.jsonl"),
                        VORWATCH_CF_API_TOKEN="SECRET" + "TOKENVALUE", VORWATCH_CF_ZONE_ID="abc123", VORWATCH_CF_API_BASE=self.url,
                        VORWATCH_CT_BASE=self.url + "/", VORWATCH_DOMAINS="example.com", VORWATCH_AI_URL=self.url + "/v1/chat/completions")
        SEEN.clear()
        Fake.mode = "bad"

    def file(self, name, text=None):
        path = os.path.join(self.tmp.name, name)
        if text is not None:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        return path

    def cli(self, *args, helper="vorwatch-cloud", code=0):
        r = subprocess.run([sys.executable, os.path.join(HERE, "..", "bin", helper)] + list(args), capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        return r.stdout

    def finds(self, out):
        self.assertTrue(out.startswith("OK\tself-test"), out)
        rows = [l.split("\t") for l in out.splitlines()]
        return [r[4] for r in rows if r[0] == "FIND"], [r for r in rows if r[0] == "ERR"]

    def test_new_services_off_by_default_and_nothing_sent(self):
        services = json.loads(self.cli("list", "--json"))["services"]
        self.assertEqual([s["service"] for s in services if s["new"] and s["on"]], [])
        for check in ("cloudflare", "ct", "dns"):
            self.assertIn("not run", self.cli(check))
        self.assertEqual(SEEN, [])
        self.assertEqual(json.loads(self.cli("ledger", "--json")), [])

    def test_cloudflare_bad_and_clean_and_ledger_has_no_secret(self):
        self.cli("on", "cf-posture")
        finds, errors = self.finds(self.cli("cloudflare"))
        self.assertEqual((len(finds), errors), (17, []))
        Fake.mode = "clean"
        self.assertEqual(self.finds(self.cli("cloudflare")), ([], []))
        text = self.cli("ledger", "--json")
        self.assertEqual(len(json.loads(text)), 34)   # 16 reads a run, and the token's own id; the fake gives none, so no 3rd read
        self.assertNotIn("SECRETTOKENVALUE", text)

    def test_redirect_and_foreign_host_do_not_get_the_token(self):
        self.cli("on", "cf-posture")
        Fake.mode = "redirect"
        finds, errors = self.finds(self.cli("cloudflare"))
        self.assertEqual((finds, len(errors)), ([], 16))
        self.env["VORWATCH_CF_API_BASE"] = "https://evil.invalid/"
        self.assertIn("not sent", self.finds(self.cli("cloudflare"))[1][0][2])

    def test_offline_blocks_everything(self):
        self.cli("on", "ct")
        self.cli("offline", "on")
        self.assertIn("offline", self.cli("ct"))
        self.cli("gate", "os-cve", code=3)
        env = self.cli("env")
        self.assertIn("VORWATCH_VULN_SCAN=false", env)
        self.assertIn("VORWATCH_RESEND_API_KEY=''", env)
        self.assertEqual(SEEN, [])
        self.cli("offline", "off")
        self.cli("gate", "os-cve")
        self.assertEqual(self.cli("env"), "\n")

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_switch_file_is_readable_whatever_the_umask(self):
        path = self.env["VORWATCH_CLOUD_CONF"] = os.path.join(self.tmp.name, "etc", "cloud.conf")
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        self.cli("on", "kev")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o755)
        os.chmod(path, 0o600)
        self.cli("off", "kev")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)

    def test_unreadable_config_blocks(self):
        os.mkdir(self.env["VORWATCH_CLOUD_CONF"])
        self.cli("gate", "kev", code=3)

    def test_certificates(self):
        self.cli("on", "ct")
        self.assertEqual(len(self.finds(self.cli("ct"))[0]), 1)
        Fake.mode = "clean"
        self.assertEqual(self.finds(self.cli("ct")), ([], []))

    def test_mail_records(self):
        s = dns_server({"bad.example.com": ["v=spf1 +all"], "good.example.com": ["v=spf1 mx -all"],
                        "_dmarc.good.example.com": ["v=DMARC1; p=reject"]})
        self.addCleanup(s.close)
        self.env["VORWATCH_DNS_SERVER"] = "127.0.0.1:%d" % s.getsockname()[1]
        self.cli("on", "dns-mail")
        self.env["VORWATCH_MAIL_DOMAINS"] = "bad.example.com"
        self.assertEqual(len(self.finds(self.cli("dns"))[0]), 2)
        self.env["VORWATCH_MAIL_DOMAINS"] = "good.example.com"
        self.assertEqual(self.finds(self.cli("dns")), ([], []))

    def test_explain_is_redacted_and_needs_both_switches_for_remote(self):
        f = self.file("f.txt", "FIND\tcode\tHIGH\t/srv/private-client/a.js:3\tpassword=hunter2abc sent from 10.0.0.9 to mail.client.com\twhy\tfix\n")
        shown = self.cli("explain", f, "--dry-run")
        for leak in ("hunter2abc", "10.0.0.9", "client.com", "private-client"):
            self.assertNotIn(leak, shown)
        self.cli("explain", f, code=1)
        self.assertEqual(SEEN, [])
        self.cli("on", "ai")
        out = self.cli("explain", f)
        self.assertIn("Use a list.", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("hunter2abc", SEEN[0][1])
        self.env["VORWATCH_AI_URL"] = "https://model.invalid/v1/chat/completions"
        self.cli("explain", f, code=1)
        self.assertEqual(len(SEEN), 1)

    def test_sarif(self):
        bad = self.file("bad.txt", "OK\tself-test\nFIND\tci\tHIGH\t/r/a.yml:7\tboom\twhy\tfix\n")
        clean = self.file("clean.txt", "OK\tself-test\n")
        doc = json.loads(self.cli(bad, "--base", "/r", "--fail-on", "HIGH", helper="vorwatch-sarif", code=1))
        res = doc["runs"][0]["results"][0]
        self.assertEqual((res["level"], res["locations"][0]["physicalLocation"]["region"]["startLine"]), ("error", 7))
        self.assertEqual(json.loads(self.cli(clean, "--fail-on", "LOW", helper="vorwatch-sarif"))["runs"][0]["results"], [])
        self.cli(self.file("empty.txt", ""), helper="vorwatch-sarif", code=2)


if __name__ == "__main__":
    unittest.main()
