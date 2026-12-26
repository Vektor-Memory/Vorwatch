"""python test_next.py  - firewalls, DKIM, export and notifications, against local fake servers only."""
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
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
sys.path.insert(0, os.path.join(HERE, "..", "parity"))
sys.dont_write_bytecode = True
from test_cloud import dns_server  # noqa: E402  (the same fake DNS server)

SEEN = []
SECRET = "SECRET" + "VALUE123"
ANY = ["0.0.0.0/0", "::/0"]


class Fake(http.server.BaseHTTPRequestHandler):
    mode = "bad"

    def reply(self, data, code=200):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        SEEN.append((self.path, self.headers.get("Authorization")))
        bad, path = Fake.mode == "bad", self.path.split("?")[0]
        if Fake.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/x")
            return self.end_headers()
        if Fake.mode == "denied" and path.endswith(("servers", "droplets")):
            return self.reply({}, 403)
        if path == "/h/firewalls":
            port = "22" if bad else "443"
            fw = {"name": "web", "applied_to": [{}], "rules": [{"direction": "in", "protocol": "tcp", "port": port, "source_ips": ANY}]}
            page2 = "page=2" in self.path
            if page2:
                fw = {"name": "old", "applied_to": [] if bad else [{}], "rules": []}
            self.reply({"firewalls": [fw], "meta": {"pagination": {"next_page": None if page2 else 2}}})
        elif path == "/h/servers":
            net = {"ipv4": {"ip": "x"}, "firewalls": [] if bad else [{"id": 1}]}
            self.reply({"servers": [{"name": "a\tb", "public_net": net}]})
        elif path == "/d/firewalls":
            rule = {"protocol": "tcp", "ports": "0" if bad else "443", "sources": {"addresses": ANY}}
            self.reply({"firewalls": [{"name": "web", "tags": ["www"], "droplet_ids": [], "inbound_rules": [rule]}], "links": {}})
        elif path == "/d/droplets":
            net = {"v4": [{"type": "public"}]}
            self.reply({"droplets": [{"id": 1, "name": "one", "tags": ["www"], "networks": net},
                                     {"id": 2, "name": "two", "tags": [] if bad else ["www"], "networks": net}]})
        else:
            self.reply({}, 404)

    def do_POST(self):
        SEEN.append((self.path, self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.reply(b"ok", 500 if Fake.mode == "down" else 200)

    def log_message(self, *a):
        pass


def key(bits):
    def der(tag, body):
        n = len(body)
        size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
        return bytes([tag]) + size + body
    number = der(0x02, b"\0" + ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big"))
    inner = der(0x30, number + der(0x02, b"\x01\x00\x01"))
    return base64.b64encode(der(0x30, der(0x30, der(0x06, b"\x2a")) + der(0x03, b"\0" + inner))).decode()


class Next(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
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
                        VORWATCH_HETZNER_TOKEN=SECRET, VORWATCH_HETZNER_API_BASE=self.url + "/h",
                        VORWATCH_DO_TOKEN=SECRET, VORWATCH_DO_API_BASE=self.url + "/d",
                        VORWATCH_SLACK_WEBHOOK_URL=self.url + "/slack/" + SECRET,
                        VORWATCH_TELEGRAM_BOT_TOKEN="42:" + SECRET, VORWATCH_TELEGRAM_CHAT_ID="7",
                        VORWATCH_TELEGRAM_API_BASE=self.url, VORWATCH_ALERT_WEBHOOK_URL=self.url + "/hook",
                        VORWATCH_ALERT_WEBHOOK_TOKEN=SECRET)
        SEEN.clear()
        Fake.mode = "bad"

    def file(self, name):
        return os.path.join(self.tmp.name, name)

    def cli(self, helper, *args, code=0, stdin=None):
        r = subprocess.run([sys.executable, os.path.join(BIN, helper)] + list(args), capture_output=True, text=True,
                           env=self.env, timeout=60, input=stdin)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        if os.path.exists(self.file("out.jsonl")):
            with open(self.file("out.jsonl")) as f:
                self.assertNotIn(SECRET, f.read())
        return r.stdout

    def on(self, *names):
        for n in names:
            self.cli("vorwatch-cloud", "on", n)

    def finds(self, out):
        self.assertTrue(out.startswith("OK\tself-test"), out)
        rows = [l.split("\t") for l in out.splitlines()]
        return [r for r in rows if r[0] == "FIND"], [r for r in rows if r[0] == "ERR"]

    def test_everything_new_is_off_and_silent(self):
        for p in ("hetzner", "digitalocean"):
            self.assertIn("not run", self.cli("vorwatch-firewall", p))
        self.assertIn("not run", self.cli("vorwatch-dkim"))
        self.cli("vorwatch-notify", stdin="CRITICAL: x\n")
        self.env["VORWATCH_SYSLOG_ADDR"] = "tcp://collector.invalid:601"
        self.cli("vorwatch-export", "syslog", "--plain-alerts", stdin="x\n", code=1)
        self.assertEqual(SEEN, [])
        self.assertFalse(os.path.exists(self.file("out.jsonl")))

    def test_firewalls(self):
        self.on("hetzner-fw", "do-fw")
        for provider, count in (("hetzner", 3), ("digitalocean", 2)):
            Fake.mode = "bad"
            finds, errors = self.finds(self.cli("vorwatch-firewall", provider))
            self.assertEqual((len(finds), errors), (count, []), finds)
            self.assertTrue(all(len(f) == 7 for f in finds))
            Fake.mode = "clean"
            self.assertEqual(self.finds(self.cli("vorwatch-firewall", provider)), ([], []))
        self.assertEqual({a for _, a in SEEN}, {"Bearer " + SECRET})

    def test_firewall_failures_are_not_all_clear(self):
        self.on("hetzner-fw", "do-fw")
        for provider in ("hetzner", "digitalocean"):
            for mode, count in (("denied", 1), ("redirect", 2)):
                Fake.mode = mode
                out = self.cli("vorwatch-firewall", provider)
                self.assertEqual(len(self.finds(out)[1]), count)
                self.assertNotIn("server(s)", out)
        SEEN.clear()
        self.env["VORWATCH_DO_API_BASE"] = "https://evil.invalid/v2"
        self.assertIn("not sent", self.finds(self.cli("vorwatch-firewall", "digitalocean"))[1][0][2])
        self.assertEqual(SEEN, [])

    def test_dkim(self):
        s = dns_server({"good._domainkey.example.com": ["v=DKIM1; k=rsa; p=" + key(2048)],
                        "weak._domainkey.example.com": ["v=DKIM1; p=" + key(1024)],
                        "gone._domainkey.example.com": ["v=DKIM1; p="]})
        self.addCleanup(s.close)
        self.env.update(VORWATCH_DNS_SERVER="127.0.0.1:%d" % s.getsockname()[1], VORWATCH_MAIL_DOMAINS="example.com")
        self.on("dns-mail")
        # the fake DNS server answers with one-byte string lengths, so keys must stay under 255 bytes there
        for selectors, severities in (("weak gone", ["MEDIUM", "LOW"]), ("nothing", ["MEDIUM"]),
                                      ("lost@example.com", ["MEDIUM"])):
            self.env["VORWATCH_DKIM_SELECTORS"] = selectors
            finds, errors = self.finds(self.cli("vorwatch-dkim"))
            self.assertEqual(([f[2] for f in finds], errors), (severities, []), selectors)
        del self.env["VORWATCH_DKIM_SELECTORS"]
        finds, errors = self.finds(self.cli("vorwatch-dkim"))
        self.assertEqual((finds, len(errors)), ([], 1))

    def test_key_sizes(self):
        loader = importlib.machinery.SourceFileLoader("dk", os.path.join(BIN, "vorwatch-dkim"))
        load = importlib.util.module_from_spec(importlib.util.spec_from_loader("dk", loader))
        loader.exec_module(load)
        self.assertIsNone(load.judge("v=DKIM1; k=rsa; p=" + key(2048)))
        self.assertEqual(load.judge("v=DKIM1; p=" + key(512))[0], "HIGH")

    def test_export_json(self):
        text = "[2026-01-01 00:00:00 UTC] ALERT: one\x1b[31m\nFIND\tcloud\tHIGH\ta\tb\tc\td\nERR\tcloud\tboom\nSTAT\tx\n[d] ALLOWED: no\n"
        rows = [json.loads(l) for l in self.cli("vorwatch-export", "json", stdin=text).splitlines()]
        self.assertEqual([r["kind"] for r in rows], ["alert", "finding", "check-error"])
        self.assertNotIn("\x1b", rows[0]["message"])

    def test_export_syslog_udp_and_tcp(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(20)
        self.addCleanup(udp.close)
        self.env["VORWATCH_SYSLOG_ADDR"] = "udp://127.0.0.1:%d" % udp.getsockname()[1]
        self.cli("vorwatch-export", "syslog", "--plain-alerts", stdin="hello\n")
        self.assertRegex(udp.recv(9000).decode(), r"^<108>1 \S+Z \S+ vorwatch - alert - \{.*hello")
        tcp = socket.create_server(("127.0.0.1", 0))
        tcp.settimeout(20)
        self.addCleanup(tcp.close)
        self.env["VORWATCH_SYSLOG_ADDR"] = "tcp://127.0.0.1:%d" % tcp.getsockname()[1]
        self.cli("vorwatch-export", "syslog", "--plain-alerts", stdin="one\ntwo\n")
        conn = tcp.accept()[0]
        with conn, conn.makefile("rb") as f:
            data = f.read()
        count = 0
        while data:
            size, data = data.split(b" ", 1)
            self.assertTrue(data.startswith(b"<108>1 "))
            data, count = data[int(size):], count + 1
        self.assertEqual(count, 2)

    def test_notify(self):
        self.on("slack", "telegram", "alert-webhook")
        self.cli("vorwatch-notify", stdin="a quiet note\n")
        self.assertEqual(SEEN, [])
        self.cli("vorwatch-notify", stdin="CRITICAL: <!channel> & co\nquiet\n")
        self.assertEqual([p for p, _ in SEEN], ["/slack/" + SECRET, "/bot42:%s/sendMessage" % SECRET, "/hook"])
        self.assertIn("&lt;!channel&gt; &amp; co", SEEN[0][1])
        self.assertEqual(json.loads(SEEN[2][1])["total"], 1)

    def test_notify_failures_and_offline(self):
        self.on("slack", "telegram", "alert-webhook")
        Fake.mode = "down"
        self.cli("vorwatch-notify", "--test", code=1)
        self.assertEqual(len(SEEN), 3)
        self.env["VORWATCH_SLACK_WEBHOOK_URL"] = "http://evil.invalid/" + SECRET
        self.env["VORWATCH_TELEGRAM_API_BASE"] = "https://evil.invalid"
        self.cli("vorwatch-notify", "--test", code=1)
        self.assertEqual(len(SEEN), 4)
        self.cli("vorwatch-cloud", "offline", "on")
        self.assertIn("offline", self.cli("vorwatch-notify", "--test"))
        self.assertEqual(len(SEEN), 4)

    @unittest.skipUnless(shutil.which("bash"), "bash is needed")
    def test_engine_snippet(self):
        self.on("alert-webhook")
        url = self.env.pop("VORWATCH_ALERT_WEBHOOK_URL")
        # the functions as they are in the engine, with the address a plain shell variable, as sourcing vorwatch.conf leaves it
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            engine = f.read()
        fn = engine[engine.index("notify_more() {"):engine.index("# rule matches from vorwatch-rules")]
        script = ('set -uo pipefail; DIR="$1"; BIN="$2"; PY="$3"; VORWATCH_ALERT_WEBHOOK_URL="$4"; RUN_ALERTS=$\'CRITICAL: from the engine\\n\';'
                  ' _helper_bin() { [ -f "$BIN/$1" ] && echo "$BIN/$1"; }; python3() { "$PY" "$@"; };'
                  ' _with_conf() { ( export ${!VORWATCH_@}; "$@" ); }\n' + fn + "\nnotify_more")
        posix = [p.replace("\\", "/") for p in (self.tmp.name, os.path.abspath(BIN), sys.executable)]
        bash = shutil.which("bash")
        if os.name == "nt":   # plain "bash" can be the WSL launcher on Windows
            git = os.path.join(os.environ.get("ProgramFiles", ""), "Git", "bin", "bash.exe")
            bash = git if os.path.exists(git) else bash
        r = subprocess.run([bash, "-c", script, "x"] + posix + [url], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([p for p, _ in SEEN], ["/hook"], r.stderr)


if __name__ == "__main__":
    unittest.main()
