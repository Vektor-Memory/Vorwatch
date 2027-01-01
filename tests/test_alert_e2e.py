"""A real `vorwatch check` sends its urgent email and webhook to a local HTTP receiver, and long non-ASCII alert
text stays inside what the receivers take. Made-up keys; nothing leaves this machine."""
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
KEY, HOOK = "re_fakekey0123456789", "fakehookpath0123456789"


class Receiver(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        Receiver.seen.append((self.path, dict(self.headers), self.rfile.read(int(self.headers.get("Content-Length") or 0))))
        data = b'{"id": "e2e-1"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class AlertEndToEnd(unittest.TestCase):
    def setUp(self):
        Receiver.seen = []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = "http://127.0.0.1:%d" % srv.server_port
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        conf, log = os.path.join(self.d, "cloud.conf"), os.path.join(self.d, "access.log")
        with open(conf, "w") as f:
            f.write("VORWATCH_CLOUD_EMAIL=on\nVORWATCH_CLOUD_WEBHOOK=on\n")
        with open(log, "w") as f:
            for i in range(200):
                f.write('203.0.113.9 - - [01/Jan/2027:00:00:00 +0000] "GET /x%d HTTP/1.1" 404 1 "-" "t"\n' % i)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
        closed = "http://127.0.0.1:9"   # anything else the check tries to reach meets a closed port
        self.env.update(http_proxy=closed, https_proxy=closed, HTTPS_PROXY=closed, no_proxy="127.0.0.1,localhost",
                        HOME=self.d, VORWATCH_DIR=self.d, VORWATCH_CLOUD_CONF=conf, VORWATCH_LOG_RULES="false",
                        VORWATCH_CONFIG=os.path.join(self.d, "none.conf"), VORWATCH_NGINX_LOG=log,
                        VORWATCH_RETRY_WAITS="0", VORWATCH_EMAIL_TO="ops@example.com", VORWATCH_RESEND_API_KEY=KEY,
                        VORWATCH_EMAIL_API_URL=self.base + "/emails", VORWATCH_WEBHOOK_URL=self.base + "/hooks/" + HOOK)
        # only the log checks matter here; the scans of the whole machine take minutes on a CI runner
        for scan in ("APP_SCAN", "BUILD_TOOL_SCAN", "CRED_SCAN", "DROPPER_SCAN", "EXTRA_SCAN", "LIB_SCAN", "SW_SCAN",
                     "VULN_SCAN", "ROOTKIT_SCAN", "PKGVERIFY", "FIM_CHECKS", "INVENTORY_CHECKS", "HIDDEN_CHECKS",
                     "SSRF_SCAN", "DOCKER_AUDIT", "KEV_SCAN"):
            self.env["VORWATCH_" + scan] = "false"
        self.env.update(VORWATCH_SUID_ROOTS=self.d, VORWATCH_WEB_ROOTS="none")

    def test_check_sends_urgent_email_and_webhook(self):
        r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "check"], env=self.env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=900)
        sent = {path: (head, json.loads(body.decode("utf-8"))) for path, head, body in Receiver.seen}
        self.assertEqual(sorted(sent), ["/emails", "/hooks/" + HOOK], r.stderr[-3000:])
        head, mail = sent["/emails"]
        self.assertEqual(head["Authorization"], "Bearer " + KEY)
        self.assertEqual(mail["to"], ["ops@example.com"])
        self.assertIn("URGENT", mail["subject"])
        self.assertIn("Path-scanning pattern from 203.0.113.9", mail["text"])
        self.assertIn("High request volume from 203.0.113.9", mail["text"])
        hook = sent["/hooks/" + HOOK][1]
        self.assertIn("Path-scanning pattern from 203.0.113.9", hook["text"])
        self.assertEqual(hook["text"], hook["content"])
        with open(os.path.join(self.d, "deliveries.jsonl"), encoding="utf-8") as f:
            self.assertEqual({(e["service"], e["id"]) for e in map(json.loads, f)}, {("email", "e2e-1"), ("webhook", "e2e-1")})

    def test_webhook_cut_keeps_whole_characters(self):
        load = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="%s"; ' % BIN
        for pad in range(4):   # every place a 2, 3 or 4 byte character can be cut
            for char in ("é", "€", "\U0001F600"):
                Receiver.seen = []
                self.env["ALERTS"] = "CRITICAL: " + "a" * pad + char * 1600
                r = subprocess.run(["bash", "-c", load + 'RUN_ALERTS="$ALERTS"; notify_webhook',
                                    os.path.join(BIN, "vorwatch")], env=self.env, capture_output=True, timeout=120)
                self.assertEqual(len(Receiver.seen), 1, r.stderr)
                self.assertIn(char, json.loads(Receiver.seen[0][2].decode("utf-8"))["text"])

    def test_ntfy_message_stays_under_4096_bytes(self):
        conf = self.env["VORWATCH_CLOUD_CONF"]
        with open(conf, "a") as f:
            f.write("VORWATCH_CLOUD_NTFY=on\n")
        self.env["VORWATCH_NTFY_URL"] = self.base + "/topic"
        lines = "".join("CRITICAL: %s\n" % ("é €  " * 90) for _ in range(20))
        subprocess.run([os.environ.get("PYTHON") or "python3", "-I", os.path.join(BIN, "vorwatch-notify-chat")],
                       input=lines.encode("utf-8"), env=self.env, capture_output=True, timeout=120)
        size = len(json.loads(Receiver.seen[0][2])["message"].encode("utf-8"))
        self.assertTrue(3000 < size <= 4096, size)


if __name__ == "__main__":
    unittest.main()
