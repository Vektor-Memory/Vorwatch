"""The email and webhook that bin/vorwatch sends itself write a delivery log line, against a local stand-in with
made-up keys. Nothing leaves this machine."""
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
ID = "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"


class Stand(http.server.BaseHTTPRequestHandler):
    seen, answer = [], (200, b"ok")

    def log_message(self, *a):
        pass

    def do_POST(self):
        Stand.seen.append((self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0))))
        status, data = Stand.answer
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class OwnSends(unittest.TestCase):
    def setUp(self):
        Stand.seen, Stand.answer = [], (200, b'{"id": "%s"}' % ID.encode())
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = "http://127.0.0.1:%d" % srv.server_port
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        conf = os.path.join(self.d, "cloud.conf")
        with open(conf, "w") as f:
            f.write("VORWATCH_CLOUD_EMAIL=on\nVORWATCH_CLOUD_WEBHOOK=on\n")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
        self.env.update(VORWATCH_CLOUD_CONF=conf, VORWATCH_DIR=self.d, VORWATCH_CONFIG=os.path.join(self.d, "none.conf"),
                        VORWATCH_RETRY_WAITS="0", VORWATCH_EMAIL_TO="ops@example.com", VORWATCH_RESEND_API_KEY=KEY,
                        VORWATCH_EMAIL_API_URL=base + "/emails", VORWATCH_WEBHOOK_URL=base + "/hooks/" + HOOK, HOME=self.d)

    def shell(self, code):
        """the script's own functions, without running a command"""
        load = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="%s"; RUN_ALERTS="CRITICAL: x"; ' % BIN
        return subprocess.run(["bash", "-c", load + code, os.path.join(BIN, "vorwatch")], env=self.env,
                              capture_output=True, text=True, timeout=120)

    def lines(self):
        path = os.path.join(self.d, "deliveries.jsonl")
        if not os.path.exists(path):
            return []
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for secret in (KEY, HOOK, "CRITICAL", "ops@example.com"):
            self.assertNotIn(secret, text)
        return [(e["service"], e["to"], e["id"]) for e in map(json.loads, text.splitlines())]

    def test_email_and_webhook_keep_the_receivers_id(self):
        r = self.shell("check_urgent_and_notify; send_email 's' 'CRITICAL: x'")
        self.assertEqual(len(Stand.seen), 1, r.stderr)    # CRITICAL alone is no urgent kind: only the plain email
        self.assertEqual(self.lines(), [("email", "127.0.0.1", ID)], r.stderr)
        r = self.shell("RUN_ALERTS='Rootkit scan: x'; check_urgent_and_notify")
        self.assertEqual(len(self.lines()), 2, r.stderr)
        Stand.answer = (200, b"ok")
        r = self.shell("notify_webhook")
        self.assertEqual(self.lines()[2:], [("webhook", "127.0.0.1", "accepted")], r.stderr)

    def test_an_answer_with_odd_bytes_is_accepted(self):
        for body in (b"", b"a\nb\n", b"\0\xff{", b'{"id": "<x>"}'):
            Stand.answer = (200, body)
            r = self.shell("notify_webhook; echo rc=$?")
            self.assertEqual((r.stdout.strip(), r.stderr), ("rc=0", ""), body)
        self.assertEqual(self.lines(), [("webhook", "127.0.0.1", "accepted")] * 4)

    def test_a_refused_send_writes_no_line(self):
        for status in (401, 500):
            Stand.answer = (status, b'{"id": "%s"}' % ID.encode())
            r = self.shell("notify_webhook; send_email s b; echo rc=$?")
            self.assertIn("rc=2", r.stdout)
            self.assertIn("HTTP %d" % status, r.stderr)
        self.assertTrue(Stand.seen)
        self.assertEqual(self.lines(), [])

    def test_a_log_that_cannot_be_written_does_not_stop_the_send(self):
        os.mkdir(os.path.join(self.d, "deliveries.jsonl"))
        r = self.shell("send_email s b; echo rc=$?")
        self.assertEqual((r.stdout.strip(), len(Stand.seen)), ("rc=0", 1), r.stderr)


if __name__ == "__main__":
    unittest.main()
