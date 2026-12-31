"""qb-03: the engine's own webhook (Slack, Discord or any JSON receiver) took out <...> but not Markdown links. Discord
reads [text](address) in a webhook message as a disguised link, and a CRITICAL probe alert carries the requested path."""
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


class Receiver(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        Receiver.seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class NoDisguisedLink(unittest.TestCase):
    def test_webhook(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        conf = os.path.join(d, "cloud.conf")
        with open(conf, "w") as f:
            f.write("VORWATCH_CLOUD_WEBHOOK=on\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
        closed = "http://127.0.0.1:9"
        env.update(http_proxy=closed, https_proxy=closed, HTTPS_PROXY=closed, no_proxy="127.0.0.1,localhost", HOME=d, VORWATCH_DIR=d,
                   VORWATCH_CLOUD_CONF=conf, VORWATCH_CONFIG=os.path.join(d, "none.conf"), VORWATCH_RETRY_WAITS="0",
                   VORWATCH_WEBHOOK_URL="http://127.0.0.1:%d/hook" % srv.server_port,
                   ALERTS="CRITICAL: Targeted probe for high-value path detected: 203.0.113.9 /.env?[Sign in again](https://evil.example/login)\n")
        load = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="%s"; RUN_ALERTS="$ALERTS"; notify_webhook' % BIN
        Receiver.seen = []
        subprocess.run(["bash", "-c", load, os.path.join(BIN, "vorwatch")], env=env, capture_output=True, timeout=120)
        self.assertEqual(len(Receiver.seen), 1)
        body = json.loads(Receiver.seen[0].decode("utf-8"))
        self.assertIn("Targeted probe", body["content"])
        self.assertIn("Sign in again", body["content"])
        self.assertNotIn("](", body["content"])
        self.assertNotIn("](", body["text"])


if __name__ == "__main__":
    unittest.main()
