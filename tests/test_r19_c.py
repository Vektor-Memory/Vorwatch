#!/usr/bin/env python3
"""round 19 (part c): hangs found with hostile input.

1. a named pipe (or a device) as the nginx access log, the DNS log or the auth log: `tail` waited for ever, so
   check_nginx_anomalies, check_ssrf_probes, check_ua_rotation, check_dns_anomalies and check_rules (vorwatch-rules)
   held up every `vorwatch check` with no end.
2. the masking for models and chat (vorwatch-cloud redact) tried every place of a long word: a client's 404 requests
   for long ".env" paths made one CRITICAL probe alert that kept vorwatch-notify-chat and vorwatch-notify-more busy for
   minutes, so the chat alerts of that run came late or not at all.
Every value is made up here; nothing leaves this machine (the chat stand-in listens on 127.0.0.1).
"""
import http.server
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
NET = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
       "HTTPS_PROXY": "http://127.0.0.1:9", "no_proxy": "localhost,127.0.0.1,::1", "NO_PROXY": "localhost,127.0.0.1,::1"}
LOAD = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; alert() { echo "ALERT: $*"; }; '


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r19c", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


@unittest.skipIf(os.name == "nt" or not hasattr(os, "mkfifo"), "named pipes and the shell tool are Linux only")
class PipeAsLog(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="vwr19c-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.pipe = os.path.join(self.t, "access.log")
        os.mkfifo(self.pipe)
        os.makedirs(self.t + "/d")
        self.env = dict(os.environ, **NET, HOME=self.t, VORWATCH_DIR=self.t + "/d", VORWATCH_CONFIG=self.t + "/none",
                        VORWATCH_RULES=self.t + "/none", VORWATCH_NGINX_LOG=self.pipe, VORWATCH_DNS_LOG=self.pipe,
                        VORWATCH_AUTH_LOG=self.pipe, VORWATCH_SYS_ROOT=self.t + "/root", PYTHONDONTWRITEBYTECODE="1")

    def run_fn(self, fn):
        began = time.monotonic()
        try:
            subprocess.run(["bash", "-c", LOAD + "SSRF_SCAN=true; UA_ROTATION_SCAN=true; " + fn, BIN + "/vorwatch"],
                           env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            self.fail("%s waited on a named pipe as its log" % fn)
        self.assertLess(time.monotonic() - began, 60)

    def test_checks_do_not_wait_on_a_pipe(self):
        for fn in ("check_nginx_anomalies", "check_ssrf_probes", "check_ua_rotation", "check_dns_anomalies", "check_rules"):
            self.run_fn(fn)

    def test_rules_helper_does_not_wait_on_a_pipe(self):
        os.makedirs(self.t + "/root/var/log")
        os.mkfifo(self.t + "/root/var/log/auth.log")
        for env in (self.env, {k: v for k, v in self.env.items() if k != "VORWATCH_AUTH_LOG"}):
            try:
                r = subprocess.run(["bash", BIN + "/vorwatch-rules"], env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=60)
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-rules waited on a named pipe as its log")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_regular_log_is_still_read(self):
        os.remove(self.pipe)
        with open(self.pipe, "w") as f:
            for i in range(30):
                f.write('203.0.113.9 - - [28/Dec/2026:10:00:00 +0000] "GET /x%d HTTP/1.1" 200 0 "-" "x"\n' % i)
        r = subprocess.run(["bash", "-c", LOAD + "NGINX_REQ_THRESHOLD=20; check_nginx_anomalies", BIN + "/vorwatch"],
                           env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        self.assertIn("High request volume from 203.0.113.9", r.stdout)


class LongWords(unittest.TestCase):
    def test_masking_long_words_is_quick(self):
        vwc = load("vorwatch-cloud")
        for word in ("AKIA" * 30000, "eyJ" + "a." * 60000, "ghp_" + "_" * 120000, "a." * 60000 + ".env", "x" * 120000):
            began = time.monotonic()
            out = vwc.redact("CRITICAL: probe " + word + " end")
            self.assertLess(time.monotonic() - began, 10, word[:12])
            self.assertTrue(out.startswith("CRITICAL: probe ") and out.endswith(" end"), out[:80])
            self.assertNotIn(word[:300], out)

    def test_masking_still_masks(self):
        vwc = load("vorwatch-cloud")
        made_up = "ghp_" + "Q7mR2tY9vK4xL8pN3wB6zH1cJ5dF0gSaEu2T"
        line = "new process: git clone https://%s@git.example.com/o/r from 203.0.113.9 password=Zq8xP2mW9kL4" % made_up
        out = vwc.redact(line)
        for part in (made_up[4:20], "203.0.113.9", "Zq8xP2mW9kL4"):
            self.assertNotIn(part, out)

    @unittest.skipIf(os.name == "nt", "the probe alert comes from the shell tool")
    def test_long_probe_alert_reaches_chat_quickly(self):
        seen = []

        class Stand(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                self.send_response(204)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        base = "http://127.0.0.1:%d" % server.server_port
        t = tempfile.mkdtemp(prefix="vwr19c-")
        self.addCleanup(shutil.rmtree, t, True)
        with open(t + "/cloud.conf", "w") as f:
            f.write("VORWATCH_CLOUD_DISCORD=on\nVORWATCH_CLOUD_GOOGLE_CHAT=on\n")
        # what check_nginx_anomalies writes for 60 requests of long ".env" paths: one line, about 480 kB (took 90 s or more)
        alert = "CRITICAL: Targeted probe for high-value path detected: " + " | ".join(
            "203.0.113.%d /%d%s.env" % (i, i, "a." * 4000) for i in range(60)) + "\n"
        env = dict(os.environ, **NET, HOME=t, VORWATCH_DIR=t, VORWATCH_CONFIG=t + "/none", VORWATCH_CLOUD_CONF=t + "/cloud.conf",
                   VORWATCH_RETRY_WAITS="0", VORWATCH_DISCORD_WEBHOOK_URL=base + "/discord",
                   VORWATCH_GOOGLE_CHAT_WEBHOOK_URL=base + "/gchat", PYTHONDONTWRITEBYTECODE="1")
        for name in ("vorwatch-notify-chat", "vorwatch-notify-more"):
            began = time.monotonic()
            r = subprocess.run([sys.executable, os.path.join(BIN, name)], input=alert, env=env, capture_output=True,
                               text=True, timeout=300)
            self.assertLess(time.monotonic() - began, 30, name)
            self.assertIn("sent", r.stdout + r.stderr, name)
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(b"Targeted probe" in b for b in seen))


if __name__ == "__main__":
    unittest.main()
