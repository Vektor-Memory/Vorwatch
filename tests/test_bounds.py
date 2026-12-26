#!/usr/bin/env python3
"""size and memory bounds: a loopback server and a throwaway repository"""
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


class Handler(http.server.BaseHTTPRequestHandler):
    big = False

    def do_GET(self):
        self.send_response(200)
        for i in range(90 if self.big else 1):
            self.send_header("X-Fill-%d" % i, "a" * 1000)
        self.end_headers()
        if self.path == "/uploads/":
            try:
                self.wfile.write(b"<title>Index of /</title>" + b"a" * 4000000)
            except OSError:
                pass

    def log_message(self, *args):
        pass


@unittest.skipUnless(os.name == "posix" and shutil.which("curl"), "needs bash and curl")
class Probe(unittest.TestCase):
    def probe(self, big):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), type("H", (Handler,), {"big": big}))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d" % server.server_port
        try:
            with tempfile.TemporaryDirectory() as tmp:
                done = subprocess.run(["bash", os.path.join(BIN, "vorwatch-probe"), url], capture_output=True, text=True,
                                      timeout=90, env=dict(os.environ, VORWATCH_PROBE_SITES=url, VORWATCH_DIR=tmp,
                                                           VORWATCH_PROBE_DELAY="0"))
                return done, os.listdir(tmp)
        finally:
            server.shutdown()
            server.server_close()

    def test_big_headers(self):
        done, state = self.probe(True)
        self.assertEqual((done.returncode, state), (2, []))
        self.assertIn("not checked", done.stderr)

    def test_long_page_still_matches(self):
        self.assertIn("folder listing is open at /uploads/", self.probe(False)[0].stdout)


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("git"), "memory cap needs Linux")
class History(unittest.TestCase):
    def test_memory_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                               check=True, capture_output=True, timeout=60)
            git("init", "-q")
            with open(os.path.join(tmp, "big.txt"), "w") as f:
                f.write("line\\n" * 8000000)
            git("add", "-A")
            git("commit", "-qm", "one")
            done = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-deepsecrets"), "history", tmp],
                                  capture_output=True, text=True, timeout=90,
                                  env=dict(os.environ, VORWATCH_DEEP_GIT_MB="40"))
            self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
            self.assertIn("not checked", done.stdout)


if __name__ == "__main__":
    unittest.main()
