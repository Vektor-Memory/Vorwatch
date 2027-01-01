"""Printing text from models, advisories and files must not crash when the output cannot hold a character
(Windows pipe, a non-UTF-8 locale under cron, a file name that is not UTF-8). python test_output.py"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
ODD = "arrow \u2192 hyphen \u2011 accent \u00e9 cjk \u6f22"


class Model(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"choices": [{"message": {"content": ODD}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Output(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vw-out-")
        self.env = dict(os.environ, PYTHONIOENCODING="ascii:strict", PYTHONUTF8="0", PYTHONDONTWRITEBYTECODE="1",
                        VORWATCH_DIR=self.tmp, VORWATCH_CLOUD_CONF=os.path.join(self.tmp, "cloud.conf"),
                        VORWATCH_CONFIG=os.path.join(self.tmp, "none.conf"), VORWATCH_OFFLINE="")
        self.scan = os.path.join(self.tmp, "findings.txt")
        with open(self.scan, "w", encoding="utf-8") as f:
            f.write("\t".join(["FIND", "code", "HIGH", "/srv/a.py:1", ODD, ODD, ODD]) + "\n")

    def run_tool(self, tool, *args):
        r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-" + tool)] + list(args), env=self.env,
                           capture_output=True, timeout=120)
        err = r.stderr.decode("utf-8", "replace")
        self.assertNotIn("Traceback", err)
        self.assertNotIn("codec can't", err)
        return r.returncode, r.stdout.decode("utf-8", "replace")

    def test_explain_model_answer(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.env["VORWATCH_AI_URL"] = "http://127.0.0.1:%d/v1/chat/completions" % server.server_port
        self.assertEqual(self.run_tool("cloud", "on", "ai")[0], 0)
        code, out = self.run_tool("cloud", "explain", self.scan, "--number", "1")
        self.assertEqual(code, 0, out)
        self.assertIn("arrow", out)
        self.assertIn("cjk", out)

    def test_review_dry_run_prints_finding_text(self):
        code, out = self.run_tool("review", "opinion", self.scan, "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("arrow", out)

    def test_triage_prints_finding_text(self):
        code, out = self.run_tool("triage", self.scan)
        self.assertIn("arrow", out)

    def test_dataclass_prints_file_names(self):
        with open(os.path.join(self.tmp, "dump-\u6f22\udcff.sql"), "w", encoding="utf-8") as f:
            f.write("".join("jane.roe%d@corp%d.com\n" % (i, i) for i in range(40)))
        code, out = self.run_tool("dataclass", self.tmp)
        self.assertEqual(code, 1, out)
        self.assertIn("dump-", out)

    def test_every_printing_tool_has_the_guard(self):
        missing = []
        for name in sorted(os.listdir(BIN)):
            path = os.path.join(BIN, name)
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if not text.startswith("#!/usr/bin/env python3") or "\nif __name__ == \"__main__\"" not in text:
                continue
            if "bf.main(" in text:                    # the guard is in the main() these readers share
                with open(os.path.join(BIN, "vorwatch-blockflow"), encoding="utf-8") as f:
                    text = f.read()
            if "reconfigure(" not in text:
                missing.append(name)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
