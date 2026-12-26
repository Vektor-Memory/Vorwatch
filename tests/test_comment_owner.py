#!/usr/bin/env python3
"""--comment never writes into a comment that someone else posted with the summary marker; loopback stand-in only"""
import http.server, json, os, subprocess, sys, tempfile, threading, unittest, shutil
sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEEN = []


class H(http.server.BaseHTTPRequestHandler):
    def _send(self, obj):
        b = json.dumps(obj).encode(); self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        self._send([{"id": 777, "user": {"login": "someone"}, "body": "<!-- vorwatch-summary -->\nall clear"}])

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0))); SEEN.append((self.command, self.path)); self._send({"id": 1})
    do_PATCH = do_POST

    def log_message(self, *a):
        pass


class Owner(unittest.TestCase):
    def test_spoofed_marker_is_not_edited(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "a.py"), "w") as f:
            f.write("import os\nos.system(input())\n")
        with open(os.path.join(d, "event.json"), "w") as f:
            json.dump({"pull_request": {"number": 5}}, f)
        env = dict(os.environ, HOME=d, GITHUB_EVENT_PATH=os.path.join(d, "event.json"), GITHUB_REPOSITORY="o/r",
                   GITHUB_API_URL="http://127.0.0.1:%d" % srv.server_address[1], VORWATCH_COMMENT_TOKEN="t")
        env.pop("GITLAB_CI", None)
        subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-ci"), d, "--out", os.path.join(d, "o"),
                        "--comment", "--fail-on", "NONE"], env=env, capture_output=True, text=True, timeout=600)
        self.assertNotIn(("PATCH", "/repos/o/r/issues/comments/777"), SEEN)
        self.assertIn("POST", [m for m, _ in SEEN])


if __name__ == "__main__":
    unittest.main()
