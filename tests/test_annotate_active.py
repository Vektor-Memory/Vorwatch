"""Line notes against a fake code host, and active web checks against a test server. Loopback only."""
import http.server
import importlib.machinery
import importlib.util
import json
import os
import sys
import threading
import unittest
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_devflow as dev

loader = importlib.machinery.SourceFileLoader("wp", os.path.join(dev.BIN, "vorwatch-webprobe"))
wp = importlib.util.module_from_spec(importlib.util.spec_from_loader("wp", loader))
loader.exec_module(wp)

NOTES, CALLS, METHODS = [], [], []


class Host(http.server.BaseHTTPRequestHandler):
    def handle_any(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        path = self.path.split("?")[0]
        CALLS.append((self.command, path, body))
        gitlab = "/api/v4/" in path
        if path.endswith("/versions"):
            out = [{"base_commit_sha": "a", "start_commit_sha": "b", "head_commit_sha": "c"}]
        elif self.command == "GET":
            out = []
            if path.endswith(("/discussions", "/pulls/7/comments")):
                out = [{"id": "d%d" % n["id"], "notes": [n]} for n in NOTES] if gitlab else NOTES
        else:
            if self.command == "POST" and path.endswith(("/discussions", "/pulls/7/comments")):
                NOTES.append({"id": len(NOTES) + 1, "body": body["body"], "user": {"login": "github-actions[bot]"}})
            out = {"id": 1}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = do_PUT = handle_any

    def log_message(self, *a):
        pass


class Site(http.server.BaseHTTPRequestHandler):
    bad = True

    def do_GET(self):
        METHODS.append(self.command)
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        head, code, body = [("Content-Type", "text/html")], 200, "hello"
        if self.bad:
            if self.headers.get("Origin"):
                head += [("Access-Control-Allow-Origin", self.headers["Origin"]), ("Access-Control-Allow-Credentials", "true")]
            if "next" in q:
                code, head = 302, head + [("Location", q["next"])]
            body = q.get("q", body)
            if u.path == "/debug/pprof/":
                body = "Types of profiles available"
        elif "next" in q:
            code, head = 302, head + [("Location", "/login?next=" + q["next"])]
        self.send_response(code)
        for k, v in head:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


class Notes(dev.Flow):
    def test_line_notes(self):
        srv, url = serve(Host)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dev.write(self.repo, "old.py", "k = '%s'\n" % dev.AWS)
        self.commit()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        dev.write(self.repo, "@someone.py", "a = 1\nk = '%s'\n" % dev.AWS2)
        self.commit()
        head = self.git("rev-parse", "HEAD").stdout.strip()
        event = dev.write(self.t, "event.json", json.dumps({"pull_request": {"number": 7, "head": {"sha": head}}}))
        hub = {"GITHUB_API_URL": url, "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_PATH": event,
               "GITHUB_BASE_REF": "main", "VORWATCH_COMMENT_TOKEN": dev.TOKEN}
        self.git("update-ref", "refs/remotes/origin/main", base)
        del NOTES[:], CALLS[:]
        self.ci(self.repo, "--out", self.out, env=hub)
        self.assertEqual(CALLS, [], "off unless asked")
        r = self.ci(self.repo, "--out", self.out, "--annotate", env=hub)
        self.assertIn("line notes: 1 posted", r.stdout, r.stdout + r.stderr)
        sent = [c[2] for c in CALLS if c[0] == "POST" and c[1].endswith("/pulls/7/comments")]
        self.assertEqual([(b["path"], b["line"], b["commit_id"]) for b in sent], [("@someone.py", 2, head)])
        self.assertNotIn(dev.AWS2, sent[0]["body"])
        r = self.ci(self.repo, "--out", self.out, "--annotate", env=hub)
        self.assertIn("0 posted, 0 updated, 1 unchanged", r.stdout)
        NOTES[0]["body"] = NOTES[0]["body"].replace("Alert only", "older text")
        r = self.ci(self.repo, "--out", self.out, "--annotate", env=hub)
        self.assertIn("0 posted, 1 updated", r.stdout)
        self.assertIn(("PATCH", "/repos/o/r/pulls/comments/1"), [c[:2] for c in CALLS])
        del CALLS[:]
        r = self.ci(self.repo, "--out", self.out, "--annotate", env=dict(hub, VORWATCH_OFFLINE="true"))
        self.assertIn("offline", r.stdout)
        self.assertEqual(CALLS, [])
        del NOTES[:]
        lab = {"CI_PROJECT_ID": "3", "CI_MERGE_REQUEST_IID": "4", "CI_API_V4_URL": url + "/api/v4",
               "CI_MERGE_REQUEST_DIFF_BASE_SHA": base, "CI_COMMIT_SHA": head, "VORWATCH_COMMENT_TOKEN": dev.TOKEN}
        r = self.ci(self.repo, "--out", self.out, "--annotate", env=lab)
        self.assertIn("line notes: 1 posted", r.stdout, r.stdout + r.stderr)
        pos = [c[2] for c in CALLS if c[0] == "POST" and c[1].endswith("/discussions")][0]["position"]
        self.assertEqual((pos["new_path"], pos["new_line"], pos["head_sha"]), ("@someone.py", 2, "c"))


# only the new test, not a second run of the inherited ones
for name in [n for n in dir(dev.Flow) if n.startswith("test_")]:
    setattr(Notes, name, None)


class Active(unittest.TestCase):
    def run_site(self, bad):
        srv, url = serve(type("S", (Site,), {"bad": bad}))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        os.environ["VORWATCH_PROBE_DELAY"] = "0.1"
        run = wp.vwp.Run()
        del METHODS[:]
        wp.active(run, url + "/")
        return run

    def test_bad_site(self):
        run = self.run_site(True)
        text = " | ".join(f[3] for f in run.finds)
        for part in ("any origin with credentials", "a null origin", "?next=", "?q=", "debug page"):
            self.assertIn(part, text, run.finds)
        self.assertEqual(set(METHODS), {"GET"})
        self.assertLessEqual(len(METHODS), 30)

    def test_clean_site(self):
        run = self.run_site(False)
        self.assertEqual((run.finds, run.errors), ([], []))

    def test_other_hosts_refused(self):
        run = wp.vwp.Run()
        del METHODS[:]
        wp.active(run, "http://192.0.2.1/")
        wp.active(run, "http://127.0.0.1@example.invalid/")
        self.assertEqual((METHODS, run.finds), ([], []))


if __name__ == "__main__":
    unittest.main()
