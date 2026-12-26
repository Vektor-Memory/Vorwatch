"""python test_devflow.py - temporary git repositories and a fake code host on this machine. No outside network."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
TOKEN = "tok-" + "COMMENTVALUE123"
AWS = "AKIA" + "Z" * 16
AWS2 = "AKIA" + "Y" * 16
KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + "A1b2" * 16 + "\n"
SEEN, NOTES = [], []


class Fake(http.server.BaseHTTPRequestHandler):
    def reply(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SEEN.append((self.command, self.path, self.headers.get("Authorization") or self.headers.get("PRIVATE-TOKEN")))
        if self.command == "GET":
            return self.reply(NOTES)
        text = json.loads(body)["body"]
        if self.command == "POST":
            NOTES.append({"id": len(NOTES) + 1, "body": text, "user": {"login": "github-actions[bot]"}})
        else:
            NOTES[int(self.path.rsplit("/", 1)[1]) - 1]["body"] = text
        self.reply({"id": 1}, 201)

    do_GET = do_POST = do_PATCH = do_PUT = handle_any

    def log_message(self, *a):
        pass


def write(base, rel, text):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class Flow(unittest.TestCase):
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
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.t = self.tmp.name
        self.repo, self.out = os.path.join(self.t, "repo"), os.path.join(self.t, "out")
        os.makedirs(self.repo)
        del SEEN[:], NOTES[:]
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("CI_", "GITHUB_", "GITLAB_", "VORWATCH_"))}
        self.env = dict(clean, VORWATCH_CLOUD_CONF=os.path.join(self.t, "cloud.conf"),
                        VORWATCH_CONFIG=os.path.join(self.t, "vorwatch.conf"), GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.test",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.test")
        self.git("init", "-q")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, check=True):
        r = subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True, env=self.env)
        if check:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "x", "--no-verify")

    def ci(self, *args, env=None, tool=None):
        return subprocess.run([sys.executable, "-I", tool or os.path.join(BIN, "vorwatch-ci")] + list(args),
                              capture_output=True, text=True, env=dict(self.env, **(env or {})), timeout=200)

    def report(self, name):
        return json.loads(read(os.path.join(self.out, name)))

    def found(self):
        return {e["path"] for e in self.report("vorwatch-triage.json")["findings"]}

    def test_changed_only(self):
        write(self.repo, "old.py", "k = '%s'\n" % AWS)
        self.commit()
        write(self.repo, "sub/new.py", "k = '%s'\n" % AWS2)
        r = self.ci(self.repo, "--out", self.out, "--changed")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.found(), {"sub/new.py"}, r.stdout)
        r = self.ci(self.repo, "--out", self.out, "--since", "nosuchref")
        self.assertIn("whole repository", r.stdout)
        self.assertEqual(self.found(), {"old.py", "sub/new.py"}, r.stdout)

    def test_gitlab_reports_hold_the_findings(self):
        write(self.repo, "a.py", "k = '%s'\n" % AWS)
        r = self.ci(self.repo, "--out", self.out)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        gl = self.report("gl-secret-detection-report.json")
        self.assertEqual([(v["category"], v["location"]["file"]) for v in gl["vulnerabilities"]], [("secret_detection", "a.py")])
        self.assertEqual((gl["scan"]["type"], gl["scan"]["status"]), ("secret_detection", "success"))
        sarif = self.report("vorwatch.sarif")
        self.assertEqual([x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for x in sarif["runs"][0]["results"]],
                         ["a.py"])

    def test_private_key_over_lines(self):
        write(self.repo, "k.txt", KEY)
        self.ci(self.repo, "--out", self.out)
        self.assertIn("k.txt", self.found())

    def test_baseline(self):
        base = os.path.join(self.t, "base.json")
        write(self.repo, "a.py", "k = '%s'\n" % AWS)
        r = self.ci(self.repo, "--out", self.out, "--write-baseline", base)
        self.assertNotIn(AWS, read(base), r.stdout)
        write(self.repo, "a.py", "# moved\nk = '%s'\n" % AWS)
        r = self.ci(self.repo, "--out", self.out, "--baseline", base)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        write(self.repo, "a.py", "# moved\nk = '%s'\nj = '%s'\n" % (AWS, AWS2))
        r = self.ci(self.repo, "--out", self.out, "--baseline", base)
        self.assertEqual(r.returncode, 1, r.stdout)
        states = [x["baselineState"] for x in self.report("vorwatch.sarif")["runs"][0]["results"]]
        self.assertEqual(sorted(states), ["new", "unchanged"])
        r = self.ci(self.repo, "--out", self.out, "--baseline", base + ".missing")
        self.assertIn("counts as new", r.stdout)
        self.assertNotEqual(r.returncode, 0)

    def test_comment(self):
        write(self.repo, "@someone.py", "k = '%s'\n" % AWS)
        event = write(self.t, "event.json", '{"pull_request": {"number": 7}}')
        env = {"GITHUB_API_URL": self.url, "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_PATH": event,
               "VORWATCH_COMMENT_TOKEN": TOKEN}
        self.ci(self.repo, "--out", self.out, env=env)
        self.assertEqual(SEEN, [], "off unless asked")
        r = self.ci(self.repo, "--out", self.out, "--comment", env=env)
        self.assertIn("comment posted", r.stdout, r.stderr)
        r = self.ci(self.repo, "--out", self.out, "--comment", env=env)
        self.assertIn("comment updated", r.stdout, r.stderr)
        self.assertEqual(len(NOTES), 1)
        self.assertIn("`@someone.py:1`", NOTES[0]["body"])
        ledger = read(os.path.join(self.out, "outbound.jsonl"))
        self.assertIn("pr-comment", ledger)
        for text in (NOTES[0]["body"], ledger, r.stdout):
            self.assertNotIn(AWS, text)
            self.assertNotIn(TOKEN, text)
        self.assertEqual({s[2] for s in SEEN}, {"Bearer " + TOKEN})
        del SEEN[:], NOTES[:]
        for extra, conf in (({"VORWATCH_OFFLINE": "true"}, ""), ({}, "VORWATCH_CLOUD_PR_COMMENT=off\n")):
            write(self.t, "cloud.conf", conf)
            r = self.ci(self.repo, "--out", self.out, "--comment", env=dict(env, **extra))
            self.assertIn("comment not posted", r.stdout)
        self.assertEqual(SEEN, [])
        write(self.t, "cloud.conf", "")
        r = self.ci(self.repo, "--out", self.out, "--comment", env={"CI_PROJECT_ID": "3", "CI_MERGE_REQUEST_IID": "4",
                    "CI_API_V4_URL": self.url + "/api/v4", "VORWATCH_COMMENT_TOKEN": TOKEN})
        self.assertIn("comment posted", r.stdout, r.stderr)
        self.assertEqual(SEEN[-1], ("POST", "/api/v4/projects/3/merge_requests/4/notes", TOKEN))

    def test_hook(self):
        r = self.ci("--install-hook", self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        write(self.repo, "ok.py", "print(1)\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "fine")
        write(self.repo, "conf [1].py", "a = 1\nk = '%s'\n" % AWS)
        write(self.repo, "id.txt", KEY)
        self.git("add", "-A")
        r = self.git("commit", "-qm", "bad", check=False)
        text = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0, text)
        self.assertIn("conf [1].py:2", text)
        self.assertIn("id.txt:1", text)
        self.assertNotIn(AWS, text)
        self.assertEqual(self.ci("--install-hook", self.repo).returncode, 2)

    def test_sbom_and_vex(self):
        write(self.repo, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/lodash": {"version": "4.0.0", "license": "MIT"}}}))
        adv = write(self.t, "adv.sarif", json.dumps({"runs": [{"tool": {"driver": {"name": "other"}}, "results": [
            {"ruleId": "CVE-2024-0001", "message": {"text": "Package: lodash\nInstalled Version: 4.0.0"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "package-lock.json"}}}]}]}]}))
        write(self.repo, "vorwatch-decisions.json", json.dumps([{"id": "CVE-2024-0001", "package": "npm:lodash",
              "state": "not_affected", "justification": "code_not_reachable", "detail": "unused"}]))
        r = self.ci(self.repo, "--out", self.out, "--sbom", "--with", adv)
        self.assertEqual([c["purl"] for c in self.report("sbom.cdx.json")["components"]], ["pkg:npm/lodash@4.0.0"], r.stdout)
        v = self.report("vorwatch.vex.cdx.json")["vulnerabilities"]
        self.assertEqual(v[0]["analysis"]["state"], "not_affected", r.stdout)
        # what we write, our own importer reads back
        back = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-triage"), "import-vex",
                               os.path.join(self.out, "vorwatch.vex.cdx.json"), "--decisions", os.path.join(self.t, "d.json")],
                              capture_output=True, text=True, env=self.env)
        self.assertEqual(back.returncode, 0, back.stdout + back.stderr)

    def test_setup(self):
        r = self.ci("--setup", "github", self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.repo, ".github", "workflows", "vorwatch.yml")))
        write(self.repo, "a.py", "print(1)\n")
        r = self.ci(self.repo, "--out", self.out, tool=os.path.join(self.repo, ".vorwatch", "bin", "vorwatch-ci"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse([p for p in self.found() if p.startswith(".vorwatch")], r.stdout)
        other = os.path.join(self.t, "gl")
        write(other, ".gitlab-ci.yml", "a: 1\n")
        r = self.ci("--setup", "gitlab", other)
        self.assertIn("include: .vorwatch/gitlab-ci.yml", r.stdout)
        self.assertEqual(read(os.path.join(other, ".gitlab-ci.yml")), "a: 1\n")


if __name__ == "__main__":
    unittest.main()
