#!/usr/bin/env python3
"""round 11 recheck of round 10 blockers that were only partly fixed in f0b565b. Each case failed on f0b565b.
Made-up values only, built at run time; nothing is sent anywhere (local listener on 127.0.0.1)."""
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_urgentmatch  # noqa: E402

ROOT = os.path.dirname(HERE)
BIN = os.path.join(ROOT, "bin")
KEY = "AK" + "IA" + "Z" * 4 + "Q" * 4 + "R" * 4 + "T" * 4      # key-shaped only at run time
CUT = ("LOG-WATCH: Log: auth.log is larger than 256 MB, so only its newest 256 MB were read: "
       "a sign-in before them may have been missed")
OFFLINE = dict(http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9",
               HTTPS_PROXY="http://127.0.0.1:9", no_proxy="localhost,127.0.0.1", NO_PROXY="localhost,127.0.0.1")
GIT = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
CI_VARS = re.compile(r"^(GITHUB_|GITLAB_|CI_|CI$|VORWATCH_BASE_BRANCH$)")


def ci(folder, *more, **env):
    home = tempfile.mkdtemp()
    base = {k: v for k, v in os.environ.items() if not CI_VARS.match(k)}
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), folder, "--out", os.path.join(home, "o")]
                       + list(more), capture_output=True, text=True, timeout=600,
                       env=dict(base, HOME=home, **OFFLINE, **env), cwd=folder)
    with open(os.path.join(home, "o", "vorwatch-triage.json"), encoding="utf-8") as f:
        return r, json.load(f)


def put(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def key_hits(triage):
    return [f for f in triage["findings"] if "AWS access key" in f["what"]]


class BinaryPadding(unittest.TestCase):
    """one NUL byte made a file binary, and only its first 1 MB was searched, without a word"""

    def write(self, pad_lines):
        folder = tempfile.mkdtemp()
        os.makedirs(os.path.join(folder, "deploy"))
        with open(os.path.join(folder, "deploy", "credentials"), "wb") as f:
            f.write(b"[default]\n\0\n" + b"# padding padding padding\n" * pad_lines
                    + ("aws_access_key_id = %s\n" % KEY).encode())
        return folder

    def test_key_after_one_mb_in_a_file_with_a_nul_is_found(self):
        r, triage = ci(self.write(60000))       # about 1.5 MB
        self.assertTrue(key_hits(triage), r.stdout)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_past_the_limit_is_said(self):
        r, triage = ci(self.write(1400000))     # about 36 MB
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue([n for n in triage["not_checked"] if "credentials" in n and "32 MB" in n], triage["not_checked"])

    def test_real_binary_stays_quiet_and_fast(self):
        folder = tempfile.mkdtemp()
        with open(os.path.join(folder, "blob.bin"), "wb") as f:
            f.write(bytes(range(256)) * 8192)     # 2 MB, no text
        r, triage = ci(folder)
        self.assertFalse(triage["not_checked"], r.stdout)


class PushOfSeveralCommits(unittest.TestCase):
    """--changed on a push of two commits read only the last one, and the gate passed"""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        run = lambda *a: subprocess.run(list(a), cwd=self.folder, check=True, capture_output=True)  # noqa: E731
        run("git", "init", "-q", "-b", "main")
        os.makedirs(os.path.join(self.folder, "app"))
        put(os.path.join(self.folder, "app", "ok.py"), "x = 1\n")
        run(*GIT, "add", "-A"); run(*GIT, "commit", "-qm", "a")
        self.before = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.folder, capture_output=True,
                                     text=True).stdout.strip()
        put(os.path.join(self.folder, "app", "bad.py"),
            "import subprocess\nfrom flask import request\ndef f():\n"
            "    subprocess.call(request.args.get('c'), shell=True)\n")
        run(*GIT, "add", "-A"); run(*GIT, "commit", "-qm", "b")
        put(os.path.join(self.folder, "README.md"), "doc\n")
        run(*GIT, "add", "-A"); run(*GIT, "commit", "-qm", "c")

    def test_github_push_event_before(self):
        event = os.path.join(tempfile.mkdtemp(), "event.json")
        with open(event, "w") as f:
            json.dump({"before": self.before, "repository": {"default_branch": "main"}}, f)
        r, _ = ci(self.folder, "--changed", GITHUB_EVENT_NAME="push", GITHUB_REF_NAME="main",
                  GITHUB_REF_TYPE="branch", GITHUB_EVENT_PATH=event)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_gitlab_before_sha(self):
        r, _ = ci(self.folder, "--changed", CI_COMMIT_BRANCH="main", CI_DEFAULT_BRANCH="main",
                  CI_COMMIT_BEFORE_SHA=self.before)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_before_not_fetched_scans_everything(self):
        r, _ = ci(self.folder, "--changed", CI_COMMIT_BRANCH="main", CI_DEFAULT_BRANCH="main",
                  CI_COMMIT_BEFORE_SHA="1234567890abcdef" * 2 + "12345678")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("whole repository was scanned", r.stdout)

    def test_new_branch_zeros_keeps_last_commit(self):
        r, _ = ci(self.folder, "--changed", CI_COMMIT_BRANCH="main", CI_DEFAULT_BRANCH="main",
                  CI_COMMIT_BEFORE_SHA="0" * 40)
        self.assertIn("only changed files were scanned (1)", r.stdout)


class CutLogIsUrgent(unittest.TestCase):
    """a flood that cuts the sign-in log can hide a root sign-in: the note must go out at once, like the sign-in"""
    setUp = test_urgentmatch.Urgent.setUp
    send = test_urgentmatch.Urgent.send

    def test_email(self):
        self.assertIn("SENT", self.send(CUT + "\n"))
        self.assertIn("SENT", self.send("LOG-WATCH: Log: x | " + CUT[len("LOG-WATCH: "):] + "\n"))
        self.assertEqual(self.send("FILE-WATCH: added /tmp/" + CUT + "\n"), "")

    def test_chat_helpers(self):
        class Hits(http.server.BaseHTTPRequestHandler):
            got = []

            def do_POST(self):
                Hits.got.append(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Hits)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        d = tempfile.mkdtemp()
        env = dict(os.environ, HOME=d, VORWATCH_CLOUD_CONF=os.path.join(d, "cloud.conf"),
                   VORWATCH_CONFIG=os.path.join(d, "vorwatch.conf"), VORWATCH_DIR=os.path.join(d, "data"),
                   VORWATCH_RETRY_WAITS="", **OFFLINE)
        env.pop("VORWATCH_NOTIFY_LEVEL", None)
        subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-cloud"), "on", "slack"], env=env,
                       capture_output=True, timeout=60)
        env["VORWATCH_SLACK_WEBHOOK_URL"] = "http://127.0.0.1:%d/slack" % srv.server_port
        for helper in ("vorwatch-notify", "vorwatch-notify-chat"):
            subprocess.run([sys.executable, "-I", os.path.join(BIN, helper)], input=CUT + "\n", env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertTrue([b for b in Hits.got if "may have been missed" in b], Hits.got)

    def test_notify_more_matches_the_same(self):
        for name in ("vorwatch-notify", "vorwatch-notify-chat", "vorwatch-notify-more"):
            with open(os.path.join(BIN, name), encoding="utf-8") as f:
                self.assertIn("a sign-in before them may have been missed", f.read(), name)


if __name__ == "__main__":
    unittest.main()
