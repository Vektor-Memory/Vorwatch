#!/usr/bin/env python3
"""Round 10 new-user walkthrough: root sign-ins and nginx floods reach chat channels, notify --test covers every
channel, a developer can run vorwatch ci as themselves on an installed server, an empty baseline shows no blank change,
and install.sh names missing tools before it asks anything."""
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
OFFLINE = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
           "HTTPS_PROXY": "http://127.0.0.1:9", "no_proxy": "localhost,127.0.0.1", "NO_PROXY": "localhost,127.0.0.1"}


class Hits(http.server.BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Hits.got.append((self.path, body.decode("utf-8", "replace")))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class NewUser(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = dict(os.environ, HOME=self.d, VORWATCH_DIR=os.path.join(self.d, "data"),
                        VORWATCH_CLOUD_CONF=os.path.join(self.d, "cloud.conf"),
                        VORWATCH_CONFIG=os.path.join(self.d, "vorwatch.conf"), VORWATCH_RETRY_WAITS="", **OFFLINE)
        self.env.pop("VORWATCH_NOTIFY_LEVEL", None)

    def py(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-I"] + list(args), input=stdin, capture_output=True, text=True,
                              timeout=60, env=self.env)

    def test_urgent_kinds_reach_chat(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), Hits)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = "http://127.0.0.1:%d" % srv.server_port
        for s in ("slack", "discord"):
            self.py(os.path.join(BIN, "vorwatch-cloud"), "on", s)
        self.env.update(VORWATCH_SLACK_WEBHOOK_URL=base + "/slack", VORWATCH_DISCORD_WEBHOOK_URL=base + "/discord")
        alerts = "\n".join([
            "NEW-ROOT-SIGNIN: root signed in by key from 192.0.2.7 at 2026-12-26 03:00 (first time seen)",
            "High request volume from 192.0.2.8: 900 requests in recent nginx log window (threshold 300)",
            "Path-scanning pattern from 192.0.2.9: 80 distinct 404s in recent nginx log window (threshold 30)",
            # the words inside text an attacker chose, not at the start: not urgent
            "LOG-RULE: user name was NEW-ROOT-SIGNIN: and High request volume from x",
        ]) + "\n"
        Hits.got = []
        for helper in ("vorwatch-notify", "vorwatch-notify-chat"):
            r = self.py(os.path.join(BIN, helper), stdin=alerts)
            self.assertEqual(r.returncode, 0, r.stderr)
        for path in ("/slack", "/discord"):
            body = " ".join(b for p, b in Hits.got if p == path)
            for words in ("NEW-ROOT-SIGNIN: root signed in", "High request volume from ", "Path-scanning pattern from "):
                self.assertIn(words, body, path)
            self.assertNotIn("LOG-RULE", body, path)

    def test_notify_more_matches_the_same(self):
        r = subprocess.run(["grep", "-h", "^URGENT = \\|^                    r\"|^NEW-ROOT",
                            os.path.join(BIN, "vorwatch-notify"), os.path.join(BIN, "vorwatch-notify-chat"),
                            os.path.join(BIN, "vorwatch-notify-more")], capture_output=True, text=True)
        self.assertEqual(r.stdout.count("^NEW-ROOT-SIGNIN:"), 3, r.stdout)

    def test_notify_test_covers_every_channel(self):
        r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "notify", "--test"], capture_output=True, text=True,
                           timeout=120, env=self.env)
        out = r.stdout + r.stderr
        for name in ("slack", "telegram", "discord", "teams", "ntfy", "pagerduty", "google-chat", "jira", "gotify",
                     "mattermost", "matrix", "zulip", "healthchecks", "uptime-kuma"):
            self.assertIn(name + ":", out)

    def test_empty_baseline_shows_no_blank_change(self):
        crit = os.path.join(self.d, "crontab")
        with open(crit, "w") as f:
            f.write("# made after the baseline\n")
        base = os.path.join(self.d, "baseline.txt")
        with open(base, "w") as f:
            f.write("## listening_ports\n0.0.0.0:22\n## file_hashes\n")
        run = r'''
for f in hash_critical_files check_file_integrity; do eval "$(sed -n "/^$f() {/,/^}/p" "$1")"; done
alert() { echo "$1"; }; _alert_once() { [ -n "$2" ] && echo "$3"; }; _helper_bin() { :; }; sudo() { "$@"; }
BASELINE="$2"; CRITICAL_FILES="$3"
check_file_integrity
'''
        r = subprocess.run(["bash", "-c", run, "t", os.path.join(BIN, "vorwatch"), base, crit], capture_output=True,
                           text=True, timeout=60)
        self.assertIn("> " + crit, r.stdout)
        self.assertNotIn("<   |", r.stdout)
        self.assertNotIn(": <", r.stdout.replace("baseline: <", "X"))

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("setpriv"),
                         "needs root and setpriv to act as a second user")
    def test_ci_as_developer_on_installed_server(self):
        conf = os.path.join(self.d, "vorwatch.conf")
        with open(conf, "w") as f:
            f.write('VORWATCH_DIR="/nonexistent-root-data"\n')
        os.chmod(conf, 0o600)
        os.chmod(self.d, 0o755)
        repo = os.path.join(self.d, "repo")
        os.mkdir(repo)
        with open(os.path.join(repo, "app.py"), "w") as f:
            f.write("print('hello')\n")
        home = os.path.join(self.d, "devhome")
        os.mkdir(home)
        for p in (repo, home):
            os.chown(p, 65534, 65534)
        env = dict(self.env, HOME=home)
        env.pop("VORWATCH_DIR")

        def as_dev(*args):
            return subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "bash",
                                   os.path.join(BIN, "vorwatch")] + list(args), cwd=repo, capture_output=True,
                                  text=True, timeout=300, env=env)
        r = as_dev("ci")
        self.assertIn("built-in settings", r.stderr)
        self.assertNotIn("nothing was done", r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(repo, "vorwatch-reports")), r.stdout + r.stderr)
        self.assertEqual(os.stat(os.path.join(repo, "vorwatch-reports")).st_uid, 65534)
        r = as_dev("report")
        self.assertEqual(r.returncode, 2)
        self.assertIn("Run it with sudo", r.stderr)

    def test_install_names_missing_tools_first(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        first_question = text.index("read -rp")
        for tool in ("command -v ss ", "command -v crontab ", "command -v python3 "):
            self.assertLess(text.index(tool), first_question, tool)
            self.assertEqual(text.count(tool), 1, tool)


if __name__ == "__main__":
    unittest.main()
