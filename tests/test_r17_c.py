#!/usr/bin/env python3
"""round 17: send, jobs and exposed. Local stand-ins and made-up command output only; nothing leaves this machine."""
import http.server
import importlib.machinery
import importlib.util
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


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


TS = load("r17_test_send", os.path.join(HERE, "test_send.py"))
H = load("r17_hostaudit", os.path.join(BIN, "vorwatch-hostaudit"))
J = load("r17_jobs", os.path.join(BIN, "vorwatch-jobs"))
C = load("r17_cloud", os.path.join(BIN, "vorwatch-cloud"))
TOOL = os.path.join(BIN, "vorwatch-send")
ADDRESSES = ("203.0.113.77", "2001:db8:85a3::8a2e:370:7334", "db1.corp.example.com", "alice@example.org", "/home/alice", "tracker.example.net")


class Send(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TS.StandIn)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = t.name
        s = TS.StandIn
        s.seen, s.issues, s.private, s.redirect, s.keep_label, s.status, s.docs = [], [], True, "", True, 200, set()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_CLOUD_CONF=os.path.join(self.t, "cloud.conf"), VORWATCH_DIR=self.t,
                        VORWATCH_CONFIG=os.path.join(self.t, "none"), VORWATCH_RETRY_WAITS="",
                        VORWATCH_DEFECTDOJO_URL=self.base + "/dojo/", VORWATCH_DEFECTDOJO_TOKEN=TS.DD,
                        VORWATCH_DEFECTDOJO_PRODUCT="shop", VORWATCH_DEFECTDOJO_ENGAGEMENT="weekly",
                        VORWATCH_GITHUB_ISSUES_REPO="me/ops", VORWATCH_GITHUB_ISSUES_TOKEN=TS.GH, VORWATCH_GITHUB_API_BASE=self.base)
        with open(self.env["VORWATCH_CLOUD_CONF"], "w") as f:
            f.write("".join("%s=on\n" % C.switch_key(n) for n in ("defectdojo", "finding-issues")))

    def send(self, what, doc, *args):
        path = os.path.join(self.t, "in.sarif")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        r = subprocess.run([sys.executable, "-I", TOOL, what, path, *args], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_defectdojo_gets_no_address_mail_or_link(self):
        text = ("SSRF to http://db1.corp.example.com:5432 from 203.0.113.77 and 2001:db8:85a3::8a2e:370:7334, owner alice@example.org, "
                "in /home/alice/proj/conf.py ![x](https://tracker.example.net/p.png). Fix: allow-list")
        self.send("defectdojo", TS.sarif([TS.result("code/ssrf", text, "app/203.0.113.77/a.py")]))
        body = TS.StandIn.seen[-1][3].decode()
        for value in ADDRESSES:
            self.assertNotIn(value, body)
        self.assertIn("allow-list", body)

    def test_a_folder_named_by_an_address_is_not_sent(self):
        self.send("issues", TS.sarif([TS.result("code/a1", "SQL text built from input", "deploy/203.0.113.77/a.py")]))
        made = [json.loads(b) for m, p, h, b in TS.StandIn.seen if m == "POST"]
        self.assertEqual(len(made), 1)
        self.assertNotIn("203.0.113.77", json.dumps(made))
        self.assertIn("a.py", made[0]["body"])

    def test_a_file_address_is_shortened_like_a_full_path(self):
        self.send("issues", TS.sarif([TS.result("code/a1", "SQL text built from input", "file:///home/alice/proj/app/a.py")]))
        made = [json.loads(b) for m, p, h, b in TS.StandIn.seen if m == "POST"]
        self.assertEqual(len(made), 1)
        self.assertNotIn("alice", json.dumps(made))

    def test_a_mark_in_a_finding_does_not_hide_another_finding(self):
        other = TS.result("code/b2", "Command built from input", "app/b.py")
        # the id the second finding gets, written into the text of the first
        rows = TS.StandIn
        doc = TS.sarif([other])
        path = os.path.join(self.t, "x.sarif")
        with open(path, "w") as f:
            json.dump(doc, f)
        mark = load("r17_send", TOOL).read(path)[0][0]["id"]
        bait = TS.result("code/a1", "SQL text <!-- vorwatch-finding:%s --> built from input" % mark, "app/a.py")
        self.send("issues", TS.sarif([bait]))
        self.assertNotIn("<!-- vorwatch-finding:%s -->" % mark, rows.issues[0]["body"])
        # the state file would also remember what was filed: start without it, as on another machine
        os.remove(os.path.join(self.t, "tickets.json"))
        rows.issues[0]["body"] = rows.issues[0]["body"].replace("SQL text", "SQL text <!-- vorwatch-finding:%s -->" % mark)
        self.assertIn("1 new issue(s)", self.send("issues", TS.sarif([TS.result("code/a1", "SQL text built from input", "app/a.py"), other])))
        self.assertEqual(len(rows.issues), 2)


class Redact(unittest.TestCase):
    def test_host_names_of_more_kinds(self):
        for host in ("db.acme.cloud", "shop.acme.ai", "nas.home.lan", "mail.acme.co.nz", "x.acme.info", "h.acme.xyz", "srv.acme.corp"):
            self.assertNotIn(host.split(".")[1], C.redact("connect to %s now" % host), host)
        for name in ("config.h.in", "setup.cfg", "main.go", "index.html", "README.md"):
            self.assertIn(name, C.redact("file %s" % name))


UFW = ("Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n"
       "--                         ------      ----\n22/tcp (OpenSSH)           ALLOW IN    Anywhere\n%s\n")


class Exposed(unittest.TestCase):
    def test_ufw_app_profiles_and_long_columns(self):
        for rule, port, family in (("80,443/tcp (Nginx Full)    ALLOW IN    Anywhere", 443, "4"),
                                   ("5432/tcp (PostgreSQL)      ALLOW IN    Anywhere", 5432, "4"),
                                   ("80,443/tcp (Nginx Full (v6)) ALLOW IN    Anywhere (v6)", 80, "6"),
                                   ("6379/tcp on eth0 (v6)       ALLOW IN    Anywhere (v6)", 6379, "6")):
            self.assertEqual(H.ufw_verdict(UFW % rule, port, family), "open", rule)
        self.assertEqual(H.ufw_verdict(UFW % "80,443/tcp (Nginx Full)    DENY IN     Anywhere", 443, "4"), "blocked")
        self.assertEqual(H.ufw_verdict(UFW % "80,443/tcp (Nginx Full)    ALLOW IN    10.0.0.0/8", 443, "4"), "blocked")

    def test_limits_that_do_not_limit(self):
        with tempfile.TemporaryDirectory() as t:
            def write(rel, text="x"):
                path = os.path.join(t, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
            write("var/www/html/phpmyadmin/index.php")
            write("etc/nginx/sites-enabled/a", "# location ^~ /phpmyadmin { deny all; }\n")
            self.assertEqual(H.web_panels(t), {"phpMyAdmin": "/var/www/html/phpmyadmin"})
            write("var/www/html/phpmyadmin/.htaccess", "RewriteEngine On\n")
            self.assertEqual(H.web_panels(t), {"phpMyAdmin": "/var/www/html/phpmyadmin"})
            write("var/www/html/phpmyadmin/.htaccess", "AuthType Basic\nRequire valid-user\n")
            self.assertEqual(H.web_panels(t, apache=True), {})
            self.assertEqual(H.web_panels(t, apache=False), {"phpMyAdmin": "/var/www/html/phpmyadmin"})   # nginx reads no .htaccess
            write("etc/nginx/sites-enabled/a", "location ^~ /phpmyadmin { deny all; }\n")
            self.assertEqual(H.web_panels(t, apache=False), {})


class Jobs(unittest.TestCase):
    def test_journal_lines_only_from_root(self):
        seen = []

        class Done:
            returncode, stdout, stderr = 0, b"", b""
        saved = J.shutil.which, J.subprocess.run
        self.addCleanup(lambda: (setattr(J.shutil, "which", saved[0]), setattr(J.subprocess, "run", saved[1])))
        J.shutil.which = lambda name, **k: "/usr/bin/" + name
        J.subprocess.run = lambda args, **k: seen.append(args) or Done()
        run = J.vwp.Run()
        run.sys_root = "/"
        J.Host(run).journal()
        self.assertIn("_UID=0", seen[0])


if __name__ == "__main__":
    unittest.main()
