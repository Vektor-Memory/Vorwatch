#!/usr/bin/env python3
"""vorwatch block: rules are printed, tried in log-only mode, put in and taken out again. With an nginx on this machine the
rules run in a private copy of it (own folder, own port, no root); otherwise a stand-in answers for it. No network."""
import configparser
import datetime
import http.client
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("vwb", os.path.join(ROOT, "bin", "vorwatch-block"))
vwb = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwb", _l))
_l.exec_module(vwb)
NGINX = shutil.which("nginx", path=vwb.NGINX_PATH)
ROUTE = "/shop/item/{any}"
OUTSIDE, ADMIN = "198.51.100.7", "203.0.113.9"

# (shape, value as sent)
ATTACKS = [("sql", v) for v in ("1%27%20or%20%271%27=%271", "1'+OR+1=1", "1%20%55nion/**/%53elect%202", "1%2527%20or%201%253d1", "x%27--", "1;drop%20table%20x", "sleep(5)", "1)+and+7=7")] + \
    [("traversal", v) for v in ("..%2f..%2fetc%2fpasswd", "%2e%2e%2fx", "..%252fx", "..%5cwin.ini", "a%00")] + \
    [("command", v) for v in ("x%3Bid", "x|cat+/etc/passwd", "$(whoami)", "x%26%26curl+http://a.b/", "`id`", "x%0Als")] + \
    [("script", v) for v in ("%3Cscript%3Ealert(1)", "<svg/onload=alert(1)>", "%22+onerror%3Dx", "javascript:alert(1)")] + \
    [("template", v) for v in ("%7B%7B7*7%7D%7D", "${7*7}")] + [("code", v) for v in ("phpinfo()", "%3C?php")] + \
    [("ssrf", v) for v in ("http://169.254.169.254/latest", "http%3A%2F%2F127.0.0.1", "gopher://x", "http://a@localhost/")] + \
    [("redirect", v) for v in ("//evil.example", "/%5Cevil.example")] + [("nosql", '{"$ne":1}')] + [("ldap", "*)(uid=*")] + [("xpath", "'+or+'1'='1")] + \
    [("object", v) for v in ("rO0ABXNy", "O:8:%22stdClass%22")] + [("xml", "%3C!DOCTYPE+a")]
ORDINARY = ["1", "O%27Brien", "d%27Orsay+or+Louvre", "tom+%26+jerry", "trade+union+and+select+committee", "1..5", "a;b", "cats;+dogs", "a+%3C+b", "50%25+off", "https://example.com/a?b", "/account/home",
            "sleep+(8+hours)", "order+by+phone", "{a}", "system+requirements", "me@example.com", "%E2%82%AC", "rock+%27n%27+roll", "price=5", "and+1+more", "report-2026.pdf", "the+script+for+a+video"]


def stamp(t=None):
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(t or time.time()))


def combined(target, method="GET", status=200, client=OUTSIDE):
    return '%s - - [%s] "%s %s HTTP/1.1" %d 12 "-" "curl"\n' % (client, stamp(), method, target.replace('"', "\\x22"), status)


class Rules(unittest.TestCase):
    def test_shapes(self):
        for shape, v in ATTACKS:
            self.assertTrue(vwb.Rule(ROUTE, [shape]).fits("/shop/item/1?q=" + v), (shape, v))
        every = vwb.Rule(ROUTE, list(vwb.SHAPES))
        for v in ORDINARY:
            for target in ("/shop/item/1?q=%s&b=2" % v, "/shop/item/" + v.replace("/", "%2F")):
                self.assertFalse(every.fits(target), target)

    def test_routes(self):
        r = vwb.Rule("/a/:id/x{number}", ["sql"], ["GET"])
        for target, want in (("/a/b/x12", 1), ("/A/b/x12/?q", 1), ("/%61/b/x1", 1), ("/z/../a//b/x1", 1), ("/a/b/xy", 0), ("/a/b/x1/c", 0), ("/a/x1", 0), ("/aa/b/x1", 0), ("/q/a/b/x1", 0)):
            self.assertEqual(r.reaches("GET", target), bool(want), target)
        self.assertTrue(r.reaches("HEAD", "/a/b/x1"))
        self.assertFalse(r.reaches("POST", "/a/b/x1"))
        self.assertTrue(vwb.Rule("/f/{rest}", ["sql"]).reaches("PUT", "/f/a/b"))
        self.assertFalse(vwb.Rule("/f/{rest}", ["sql"]).reaches("PUT", "/f/"))
        self.assertFalse(vwb.Rule("/", ["sql"]).reaches("GET", "/x"))

    def test_nothing_from_outside_gets_into_a_rule(self):
        for bad in ('/a" 1; } server { ', "/a\nb", "/a'b", "/a;b", "/a#b", "/a$b", "/a{b", "/a\\b", "/a(b)", "/a b", "/é", "/a%27", "/../x", "/a//b", "a", "", "/{any}", "/{rest?}", "/" + "a" * 400, None, "/{any}{any}x", "/<HOST>"):
            with self.assertRaises(vwb.Stop, msg=bad):
                vwb.Rule(bad, ["sql"])
        for kw in ({"methods": ["GET\n"]}, {"expires": "2026-01-01\n;"}, {"mode": "x"}, {"days": 99}, {"days": "7"}, {"since": "1"}):
            with self.assertRaises(vwb.Stop, msg=kw):
                vwb.Rule("/a", ["sql"], **kw)
        with self.assertRaises(vwb.Stop):
            vwb.Rule("/a", ["sql", "x;"])
        self.assertEqual(vwb.Rule("/a", ["sql"], allow=["1.2.3.4; } x", "0.0.0.0/0", "::/0", "::ffff:1.2.3.4", "1.2.3.4"]).allow, ["1.2.3.4/32"])
        # the characters that could end a value are only ever written as codes
        for shape in vwb.SHAPES:
            for p in vwb.SHAPES[shape]:
                self.assertNotRegex(p, "[\"'\n\t]", shape)
                self.assertLess(len(p), vwb.MAX_PIECE)

    def test_fail2ban_and_cloudflare_text(self):
        for shape, v in ATTACKS:
            filt, jail = vwb.Rule(ROUTE, [shape], ["GET"], [ADMIN]).fail2ban()
            ini = configparser.ConfigParser()
            ini.read_string(filt)
            rules = [re.compile(x.replace("<HOST>", r"(?P<host>\S+)")) for x in ini.get("Definition", "failregex").split("\n")]
            self.assertNotRegex(filt.replace("<HOST>", "").replace("(?<!", ""), "[<>]")
            line = combined("/shop/item/1?q=" + v).strip()
            cut = re.sub(r"\[[^\]]*\]", "[]", line, count=1)                    # fail2ban takes the date out first
            self.assertTrue(any(x.search(cut) for x in rules), (shape, v))
            self.assertFalse(any(x.search(cut.replace("/shop/item", "/shop/items")) for x in rules))
            ini = configparser.ConfigParser()
            ini.read_string(jail)
            self.assertEqual(ini["vorwatch-" + vwb.Rule(ROUTE, [shape], ["GET"]).id]["action"], "")
            self.assertIn(ADMIN + "/32", jail)
        for shape in vwb.SHAPES:
            text = vwb.Rule(ROUTE, [shape], ["GET"], [ADMIN]).cloudflare()
            self.assertIn('http.request.uri.path wildcard "/shop/item/*" and not http.request.uri.path wildcard "/*/*/*/*"', text)
            self.assertIn("not ip.src in {%s/32}" % ADMIN, text)
            bare = re.sub(r'"(?:[^"\\]|\\["\\])*"', "", text)                   # every quote is closed
            self.assertNotIn('"', bare)
            self.assertEqual(bare.count("("), bare.count(")"))

    def test_long_requests_do_not_stall(self):
        every = vwb.Rule(ROUTE, list(vwb.SHAPES))
        for part in ("'or ", "%27+", "union(", "/**/", "{{", "<%", "%3C", "=//", "$(", ";wget+", "..", "=" * 4, "'+or+" + "a" * 40):
            start = time.time()
            every.fits("/shop/item/1?q=" + part * (8000 // len(part)))
            self.assertLess(time.time() - start, 2, part)


@unittest.skipIf(os.name == "nt", "nginx, file owners and locks are tested on Linux")
class InPlace(unittest.TestCase):
    real = False

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.rules, self.log = self.d + "/rules", self.d + "/access.log"
        open(self.log, "w").close()
        self.calls = self.d + "/calls"
        self.include = True
        self.stand_in()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "SSH_"))}
        self.env.update(VORWATCH_BLOCK="true", VORWATCH_BLOCK_DIR=self.rules, VORWATCH_NGINX=self.program, VORWATCH_BLOCK_WATCH_HOURS="0", VORWATCH_HIT_LOGS=self.log, VORWATCH_DIR=self.d, HOME=self.d)

    def stand_in(self, broken="", include=True):
        """answers -t, -T and -s reload. broken: a word that makes -t fail when it is in a rule file; "always" always does"""
        self.program = self.d + "/nginx"
        with open(self.program, "w") as f:
            f.write("#!/bin/sh\necho \"$*\" >> %s\ncase \"$1\" in\n-t|-T) if [ '%s' = always ] || { [ -n '%s' ] && grep -qs '%s' %s/*.conf; }; then echo 'nginx: [emerg] planted'; exit 1; fi ;;\nesac\n"
                    "[ \"$1\" = -T ] && for f in %s/*.conf; do echo \"# configuration file $f:\"; done\nexit 0\n" % (self.calls, broken, broken, broken, self.rules, self.rules if include else "/nowhere"))
        os.chmod(self.program, 0o755)

    def vw(self, *args, code=0):
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-block")] + list(args), env=self.env, capture_output=True, text=True, timeout=60)
        self.out = r.stdout + r.stderr
        self.assertEqual(r.returncode, code, self.out)
        return self.out

    def files(self):
        return sorted(x for x in os.listdir(self.rules) if x.endswith(".conf")) if os.path.isdir(self.rules) else []

    def apply(self, shape="sql", *more):
        self.vw("apply", "--route", ROUTE, "--shape", shape, "--yes", *more)
        return re.search(r"^(b[0-9a-f]{8}): log-only", self.out, re.M).group(1)

    def called(self):
        try:
            with open(self.calls) as f:
                return f.read().split("\n")[:-1]
        except FileNotFoundError:
            return []

    def test_off_and_only_printed_without_a_yes(self):
        self.assertIn("Nothing was changed", self.vw("--route", ROUTE, "--shape", "sql"))
        self.assertIn("Nothing was done", self.vw("apply", "--route", ROUTE, "--shape", "sql"))
        self.env["VORWATCH_BLOCK"] = ""
        self.assertIn("off by default", self.vw("apply", "--route", ROUTE, "--shape", "sql", "--yes", code=2))
        self.assertIn("off by default", self.vw("enforce", "b00000000", "--yes", code=2))
        self.assertFalse(os.path.exists(self.rules))
        self.assertEqual(self.called(), [])

    def test_log_only_first_then_enforce_then_undo(self):
        i = self.apply()
        self.assertEqual((self.files(), self.called()), ([], []))
        with open(self.log, "a") as f:
            f.write(combined("/shop/item/1") + combined("/shop/item/1'+or+1=1") + combined("/shop/items/1'+or+1=1") + combined("/shop/item/1'+or+1=1", status=500, client="127.0.0.1"))
        out = self.vw("list")
        self.assertIn("3 request(s) to the route", out)
        self.assertIn("1 would be blocked, from 1 address(es). 1 of those got a normal answer", out)
        self.assertIn("1 more came from trusted addresses", out)
        self.assertNotIn(OUTSIDE, out)
        self.env["VORWATCH_BLOCK_WATCH_HOURS"] = "24"
        self.assertIn("has not been in log-only mode for 24 hours", self.vw("enforce", i, "--allow", ADMIN, "--yes", code=2))
        self.env["VORWATCH_BLOCK_WATCH_HOURS"] = "0"
        self.assertIn("your own address could not be told", self.vw("enforce", i, "--yes", code=2)) if not vwb.admin_addresses() else None
        self.assertIn("Nothing was done", self.vw("enforce", i, "--allow", ADMIN))
        self.assertEqual((self.files(), self.called()), ([], []))
        self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", ADMIN, "--yes"))
        self.assertEqual(self.files(), ["http-%s.conf" % i, "server-%s.conf" % i])
        self.assertEqual(self.called(), ["-t", "-t", "-T", "-s reload"])
        with open(self.rules + "/http-%s.conf" % i) as f:
            text = f.read()
        self.assertIn("    %s/32 1;" % ADMIN, text)
        self.assertIn("    127.0.0.0/8 1;", text)
        self.assertIn("BLOCKING until", self.vw("list"))
        self.vw("undo", i)
        self.assertEqual((self.files(), self.vw("list").strip()), ([], "no rules"))
        self.assertEqual(self.called()[-2:], ["-t", "-s reload"])

    def test_the_signed_in_address_is_let_through(self):
        i = self.apply()
        self.env["SSH_CONNECTION"] = "192.0.2.44 5555 10.0.0.1 22"
        self.vw("enforce", i, "--yes")
        with open(self.rules + "/http-%s.conf" % i) as f:
            self.assertIn("    192.0.2.44/32 1;", f.read())

    def test_a_refused_rule_leaves_nothing_behind(self):
        i = self.apply()
        for how, words in ((dict(broken="geo"), "did not accept the rule"), (dict(broken="always"), "does not pass nginx -t as it is"), (dict(include=False), "include %s/server-*.conf" % self.rules)):
            self.stand_in(**how)
            self.assertIn(words, self.vw("enforce", i, "--allow", "none", "--yes", code=2))
            self.assertEqual(self.files(), [])
            self.assertNotIn("-s reload", self.called())
            self.assertIn("log-only", self.vw("list"))

    def test_undo_when_nginx_cannot_reload(self):
        i = self.apply()
        self.vw("enforce", i, "--allow", "none", "--yes")
        self.stand_in(broken="always")
        self.assertIn("may still block", self.vw("undo", i, code=2))
        self.assertEqual(self.files(), [])
        self.assertIn("not reloaded yet", self.vw("list"))
        self.stand_in()
        self.vw("undo", i)
        self.assertEqual(self.vw("list").strip(), "no rules")

    def test_a_changed_state_file_cannot_write_a_rule(self):
        i = self.apply()
        with open(self.rules + "/state.json") as f:
            state = json.load(f)
        for key, value in (("route", "/a; } server {"), ("shapes", ["x"]), ("expires", "2026-01-01;"), ("methods", ["GET;"]), ("allow", 5)):
            bad = json.loads(json.dumps(state))
            bad["rules"][0][key] = value
            with open(self.rules + "/state.json", "w") as f:
                json.dump(bad, f)
            self.vw("enforce", i, "--allow", "none", "--yes", code=2)
            self.assertEqual(self.files(), [], key)
        with open(self.rules + "/http-b12345678.conf", "w") as f:
            f.write("x")
        self.vw("undo", "all")
        self.assertEqual(self.files(), [])
        os.chmod(self.rules, 0o777)
        self.assertIn("only root", self.vw("apply", "--route", ROUTE, "--shape", "sql", "--yes", code=2))

    def test_from_a_finding(self):
        os.makedirs(self.d + "/app")
        for name, text in (("package.json", "{}"), ("app.js", "const app = require('express')();\napp.get('/files/:name', (req, res) => {\n  res.sendFile('/srv/' + req.params.name);\n});\n"
                                                    "app.get('/x;y/:n', (req, res) => {\n  res.sendFile(req.params.n);\n});\n")):
            with open(self.d + "/app/" + name, "w") as f:
                f.write(text)
        with open(self.d + "/app-raw.txt", "w") as f:
            f.write("".join("FIND\tcode\tHIGH\t%s/app/app.js:%d\trequest input chooses a file path\tw\tf\n" % (self.d, n) for n in (3, 6)))
        self.assertIn("vorwatch block --route '/files/{any}' --shape traversal --method GET", self.vw("--finding", self.d + "/app/app.js:3"))
        self.assertNotIn(";", self.vw("--finding", self.d + "/app/app.js:6", code=2))
        env = dict(self.env, VORWATCH_CONFIG=self.d + "/none")
        r = subprocess.run(["bash", os.path.join(ROOT, "bin", "vorwatch"), "block", "--finding", self.d + "/app/app.js:3"], env=env, capture_output=True, text=True, timeout=60)
        self.assertIn("--route '/files/{any}'", r.stdout, r.stderr)

    @unittest.skipUnless(NGINX, "no nginx on this machine")
    def test_in_a_private_nginx(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with open(self.d + "/nginx.conf", "w") as f:
            f.write("worker_processes 1;\nerror_log %(d)s/error.log;\npid %(d)s/pid;\nevents { worker_connections 64; }\nhttp {\n  access_log %(d)s/access.log;\n%(tmp)s"
                    "  include %(d)s/rules/http-*.conf;\n  set_real_ip_from 127.0.0.1;\n  real_ip_header X-Test;\n"
                    "  server {\n    listen 127.0.0.1:%(p)d;\n    include %(d)s/rules/server-*.conf;\n    location / { return 200 ok; }\n  }\n}\n" % {
                        "d": self.d, "p": port, "tmp": "".join("  %s_temp_path %s/t;\n" % (x, self.d) for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))})
        with open(self.program, "w") as f:
            f.write("#!/bin/sh\nexec %s -p %s/ -e %s/error.log -c %s/nginx.conf \"$@\"\n" % (NGINX, self.d, self.d, self.d))
        r = subprocess.run([self.program], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.addCleanup(subprocess.run, [self.program, "-s", "stop"], capture_output=True, timeout=30)

        def ask(target, client=OUTSIDE, method="GET"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.putrequest(method, target, skip_accept_encoding=True)
            c.putheader("X-Test", client)
            c.endheaders()
            code = c.getresponse().status
            c.close()
            return code

        def settle(want, target, **kw):         # a reload takes a moment
            good = 0                            # the old worker may still answer a few
            for _ in range(200):
                good = good + 1 if ask(target, **kw) == want else 0
                if good == 10:
                    return
                time.sleep(0.05)
            self.fail("%s did not become %d" % (target, want))
        bad = "/shop/item/1?q=1'+or+1=1"
        self.vw("apply", "--route", ROUTE, "--shape", ",".join(vwb.SHAPES), "--method", "GET", "--yes")
        i = re.search(r"^(b[0-9a-f]{8}):", self.out).group(1)
        self.assertEqual(ask(bad), 200)
        self.assertIn("1 would be blocked", self.vw("list"))
        self.vw("enforce", i, "--allow", ADMIN, "--yes")
        settle(403, bad)
        rule = vwb.Rule(ROUTE, list(vwb.SHAPES), ["GET"])
        targets = ["/shop/item/1?q=" + v for _, v in ATTACKS + [("", v) for v in ORDINARY]] + ["/shop/item/" + v.replace("/", "%2F") for v in ORDINARY] + [
            "/shop//item/1?q=1'+or+1=1", "/a/../shop/%69tem/1?q=1'+or+1=1", "/shop/items/1?q=1'+or+1=1", "/shop/item/1/2?q=1'+or+1=1", "/?q=1'+or+1=1"]
        for target in targets:
            self.assertEqual(ask(target) == 403, rule.reaches("GET", target) and rule.fits(target), target)
        for _, v in ATTACKS:
            self.assertEqual(ask("/shop/item/1?q=" + v), 403, v)
        for v in ORDINARY:
            self.assertEqual(ask("/shop/item/1?q=" + v), 200, v)
        self.assertEqual(ask(bad, client=ADMIN), 200)
        self.assertEqual(ask(bad, client="127.0.0.1"), 200)
        self.assertEqual(ask(bad, method="POST"), 200)
        self.vw("undo", i)
        settle(200, bad)
        # a rule whose last day has passed blocks nothing, also when nobody takes it out
        for last, want in ((datetime.date.today() - datetime.timedelta(3), 200), (datetime.date.today() + datetime.timedelta(1), 403)):
            http_text, server = vwb.Rule(ROUTE, ["sql"], expires=last.isoformat()).nginx()
            with open(self.rules + "/http-t.conf", "w") as f:
                f.write(http_text)
            with open(self.rules + "/server-t.conf", "w") as f:
                f.write(server)
            subprocess.run([self.program, "-s", "reload"], check=True, capture_output=True, timeout=30)
            time.sleep(0.5)
            settle(want, bad)


if __name__ == "__main__":
    unittest.main()
