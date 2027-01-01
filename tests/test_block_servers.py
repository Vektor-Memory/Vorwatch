#!/usr/bin/env python3
"""vorwatch block apply/enforce/undo for Apache httpd 2.4 and Caddy 2. STAND-INS answer for both programs: they check the
commands run and what happens when one fails, not that a real server accepts or obeys the rule. No network."""
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("vwb", os.path.join(ROOT, "bin", "vorwatch-block"))
vwb = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwb", _l))
_l.exec_module(vwb)
ROUTE = "/shop/item/{any}"

# mode (a file next to the stand-in): test = refuses a rule, broken = refuses everything, unread = does not include
# the files, reload = cannot reload, first = a Caddy site that answers before the rule
STAND_IN = """#!%(python)s
import glob, json, os, re, sys
d, rules = %(d)r, %(d)r + "/rules"
args = sys.argv[1:]
mode = open(d + "/mode").read() if os.path.exists(d + "/mode") else ""
open(d + "/calls", "a").write(os.path.basename(sys.argv[0]) + " " + " ".join(a for a in args if not a.startswith("/")) + "\\n")
files = sorted(glob.glob(rules + "/*.conf"))
if mode == "broken" or mode == "test" and files and (args == ["-t"] or args[0] == "validate"):
    print("Syntax error: planted"); sys.exit(1)
if "DUMP_RUN_CFG" in args:
    print('PidFile: "%%s/pid"' %% d)
elif "DUMP_INCLUDES" in args:
    print("Included configuration files:\\n  (*) /etc/apache2/apache2.conf")
    for f in files if mode != "unread" else []:
        print("    (12) " + f)
elif args[0] == "adapt":
    routes = [{"handle": [{"handler": "vars", "vorwatch_rule": re.search("vorwatch_rule (b\\\\w+)", open(f).read()).group(1)},
                          {"handler": "static_response", "status_code": 403}]} for f in files if mode != "unread" and "/caddy-" in f]
    site = [{"handler": "subroute", "routes": [{"handle": [{"handler": "reverse_proxy"}]}]}] if mode == "first" else []
    site += [{"handler": "subroute", "routes": routes + [{"handle": [{"handler": "file_server"}]}]}]
    other = {"match": [{"host": ["other.test"]}], "handle": [{"handler": "file_server"}]}
    mine = {"match": [{"host": ["shop.test"]}], "handle": site}
    print("WARN a line before the JSON")
    print(json.dumps({"apps": {"http": {"servers": {"srv0": {"routes": [other, mine]}}}}}, separators=(",", ":")))
elif mode == "reload" and (args[0] == "reload" or "graceful" in args):
    print("Error: planted"); sys.exit(1)
"""


class Text(unittest.TestCase):
    def test_the_blocking_text_holds_the_same_conditions_as_the_printed_one(self):
        for place in ("address", "user-agent"):
            r = vwb.Rule(ROUTE, list(vwb.SHAPES), ["GET"], ["203.0.113.9"], "2027-03-04", place=place, server="apache")
            printed, deny = r.apache(), r.apache(deny=True)
            conds = lambda t: [x for x in t.splitlines() if x.startswith("RewriteCond")]
            self.assertEqual(conds(printed), conds(deny))
            self.assertIn("RewriteCond %{TIME} <20270305000000", deny)
            self.assertIn("RewriteRule ^ - [F,E=VORWATCH_%s:1]" % r.id, deny)
            self.assertNotIn("CustomLog", deny)
            printed, deny = r.caddy(), r.caddy(deny=True)
            self.assertIn("respond @vorwatch_%s_s 403" % r.id, deny)
            self.assertNotIn("# respond", deny)
            self.assertNotIn("log_append", deny)
            self.assertIn("int({time.now.unix}) < %d && (" % r._ends()[1], deny)
            self.assertIn("not remote_ip 203.0.113.9/32", deny)
            matched = lambda t: re.findall(r"matches\(r'[^']*'\)", t)
            self.assertEqual(matched(printed), matched(deny))

    def test_the_server_is_part_of_the_rule(self):
        ids = {vwb.Rule(ROUTE, ["sql"], server=s).id for s in vwb.SERVERS}
        self.assertEqual(len(ids), 3)
        with self.assertRaises(vwb.Stop):
            vwb.Rule(ROUTE, ["sql"], server="iis")


@unittest.skipIf(os.name == "nt", "file owners and locks are tested on Linux")
class InPlace(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.rules, self.log = self.d + "/rules", self.d + "/access.log"
        open(self.log, "w").close()
        for name in ("apache2ctl", "caddy", "nginx"):
            with open(self.d + "/" + name, "w") as f:
                f.write(STAND_IN % {"python": sys.executable, "d": self.d})
            os.chmod(self.d + "/" + name, 0o755)
        with open(self.d + "/pid", "w") as f:
            f.write(str(os.getpid()))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "SSH_"))}
        self.env.update(VORWATCH_BLOCK="true", VORWATCH_BLOCK_DIR=self.rules, VORWATCH_APACHECTL=self.d + "/apache2ctl", VORWATCH_CADDY=self.d + "/caddy",
                        VORWATCH_NGINX=self.d + "/nginx", VORWATCH_BLOCK_WATCH_HOURS="0", VORWATCH_HIT_LOGS=self.log, VORWATCH_DIR=self.d, HOME=self.d)

    def vw(self, *args, code=0):
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-block")] + list(args), env=self.env, capture_output=True, text=True, timeout=60)
        self.out = r.stdout + r.stderr
        self.assertEqual(r.returncode, code, self.out)
        return self.out

    def mode(self, text):
        with open(self.d + "/mode", "w") as f:
            f.write(text)

    def files(self):
        return sorted(x for x in os.listdir(self.rules) if x.endswith(".conf")) if os.path.isdir(self.rules) else []

    def calls(self):
        try:
            with open(self.d + "/calls") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def apply(self, server):
        self.vw("apply", "--route", ROUTE, "--shape", "sql", "--for", server, "--yes")
        return re.search(r"^(b[0-9a-f]{8}): log-only", self.out, re.M).group(1)

    def test_off_by_default_and_nothing_without_a_yes(self):
        for server in ("apache", "caddy"):
            self.assertIn("Nothing was done", self.vw("apply", "--route", ROUTE, "--shape", "sql", "--for", server))
        self.assertIn("apply and enforce work with", self.vw("apply", "--route", ROUTE, "--shape", "sql", "--for", "cloudflare", "--yes", code=2))
        self.env["VORWATCH_BLOCK"] = ""
        self.assertIn("off by default", self.vw("apply", "--route", ROUTE, "--shape", "sql", "--for", "apache", "--yes", code=2))
        self.assertEqual((self.files(), self.calls()), ([], ""))

    def test_log_only_enforce_undo(self):
        for server, reload in (("apache", "apache2ctl -k graceful"), ("caddy", "caddy reload")):
            i = self.apply(server)
            self.assertEqual((self.files(), self.calls()), ([], ""))
            with open(self.log, "w") as f:      # only this request: one from the round before can fall in the same second
                f.write('198.51.100.7 - - [%s] "GET /shop/item/1\'+or+1=1 HTTP/1.1" 200 1 "-" "x"\n' % __import__("time").strftime("%d/%b/%Y:%H:%M:%S +0000", __import__("time").gmtime()))
            self.assertIn("1 would be blocked", self.vw("list"))
            self.assertIn("Nothing was done", self.vw("enforce", i, "--allow", "none"))
            self.assertEqual((self.files(), self.calls()), ([], ""))
            self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", "none", "--yes"))
            self.assertEqual(self.files(), ["%s-%s.conf" % (server, i)])
            self.assertIn(reload, self.calls())
            self.assertIn("BLOCKING until", self.vw("list"))
            os.unlink(self.d + "/calls")
            self.vw("undo", i)
            self.assertIn(reload, self.calls())
            self.assertEqual((self.files(), self.vw("list").strip()), ([], "no rules"))
            os.unlink(self.d + "/calls")

    def test_a_failure_takes_the_rule_out_again(self):
        for server in ("apache", "caddy"):
            i = self.apply(server)
            cases = [("test", "did not accept the rule"), ("broken", "as it is"), ("unread", "does not read the rule file"), ("reload", "could not be reloaded")]
            cases += [("first", "would answer before the rule")] if server == "caddy" else []
            for how, words in cases:
                self.mode(how)
                self.assertIn(words, self.vw("enforce", i, "--allow", "none", "--yes", code=2), (server, how))
                self.assertEqual(self.files(), [], (server, how))
                self.assertIn("log-only", self.vw("list"))
            self.mode("")
            self.vw("undo", i)

    def test_a_stopped_apache_is_not_started(self):
        i = self.apply("apache")
        os.unlink(self.d + "/pid")
        self.assertIn("not seen running", self.vw("enforce", i, "--allow", "none", "--yes", code=2))
        self.assertEqual(self.files(), [])
        self.assertNotIn("graceful", self.calls())

    def test_undo_when_the_server_cannot_reload(self):
        ids = []
        for server in ("apache", "caddy"):
            ids.append(self.apply(server))
            self.vw("enforce", ids[-1], "--allow", "none", "--yes")
        self.mode("reload")
        self.assertIn("may still block", self.vw("undo", "all", code=2))
        self.assertEqual(self.files(), [])
        self.assertEqual(self.vw("list").count("was not reloaded yet"), 2)
        self.mode("")
        self.vw("undo", "all")
        self.assertEqual(self.vw("list").strip(), "no rules")


if __name__ == "__main__":
    unittest.main()
