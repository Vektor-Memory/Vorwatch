#!/usr/bin/env python3
"""round 17 (part a): misses and false alarms around the round 15 and 16 changes, each with its safe twin. Synthetic, offline."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def gate(name, text):
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.mkdir(src)
        with open(os.path.join(src, name), "w") as f:
            f.write(text)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env["HOME"] = d
        return subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH", "--out", os.path.join(d, "o")],
                              env=env, capture_output=True, text=True, timeout=300).returncode


PY = "import os, subprocess, jinja2\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/p')\ndef p():\n    "
PHP = "<?php\n"
J = ("import org.springframework.web.bind.annotation.*;\nimport java.util.*;\n@RestController\npublic class A {\n@GetMapping(\"/a\")\n"
     "public String a(@RequestParam String q) throws Exception {\n%s\nreturn \"\";\n}\n}\n")


class Gate(unittest.TestCase):
    def fails(self, name, text):
        self.assertEqual(gate(name, text), 1, text)

    def passes(self, name, text):
        self.assertEqual(gate(name, text), 0, text)

    def test_module_imported_under_another_name(self):
        self.fails("a.py", PY + "import os as o\n    o.system(request.args['c'])\n")
        self.fails("a.py", PY + "import subprocess as sp\n    sp.run(request.args['c'], shell=True)\n")
        self.fails("a.py", PY + "import os as o\n    r = o.system\n    r(request.args['c'])\n")
        self.fails("a.py", PY + "import jinja2 as j\n    return j.Template(request.args['t']).render()\n")
        self.passes("a.py", PY + "import os as o\n    o.system('uptime')\n")
        self.passes("a.py", PY + "import subprocess as sp\n    sp.run(['ping', request.args['c']])\n")

    def test_shell_given_by_dict_call(self):
        self.fails("a.py", PY + "o = dict(shell=True)\n    subprocess.run(request.args['c'], **o)\n")
        self.fails("a.py", PY + "subprocess.run(request.args['c'], **{**{'shell': True}})\n")
        self.passes("a.py", PY + "o = dict(shell=False)\n    subprocess.run(['ping', request.args['c']], **o)\n")

    def test_from_string_of_another_class(self):
        self.passes("a.py", PY.replace("app = ", "from semver import Version\napp = ") + "return str(Version.from_string(request.args['v']))\n")
        self.passes("a.py", PY.replace("app = ", "class Color:\n    @classmethod\n    def from_string(cls, s):\n        return cls()\napp = ")
                    + "return str(Color.from_string(request.args['v']))\n")
        self.fails("a.py", PY + "env = jinja2.Environment()\n    return env.from_string(request.args['t']).render()\n")

    def test_spel_parser_under_any_name(self):
        self.fails("A.java", J % 'org.springframework.expression.spel.standard.SpelExpressionParser p = '
                   'new org.springframework.expression.spel.standard.SpelExpressionParser(); p.parseExpression(q).getValue();')
        self.fails("A.java", J % 'ExpressionParser ep = new SpelExpressionParser();\nep.parseExpression(q).getValue();')
        self.fails("A.java", J % 'new SpelExpressionParser().parseRaw(q).getValue();')
        self.passes("A.java", J % 'ExpressionParser ep = new SpelExpressionParser();\nep.parseExpression("1+1").getValue();')
        self.passes("A.java", J % 'MyParser mp = new MyParser(); mp.parseExpression(q);')

    def test_cat_of_a_path_from_outside(self):
        self.fails("A.java", J % 'new ProcessBuilder("cat", q).start();')
        self.fails("A.java", J % 'Runtime.getRuntime().exec(new String[]{"cat", "/srv/files/" + q});')
        self.passes("A.java", J % 'new ProcessBuilder("ping", q).start();')
        self.passes("A.java", J % 'new ProcessBuilder("cat", "/srv/a.txt").start();')

    def test_loop_on_one_line_after_another_head(self):
        self.fails("a.php", PHP + 'if (1) foreach ($_GET as $v) system($v);\n')
        self.fails("a.php", PHP + 'for ($i=0;$i<1;$i++) foreach ($_GET as $v) system($v);\n')
        self.fails("a.php", PHP + 'foreach($_GET as $v): mysqli_query($db, "select $v"); endforeach;\n')
        self.passes("a.php", PHP + 'if (1) foreach (["a", "b"] as $v) system("ls $v");\n')
        self.passes("a.php", PHP + 'foreach(["a", "b"] as $v): mysqli_query($db, "select $v"); endforeach;\n')

    def test_unserialize_and_list_pick_forms(self):
        self.passes("a.php", PHP + "$o = unserialize($_COOKIE['s'], ['allowed_classes' => false, 'max_depth' => 2]);\n")
        self.fails("a.php", PHP + "$o = unserialize($_COOKIE['s'], ['allowed_classes' => false] + $_GET);\n")
        self.passes("a.php", PHP + "include (in_array($_GET['p'], ['a','b'], TRUE) ? $_GET['p'] : 'home') . '.php';\n")
        self.fails("a.php", PHP + "include (in_array($_GET['p'], ['a','b'], TRUE) ? $_GET['q'] : 'home') . '.php';\n")


class Redact(unittest.TestCase):
    cloud = load("vorwatch-cloud")

    def test_address_after_a_label(self):
        for text in ("client:2001:db8::1 refused", "addr:fe80::1%eth0 refused", "IP:::1 refused"):
            self.assertNotRegex(self.cloud.redact(text), r"db8|fe80|::1", text)
        for text in ("std::map and Foo::add", "Foo::bar::baz", "at 12:34:56", "network 2001:db8:1::x"):
            self.assertEqual(self.cloud.redact(text), text)


class Hits(unittest.TestCase):
    def test_referrer_is_not_the_agent(self):
        hits = load("vorwatch-hits")
        line = '127.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET /a?f=../../etc/passwd HTTP/1.1" 404 5 "%s" "%s"'
        self.assertFalse(hits.parse((line % ("vorwatch-probe", "Mozilla/5.0")).encode())[5])
        self.assertTrue(hits.parse((line % ("-", "vorwatch-probe")).encode())[5])
        self.assertTrue(hits.parse((line % ("-", "vorwatch-probe") + ' "203.0.113.9"').encode())[5])


class Logins(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "the stand-in journalctl is a shell script; the journal is Linux only")
    def test_empty_journal_for_an_account_outside_its_groups(self):
        logins = load("vorwatch-logins")
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "journalctl")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake, 0o755)
            for euid, groups, said in ((1000, False, True), (1000, True, False), (0, False, False)):
                notes = []
                with mock.patch.dict(os.environ, {"PATH": d}), mock.patch.object(logins.os, "geteuid", lambda: euid), \
                        mock.patch.object(logins, "journal_group", lambda: groups), \
                        mock.patch.object(logins.vwh, "at", lambda root, p: os.path.join(d, p)):
                    logins.collect("/", time.time(), notes)
                self.assertEqual(any("journal could not be read" in n for n in notes), said, (euid, groups, notes))


class Block(unittest.TestCase):
    def test_a_folder_is_no_readable_log(self):
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_block as t

        class One(t.InPlace):
            def runTest(self):
                i = self.apply()
                folder = self.d + "/logs"
                os.mkdir(folder)
                os.utime(folder, (1, 1))
                out = self.vw("enforce", i, "--allow", "none", "--log", folder, "--yes", code=2)
                self.assertIn("was not enforced", out)
                self.assertEqual(self.files(), [])
        result = unittest.TestResult()
        One().run(result)
        self.assertEqual(result.errors + result.failures, [])


if __name__ == "__main__":
    unittest.main()
