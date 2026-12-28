#!/usr/bin/env python3
"""round 16: easy misses and false alarms, each with its safe twin. Synthetic files only, offline."""
import json, os, re, shutil, subprocess, sys, tempfile, unittest
from importlib.machinery import SourceFileLoader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(name):
    return SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name)).load_module()


def gate(name, text):
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.mkdir(src)
        with open(os.path.join(src, name), "w") as f:
            f.write(text)
        env = dict(os.environ, HOME=d, VORWATCH_DIR=os.path.join(d, "vw"))
        return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH", "--out", os.path.join(d, "o")],
                              env=env, capture_output=True, text=True, timeout=200).returncode


PY = "import os, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/p')\ndef p():\n    "
PHP = "<?php\n"


class Gate(unittest.TestCase):
    def fails(self, name, text):
        self.assertEqual(gate(name, text), 1, text)

    def passes(self, name, text):
        self.assertEqual(gate(name, text), 0, text)

    def test_shell_given_by_a_dict(self):
        self.fails("a.py", PY + "o = {'shell': True}\n    subprocess.run(request.args['c'], **o)\n")
        self.fails("a.py", PY + "subprocess.run(request.args['c'], **{'shell': True})\n")
        self.passes("a.py", PY + "o = {'shell': False}\n    subprocess.run(['ping', request.args['c']], **o)\n")

    def test_os_system_under_another_name(self):
        self.fails("a.py", PY + "run = os.system\n    run(request.args['c'])\n")
        self.fails("a.py", "import os, sys\nrun = os.system\nrun(sys.argv[1])\n") if gate("a.py", "import os, sys\nos.system(sys.argv[1])\n") else None
        self.passes("a.py", PY + "run = os.system\n    run = print\n    run(request.args['c'])\n")
        self.passes("a.py", PY + "run = os.system\n    run('uptime')\n")

    def test_loop_on_one_line(self):
        self.fails("a.php", PHP + 'foreach($_GET as $v){ mysqli_query($db, "select $v"); }\n')
        self.fails("a.php", PHP + 'foreach($_GET as $k=>$v) mysqli_query($db, "select $v");\n')
        self.passes("a.php", PHP + 'foreach(array("a","b") as $v){ mysqli_query($db, "select $v"); }\n')

    def test_include_picked_from_a_list(self):
        pick = "in_array($_GET['p'], ['a','b'], true) ? $_GET['p'] : 'home'"
        self.passes("a.php", PHP + "$p = %s;\ninclude $p . '.php';\n" % pick)
        self.passes("a.php", PHP + "include (%s) . '.php';\n" % pick)
        self.fails("a.php", PHP + "$p = %s;\ninclude $p . '.php';\n" % pick.replace(", true", ""))
        self.fails("a.php", PHP + "include (%s) . $_GET['x'];\n" % pick)
        self.fails("a.php", PHP + "$p = in_array($_GET['p'], ['a','b'], true) ? $_GET['q'] : 'home';\ninclude $p;\n")


class Hits(unittest.TestCase):
    def test_only_our_whole_agent_is_ours(self):
        h = load("vorwatch-hits")
        line = '127.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET /%s HTTP/1.1" 200 5 "-" "%s"'
        for agent in ("vorwatch-probe", "vorwatch-appscan"):
            self.assertTrue(h.parse((line % ("a", agent)).encode())[5])
        for path, agent in (("a", "curl vorwatch"), ("a", "vorwatch-probe/x"), ("vorwatch", "curl/8")):
            self.assertFalse(h.parse((line % (path, agent)).encode())[5], agent)

        def caddy(agent):
            return h.parse(json.dumps({"ts": 1800000000, "status": 200, "request": {
                "uri": "/a", "method": "GET", "client_ip": "127.0.0.1", "headers": {"User-Agent": [agent]}}}).encode())[5]
        self.assertTrue(caddy("vorwatch-probe"))
        self.assertFalse(caddy("x vorwatch"))


class Block(unittest.TestCase):
    def test_enforce_needs_readable_logs(self):
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_block as t

        class One(t.InPlace):
            def runTest(self):
                i = self.apply()
                self.env["VORWATCH_BLOCK_WATCH_HOURS"] = "0"
                bad = self.d + "/loop"
                os.symlink(bad, bad)        # cannot be opened, also by root
                out = self.vw("enforce", i, "--allow", "none", "--log", bad, "--yes", code=2)
                self.assertIn("was not enforced", out)
                self.assertEqual((self.files(), self.called()), ([], []))
                os.utime(self.log, (1, 1))       # readable, nothing written since the rule: not "unreadable"
                self.assertIn("Nothing was done", self.vw("enforce", i, "--allow", "none"))
                self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", "none", "--yes"))
                self.vw("undo", i)
                i = self.apply()
                with open(self.log, "a") as f:
                    f.write(t.combined("/shop/item/1"))
                self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", "none", "--yes"))
        result = unittest.TestResult()
        One().run(result)
        self.assertEqual(result.errors + result.failures, [])


if __name__ == "__main__":
    unittest.main()
