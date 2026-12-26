#!/usr/bin/env python3
"""export * as ns, and Python getattr / lambda / dictionary dispatch"""
import os, shutil, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_jsflow as js
import test_taint as py

HEAD = "from flask import request\n"
LIB = "def do_run(q):\n    cur.execute(q)\ndef other(q):\n    return q\n"
Q = "'select ' + request.args['q']"
BAD = {
    "getattr fixed": {"a.py": HEAD + "import lib\ndef v():\n    getattr(lib, 'do_run')(%s)\n" % Q, "lib.py": LIB},
    "getattr worked out": {"a.py": HEAD + "import lib\ndef v():\n    f = getattr(lib, 'do_' + request.args['a'])\n    f(%s)\n" % Q, "lib.py": LIB},
    "getattr self": {"a.py": HEAD + "class C:\n    def do_run(self, q):\n        cur.execute(q)\n    def v(self):\n        getattr(self, 'do_' + request.args['a'])(%s)\n" % Q},
    "lambda": {"a.py": HEAD + "def v():\n    f = lambda s: cur.execute(s)\n    f(%s)\n" % Q},
    "lambda table": {"a.py": HEAD + "T = {'r': lambda s: cur.execute(s)}\ndef v():\n    T[request.args['a']](%s)\n" % Q},
    "imported table": {"a.py": HEAD + "from lib import T\ndef v():\n    T[request.args['a']](%s)\n" % Q, "lib.py": LIB + "T = {'r': do_run}\n"},
    "inline table": {"a.py": HEAD + "from lib import do_run\ndef v():\n    {'r': do_run}[request.args['a']](%s)\n" % Q, "lib.py": LIB},
}
SAFE = {
    "getattr other name": {"a.py": HEAD + "import lib\ndef v():\n    getattr(lib, 'other')(%s)\n" % Q, "lib.py": LIB},
    "getattr tested name": {"a.py": HEAD + "import lib\ndef v():\n    n = request.args['a']\n    if n != 'other':\n        return\n    getattr(lib, n)(%s)\n" % Q, "lib.py": LIB},
    "lambda fixed text": {"a.py": HEAD + "def v():\n    f = lambda s: cur.execute(s)\n    f('select 1')\n"},
    "lambda ignores input": {"a.py": HEAD + "def v():\n    f = lambda s: cur.execute('select 1')\n    f(%s)\n" % Q},
    "other key": {"a.py": HEAD + "from lib import T\ndef v():\n    T['o'](%s)\n" % Q, "lib.py": LIB + "T = {'r': do_run, 'o': other}\n"},
}
RUN = "const cp = require('child_process');\nexport function run(c) { cp.exec(c); }\nexport function ok(c) { return c; }\n"


def app(line, call):
    return "%s\nexport function h(req, res) { %s(req.query.c); }\n" % (line, call)


class Dispatch(unittest.TestCase):
    def rules(self, files):
        folder = py.project(files)
        self.addCleanup(shutil.rmtree, folder, True)
        return py.rules_deep(folder)

    def test_python_found(self):
        for name, files in BAD.items():
            with self.subTest(name):
                self.assertTrue(self.rules(files))

    def test_python_safe(self):
        for name, files in SAFE.items():
            with self.subTest(name):
                self.assertFalse(self.rules(files))

    def js(self, barrel, app_text):
        folder = py.project({"run.js": RUN, "barrel.js": barrel, "mid.js": "export * as ns from './run';\n", "app.js": app_text})
        self.addCleanup(shutil.rmtree, folder, True)
        return [r[0] for r in js.jf.check_project(os.path.join(folder, "app.js"), app_text)]

    def test_export_star_as(self):
        ns = "import { ns } from './barrel';"
        for barrel in ("export * as ns from './run';\n", "import * as ns from './run';\nexport { ns };\n",
                       "export * from './mid';\n", "export { ns } from './mid';\n"):
            with self.subTest(barrel):
                self.assertTrue(self.js(barrel, app(ns, "ns.run")))
                self.assertFalse(self.js(barrel, app(ns, "ns.ok")))
                self.assertFalse(self.js(barrel, app(ns, "ns.missing")))
                self.assertTrue(self.js(barrel, app("import * as b from './barrel';", "b.ns.run")))


if __name__ == "__main__":
    unittest.main()
