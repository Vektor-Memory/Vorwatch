"""The library call list of the JavaScript follower: loading, matching on the import, roles and tiers."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("jsflow_specs", os.path.join(BIN, "vorwatch-jsflow"))
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow_specs", _l))
_l.exec_module(jf)

APP = "app.post('/a', (req, res) => {\n  const v = req.body.q;\n  %s;\n});\n"


def found(head, body):
    return [(r, d.endswith("?")) for r, d, _ in jf.check_file("a.js", head + APP % body)]


class SpecTest(unittest.TestCase):
    def tearDown(self):
        jf.read_specs()

    def load(self, **spec):
        jf.load_specs([dict({"package": "lib", "call": "run"}, **spec)])

    def test_shipped_file_is_valid(self):
        with open(jf.SPEC_FILE, encoding="utf-8") as f:
            records = json.load(f)["specs"]
        jf.read_specs()
        self.assertEqual(sum(map(len, jf.SPECS.values())), len(records))
        self.assertTrue(all(r["source"] and (r.get("cves") and r.get("model") or r.get("file") and r.get("commit")) for r in records))

    def test_sink_matches_the_import_only(self):
        self.load(role="sink", **{"class": "injection", "arg": 0})
        for head, body in (("const lib = require('lib');\n", "lib.run(v)"), ("import { run as go } from 'lib';\n", "go(v)"),
                           ("const { run } = require('lib');\n", "run(v)"), ("import * as x from 'lib';\n", "x.run(v)")):
            self.assertEqual(found(head, body), [("injection", False)], head)
        self.assertEqual(found("const lib = require('other');\n", "lib.run(v)"), [])
        self.assertEqual(found("", "lib.run(v)"), [])
        self.assertEqual(found("const lib = require('lib');\n", "lib.run('fixed', v)"), [])

    def test_call_on_the_module_and_on_an_object(self):
        jf.load_specs([{"package": "lib", "call": "", "role": "sink", "class": "injection", "arg": 0, "tier": "extra"},
                       {"package": "db", "call": "Client().run", "role": "sink", "class": "sqli", "arg": 0}])
        self.assertEqual(found("const sh = require('lib');\n", "sh(v)"), [("injection", True)])
        self.assertEqual(found("const db = require('db');\nconst c = new db.Client();\n", "c.run(v)"), [("sqli", False)])

    def test_source_sanitiser_passthrough(self):
        head = "const lib = require('lib');\n"
        self.load(role="source")
        self.assertEqual(found(head, "eval(lib.run('n'))"), [("code", False)])
        self.load(role="source", tier="extra")
        self.assertEqual(found(head, "eval(lib.run('n'))"), [("code", True)])
        self.load(role="passthrough")
        self.assertEqual(found(head, "eval(lib.run(v))"), [("code", False)])
        self.load(role="sanitiser", **{"class": "code"})
        self.assertEqual(found(head, "eval(lib.run(v))"), [])
        self.assertEqual(found(head, "res.redirect(lib.run(v))"), [("redirect", False)])

    def test_bad_records_are_skipped(self):
        jf.load_specs([None, {}, {"package": "p", "call": "c", "role": "sink"}, {"package": "p", "call": "c", "role": "sink", "class": "no", "arg": 0},
                       {"package": "p", "call": "c", "role": "other"}])
        self.assertEqual(jf.SPECS, {})


if __name__ == "__main__":
    unittest.main()
