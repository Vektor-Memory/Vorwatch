#!/usr/bin/env python3
"""outside retest of ae3e962: BOM, YAML 1.1 booleans, offline words, bad records, two secret shapes, computed require"""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("rt_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


conf, k8s, db = load("vorwatch-confscan"), load("vorwatch-k8s"), load("vorwatch-osvdb")
cloud, secrets, reach = load("vorwatch-cloud"), load("vorwatch-secrets2"), load("vorwatch-reach")
POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n  - name: a\n    image: x\n" \
      "    securityContext:\n      privileged: %s\n"


class Retest(unittest.TestCase):
    def test_bom_does_not_hide_the_file_type(self):
        self.assertEqual(conf.kind_of("pod.yaml", lambda p: "\ufeff" + POD % "true"), "kubernetes")

    def test_yaml11_privileged(self):
        import re
        for word in ("true", "yes", "on", "Yes", "ON"):
            self.assertTrue(re.search(conf.PRIVILEGED, POD % word, re.M), word)
            self.assertTrue(k8s.yaml_on(k8s.yaml_docs(POD % word)[0]["spec"]["containers"][0]["securityContext"]["privileged"]), word)
        for word in ("false", "no", "off"):
            self.assertIsNone(re.search(conf.PRIVILEGED, POD % word, re.M), word)
        self.assertEqual(list(k8s.yaml_docs("on: push\n")[0]), ["on"])      # a workflow's key stays a word

    def test_offline_words(self):
        for word in ("1", "yes", "on", "TRUE"):
            with mock.patch.dict(os.environ, {"VORWATCH_OFFLINE": word, "VORWATCH_CONFIG": os.devnull + ".none"}):
                self.assertTrue(cloud.offline({}), word)

    def test_bad_record_is_refused_at_sync(self):
        with tempfile.TemporaryDirectory() as t:
            z = os.path.join(t, "a.zip")
            bad = {"id": "B-1", "affected": [{"package": {"ecosystem": "npm", "name": "a"},
                                              "ranges": [{"type": "SEMVER", "events": ["x"]}]}]}
            with zipfile.ZipFile(z, "w") as f:
                f.writestr("b.json", json.dumps(bad))
            with self.assertRaisesRegex(db.Unusable, "B-1"):
                db.sync(os.path.join(t, "db"), "npm", z)

    def test_twilio_and_web_token_are_listed(self):
        sk = "S" + "K" + "0a1b2c3d" * 4                                  # built here: nothing key-shaped is stored
        jwt = ".".join(["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiI3N3EifQ", "Zk3" * 12])
        for path, text in (("a.py", 'twilio_key = "%s"\n' % sk), ("a.js", 'const t = "%s";\n' % jwt)):
            firm = set()
            self.assertEqual(len(secrets.find(path, text, firm)), 1, path)
            self.assertEqual(firm, {1}, path)
        firm = set()
        secrets.find("a.py", 'x = "%s"\n' % sk, firm)
        self.assertEqual(firm, set())

    def test_computed_require_is_unknown(self):
        for line in ("const z = require('zor' + 'blib');", "import(a + b)", "require(name)"):
            self.assertTrue(reach.JS_COMPUTED.search(line), line)
        for line in ("require('zorblib')", 'await import("a/b", {})', "x.require(name)"):
            self.assertIsNone(reach.JS_COMPUTED.search(line), line)


if __name__ == "__main__":
    unittest.main()
