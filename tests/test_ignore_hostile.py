#!/usr/bin/env python3
"""a scanned repository that tries to hide findings with vorwatch:ignore comments, odd line ends or data-flow records"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
IG = "vorwatch" + ":ignore"
RULES = {"rules": [{"id": "no-eval", "message": "eval call", "severity": "HIGH", "languages": ["py", "js", "php"],
                    "pattern": "eval(...)", "tests": {"match": ["eval(x)"]}},
                   {"id": "const-str", "message": "constant string assigned", "severity": "HIGH", "languages": ["py"],
                    "pattern": "$X = \"...\"", "tests": {"match": ["a = \"zz\""]}}]}


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_t", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def run(args, env=None):
    return subprocess.run([sys.executable, "-I"] + args, capture_output=True, text=True, timeout=300,
                          env=dict(os.environ, **(env or {}))).stdout


class Hostile(unittest.TestCase):
    def rules_run(self, files, env=None):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                with open(os.path.join(d, name), "w", encoding="utf-8", newline="") as f:
                    f.write(text)
            with open(os.path.join(d, "rules.json"), "w") as f:
                json.dump(RULES, f)
            out = run([os.path.join(BIN, "vorwatch-coderules"), "rules", "run", os.path.join(d, "rules.json"), d], env)
            return out.replace(d + os.sep, "")

    def test_only_a_comment_that_starts_with_the_word(self):
        out = self.rules_run({"a.py": "eval(a)  # never write %s here\n" % IG})
        self.assertIn("a.py:1\teval call", out)

    def test_a_rule_list_or_wildcard_is_not_a_blanket(self):
        for tail in ("[other,no-eval] two rules", "[*] all of them"):
            out = self.rules_run({"a.py": "eval(a)  # %s%s\n" % (IG, tail)})
            self.assertIn("a.py:1\teval call", out, tail)
            self.assertIn("not honoured", out)

    def test_a_block_comment_before_code_covers_its_own_line(self):
        out = self.rules_run({"a.js": "/* %s reviewed by hand */ harmless();\neval(a);\n" % IG})
        self.assertIn("a.js:2\teval call", out)

    def test_carriage_returns_cannot_move_the_comment(self):
        text = "x = 1\r" * 5 + "# %s far away\neval(a)\nok()\nok()\nok()\nok()\neval(b)\n" % IG
        out = self.rules_run({"a.py": text})
        self.assertIn("a.py:12\teval call", out)
        self.assertNotIn("ignored: ", out)

    def test_code_after_a_carriage_return_in_a_comment_is_read(self):
        out = self.rules_run({"a.py": "x = 1\n# c\reval(a)\n"})
        self.assertIn("a.py:3\teval call", out)

    def test_a_line_with_a_known_secret_shape_is_not_ignored(self):
        hook = "https://hooks.sl" + "ack.com/services/T" + "A1B2C3D4" + "/B" + "E5F6G7H8" + "/" + "q" * 6 + "R7" * 9
        out = self.rules_run({"a.py": "HOOK = \"%s\"  # %s fixture only\n" % (hook, IG)})
        self.assertIn("a.py:1\tconstant string", out)
        self.assertNotIn("R7R7", out)

    def test_switched_off_by_zero_or_no(self):
        for value in ("0", "no", "off", "FALSE"):
            out = self.rules_run({"a.py": "eval(a)  # %s checked by hand\n" % IG}, {"VORWATCH_IGNORE_COMMENTS": value})
            self.assertIn("a.py:1\teval call", out, value)

    def test_the_ci_gate_disregards_comments_in_a_pull_request(self):
        ci = load("vorwatch-ci")
        keep = {k: os.environ.pop(k, None) for k in ("VORWATCH_IGNORE_COMMENTS", "GITHUB_BASE_REF")}
        try:
            self.assertEqual("false", ci.comments_used())
            os.environ["VORWATCH_IGNORE_COMMENTS"] = "true"
            self.assertEqual("true", ci.comments_used())
            os.environ["GITHUB_BASE_REF"] = "main"
            self.assertEqual("false", ci.comments_used())
        finally:
            for k, v in keep.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

    def test_a_ci_job_lists_what_a_comment_set_aside(self):
        ci = load("vorwatch-ci")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "vorwatch-appscan.txt")
            with open(path, "w") as f:
                f.write("FIND\tcode\tHIGH\tx\nSTAT\t1 finding(s) ignored by comment\nSTAT\tignored: a.py:3 eval (reason: r)\n")
            self.assertEqual(2, len(ci.ignored_by_comment([path])))

    def test_u2028_ends_a_javascript_comment(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "srv.js"), "w", encoding="utf-8") as f:
                f.write("const express = require('express');\nconst app = express();\napp.get('/a', (req, res) => {\n"
                        "  // note\u2028eval(req.query.x);\n  res.send('ok');\n});\n")
            empty = os.path.join(d, "empty")
            os.mkdir(empty)
            out = run([os.path.join(BIN, "vorwatch-appscan")], {
                "VORWATCH_SYS_ROOT": empty, "VORWATCH_APP_DIRS": d, "VORWATCH_WEB_ROOTS": "none", "VORWATCH_ADMIN_URLS": "none",
                "VORWATCH_APP_EXTERNAL": "false", "VORWATCH_APP_PROOF": "false", "VORWATCH_APP_LOGS": "false"})
            self.assertIn("srv.js:5\trequest input reaches eval", out)

    def test_records_only_add_flow(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w") as f:
                f.write("const express = require('express');\nconst lodash = require('lodash');\nconst cp = require('child_process');\n"
                        "const app = express();\napp.get('/a', (req, res) => {\n  const v = req.get('x-cmd');\n  cp.exec(v);\n});\n")
            with open(os.path.join(d, "b.py"), "w") as f:
                f.write("import subprocess\nfrom flask import request\n\ndef a():\n    v = request.args.get('c')\n"
                        "    subprocess.call(v, shell=True)\n")
            records = os.path.join(d, "records.json")
            with open(records, "w") as f:
                json.dump({"records": [{"lang": "js", "role": "propagator", "call": "lodash.get", "package": "lodash", "arg": 0},
                                       {"lang": "python", "role": "sanitiser", "call": "mylib.get"}]}, f)
            out = run([os.path.join(BIN, "vorwatch-userflow"), records, d])
            self.assertIn("a.js:7", out)
            self.assertIn("b.py:6", out)


if __name__ == "__main__":
    unittest.main()
