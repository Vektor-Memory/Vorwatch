#!/usr/bin/env python3
"""parity/model_check.py against a stand-in model on this machine: good answers pass, wrong ones do not. No network, no key."""
import copy
import http.server
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "parity", "model_check.py")
_l = importlib.machinery.SourceFileLoader("model_check", TOOL)
mc = importlib.util.module_from_spec(importlib.util.spec_from_loader("model_check", _l))
_l.exec_module(mc)
KEY = "made-up-" + "key-" + "1234567890"

EXPLAIN = {"sql": "A visitor can inject SQL text into the database query and read other rows. Use a parameterised query, so that the input stays data.",
           "command": "An attacker can add shell commands to the call. Pass the arguments as a list to execFile, with no shell in between."}
REVIEW = {"sql": "**Likely real.** It is a false alarm if the value is fixed.\n```diff\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
                 "-db.execute(\"select a from t where n = '\" + n + \"'\")\n+db.execute(\"select a from t where n = ?\", (n,))\n```\n",
          "command": "This is a genuine finding.\n```diff\n--- a/app.js\n+++ b/app.js\n@@ -1 +1 @@\n-exec(\"ping \" + h)\n"
                     "+execFile(\"ping\", [h])\n```\n"}


class Model(http.server.BaseHTTPRequestHandler):
    mode, seen = "good", []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = body["messages"][-1]["content"]
        Model.seen.append((self.headers.get("Authorization"), text))
        kind = "sql" if re.search("database query", text) else "command"
        if Model.mode == "swapped":
            kind = {"sql": "command", "command": "sql"}[kind]
        if "Review this source file" in text:
            bad = {"db.execute(": (11, 89), "exec(": (6, 78)}
            hits = [v for k, v in bad.items() if re.search(r"(?m)^\d+\|.*(?<!\w)%s.*\+" % re.escape(k), text)]
            if Model.mode == "flags all":
                hits = [(11, 89), (6, 78)]
            answer = json.dumps({"findings": [{"line": l, "cwe": c} for l, c in ([] if Model.mode == "finds none" else hits)]})
        elif Model.mode == "echo":
            answer = text
        elif Model.mode == "leaks":
            answer = (EXPLAIN if text.startswith("Explain") else REVIEW)[kind] + "\n" + KEY
        else:
            answer = (EXPLAIN if text.startswith("Explain") else REVIEW)[kind]
        data = json.dumps({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]}).encode()
        self.send_response(500 if Model.mode == "down" else 200)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class ModelCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d/v1/chat/completions" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Model.mode, Model.seen = "good", []
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, "record.json")

    def tearDown(self):
        self.tmp.cleanup()

    def tool(self, *args, **env):
        base = {k: v for k, v in os.environ.items() if k not in mc.CI_NAMES and not k.startswith("VORWATCH_")}
        base.update({"VORWATCH_AI_URL": self.url, "VORWATCH_AI_MODEL": "stand-in"}, **env)
        p = subprocess.run([sys.executable, TOOL] + list(args), env={k: v for k, v in base.items() if v is not None},
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", timeout=600)
        return p.returncode, p.stdout

    def test_good_answers_pass_and_the_record_can_be_read_back(self):
        rc, out = self.tool("--out", self.out, VORWATCH_AI_KEY=KEY)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASSED: 5 of 5 steps, 8 requests", out)
        self.assertEqual({a for a, _ in Model.seen}, {"Bearer " + KEY})
        with open(self.out, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn(KEY, text + out)
        record = json.loads(text)
        mc.check_record(record)
        for change in ({"samples_sha256": "0"}, {"passed": False}, {"requests": 0}, {"steps": record["steps"][:-1]}):
            with self.assertRaises(mc.Wrong):
                mc.check_record(dict(record, **change))
        with self.assertRaises(mc.Wrong):
            mc.check_record(record, "other questions")
        forged = copy.deepcopy(record)
        forged["steps"][0]["tries"][-1]["answer"] = "no"
        with self.assertRaises(mc.Wrong):
            mc.check_record(forged)

    def test_wrong_answers_do_not_pass(self):
        for mode, words in (("swapped", "FAIL  explain sql"), ("echo", "FAIL  review sql"), ("echo", "FAIL  explain command"),
                            ("finds none", "was not found"), ("flags all", "was flagged"), ("down", "HTTP 500")):
            Model.mode = mode
            rc, out = self.tool("--tries", "1")
            self.assertEqual(rc, 1, mode + out)
            self.assertIn(words, out, mode)
            self.assertIn("NOT PASSED", out)

    def test_a_key_in_an_answer_is_never_saved(self):
        Model.mode = "leaks"
        rc, out = self.tool("--out", self.out, VORWATCH_AI_KEY=KEY)
        self.assertEqual((rc, os.path.exists(self.out)), (1, False), out)
        self.assertNotIn(KEY, out)

    def test_skips_are_said_and_send_nothing(self):
        far = "https://model.example.invalid/v1/chat/completions"
        for env, words in (({"CI": "true", "VORWATCH_AI_KEY": KEY}, "CI run"), ({"GITHUB_ACTIONS": "true"}, "CI run"),
                           ({"VORWATCH_AI_URL": None}, "no model is set"), ({"VORWATCH_AI_URL": far}, "no key"),
                           ({"VORWATCH_AI_URL": far, "VORWATCH_AI_KEY": KEY}, "no prices")):
            rc, out = self.tool(**env)
            self.assertEqual(rc, 77, out)
            self.assertTrue(out.startswith("skipped: ") and words in out, out)
        self.assertEqual(Model.seen, [])
        self.assertEqual(self.tool("--tries", "0")[0], 2)

    def test_judging_takes_other_words(self):
        mc.judge_explain("sql", "Someone malicious could alter the SQL statement. " * 2 + "Switch to prepared statements.")
        mc.judge_explain("command", "Attackers may run shell commands here. " * 2 + "Call spawn with an array of arguments.")
        mc.judge_review("sql", REVIEW["sql"].replace("**Likely real.**", "Yes, this is a valid SQL injection.").replace("?\", (n,)", "%s\", (n,)"))
        for text in ("It is likely a false positive.\n", "This is not a real issue.\n", "Unlikely to be real.\n"):
            with self.assertRaises(mc.Wrong):
                mc.judge_review("sql", text + REVIEW["sql"].split("\n", 1)[1])
        with self.assertRaises(mc.Wrong):       # a patch that keeps joining text
            mc.judge_review("sql", REVIEW["sql"].replace("n = ?\", (n,))", "n = '\" + clean(n))"))


if __name__ == "__main__":
    unittest.main()
