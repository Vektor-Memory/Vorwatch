"""vorwatch-userflow: each record is checked to do something: nothing without it, a finding with it, none once sanitised."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-userflow")

CASES = {
    "python": ("a.py", "from flask import Flask\nimport corp\napp = Flask(__name__)\n@app.route('/')\ndef f():\n    x = corp.read_ticket()\n    corp.run_job(%s)\n",
               "x", "corp.clean(x)", "corp.read_ticket", "corp.run_job", "corp.clean", None),
    "js": ("a.js", "const corp = require('corp');\nfunction f() {\n  const x = corp.readTicket();\n  corp.runJob(%s);\n}\n",
           "x", "corp.clean(x)", "readTicket", "runJob", "clean", "corp"),
    "go": ("a.go", "package a\nimport \"corp\"\nfunc f() {\n\tx := corp.ReadTicket()\n\tcorp.RunJob(%s)\n}\n",
           "x", "corp.Clean(x)", "corp.ReadTicket", "corp.RunJob", "corp.Clean", None),
    "ruby": ("a.rb", "def f\n  x = Corp.read_ticket\n  Corp.run_job(%s)\nend\n",
             "x", "Corp.clean(x)", "Corp.read_ticket", "Corp.run_job", "Corp.clean", None),
    "php": ("a.php", "<?php\nfunction f() {\n  $x = read_ticket();\n  run_job(%s);\n}\n",
            "$x", "clean_job($x)", "read_ticket", "run_job", "clean_job", None),
}


def run(*args):
    return subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True)


class UserFlow(unittest.TestCase):
    def scan(self, lang, argument, roles):
        name, code, *_, source, sink, clean, package = CASES[lang]
        calls = {"source": source, "sink": sink, "sanitiser": clean}
        records = [dict({"lang": lang, "role": r, "call": calls[r]}, **({"class": "command"} if r != "source" else {}),
                        **({"package": package} if package else {})) for r in roles]
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "src"))
            with open(os.path.join(d, "src", name), "w") as f:
                f.write(code % argument)
            rules = os.path.join(d, "r.json")
            with open(rules, "w") as f:
                json.dump({"records": records}, f)
            done = run(rules, os.path.join(d, "src"))
        self.assertNotIn("Traceback", done.stderr)
        return done.returncode

    def check(self, lang):
        _, _, plain, cleaned, *_ = CASES[lang]
        self.assertEqual(self.scan(lang, plain, ["source", "sink"]), 1, "not found with both records")
        self.assertEqual(self.scan(lang, plain, ["sink"]), 0, "found without the source record")
        self.assertEqual(self.scan(lang, plain, ["source"]), 0, "found without the sink record")
        self.assertEqual(self.scan(lang, cleaned, ["source", "sink", "sanitiser"]), 0, "sanitiser ignored")

    def test_bad_records_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            rules = os.path.join(d, "r.json")
            with open(rules, "w") as f:
                json.dump({"records": [{"lang": "go", "role": "sink", "call": "x("}, {"lang": "js", "role": "source", "call": "a"}]}, f)
            done = run("check", rules)
        self.assertEqual(done.returncode, 2)
        self.assertIn("0 records read, 2 refused", done.stdout)


for _lang in CASES:
    setattr(UserFlow, "test_" + _lang, lambda self, lang=_lang: self.check(lang))


if __name__ == "__main__":
    unittest.main()
