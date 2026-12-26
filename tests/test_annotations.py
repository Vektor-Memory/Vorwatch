"""marked rule tests, the vorwatch:ignore comment and userflow propagators"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def run(tool, *args, env=None):
    done = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})))
    assert "Traceback" not in done.stderr, done.stderr
    return done.returncode, done.stdout


def write(folder, name, text):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text if isinstance(text, str) else json.dumps(text))
    return path


RULE = {"id": "no-eval", "message": "eval used", "languages": ["py"], "pattern": "eval(...)"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.src = os.path.join(self.d, "src")
        os.mkdir(self.src)

    def tearDown(self):
        self.tmp.cleanup()


class Marks(Base):
    def rules(self, code):
        return run("vorwatch-coderules", "rules", "test", write(self.d, "r.json", {"rules": [dict(RULE, tests={"annotated": [code]})]}))

    def test_rule_marks(self):
        code, out = self.rules("eval(a)  # vorwatch:expect\nf(a)  # vorwatch:clean\nx.eval(a)  # vorwatch:known-miss\n")
        self.assertEqual(code, 0, out)
        self.assertIn("1 found, 1 known miss", out)
        for bad in ("eval(a)\nf()  # vorwatch:clean\n", "f(a)  # vorwatch:expect\n", "eval(a)  # vorwatch:known-miss\n"):
            self.assertEqual(self.rules(bad)[0], 1, bad)

    def test_userflow_tests(self):
        records = [{"lang": "python", "role": "source", "call": "corp.read"}, {"lang": "python", "role": "sink", "call": "corp.job", "class": "command"}]
        code = "import corp\ndef f():\n    x = corp.read()\n    corp.job(x)  # vorwatch:%s\n"
        for mark, want in (("expect", 0), ("clean", 1)):
            path = write(self.d, "u.json", {"records": records, "tests": [{"lang": "python", "code": code % mark}]})
            got, out = run("vorwatch-userflow", "test", path)
            self.assertEqual(got, want, out)


class Ignore(Base):
    def scan(self, source, name="a.py", **env):
        write(self.src, name, source)
        rules = write(self.d, "r.json", {"rules": [RULE, {"id": "key", "message": "x", "languages": ["py"], "pattern": "connect(...)"}]})
        return run("vorwatch-coderules", "rules", "run", rules, self.src, env=env)[1]

    def test_ignored_is_counted_and_listed(self):
        for source in ("eval(a)  # vorwatch:ignore fixed input\n", "# vorwatch:ignore[no-eval] fixed input\neval(a)\n"):
            out = self.scan(source)
            self.assertNotIn("FIND", out)
            self.assertIn("1 finding(s) ignored by comment", out)
            self.assertIn("fixed input", out)

    def test_not_honoured(self):
        for source in ("eval(a)  # vorwatch:ignore\n", "eval(a, '# vorwatch:ignore text')\n", "eval(a)  # vorwatch:ignore[other] why not\n",
                       "connect(password='hunter2hunter2')  # vorwatch:ignore test value\n"):
            self.assertIn("FIND", self.scan(source), source)
        self.assertIn("FIND", self.scan("eval(a)  # vorwatch:ignore fixed input\n", VORWATCH_IGNORE_COMMENTS="false"))

    def test_sarif_marks_ignored_as_suppressed(self):
        out = self.scan("eval(a)  # vorwatch:ignore fixed input\n")
        path = write(self.d, "found.txt", out)
        code, sarif = run("vorwatch-sarif", path, "--fail-on", "LOW")
        self.assertEqual(code, 0, sarif)
        results = json.loads(sarif)["runs"][0]["results"]
        self.assertEqual([r["suppressions"][0]["justification"] for r in results], ["fixed input"])


CASES = {
    "python": ("a.py", "import corp\ndef f():\n    x = corp.read()\n    box = corp.Box()\n    box.put(x)\n    corp.job(box)\n", "corp.read", "box.put", "corp.job"),
    "js": ("a.js", "const corp = require('corp');\nfunction f() {\n  const x = corp.read();\n  const box = corp.make();\n  box.put(x);\n  corp.job(box);\n}\n", "read", "put", "job"),
    "go": ("a.go", "package a\nimport \"corp\"\nfunc f() {\n\tx := corp.Read()\n\tbox := corp.New()\n\tbox.Put(x)\n\tcorp.Job(box)\n}\n", "corp.Read", "box.Put", "corp.Job"),
    "ruby": ("a.rb", "def f\n  x = Corp.read\n  box = Corp.new\n  box.put(x)\n  Corp.job(box)\nend\n", "Corp.read", "box.put", "Corp.job"),
    "php": ("a.php", "<?php\nfunction f() {\n  $x = read_it();\n  $box = new Box();\n  $box->put($x);\n  job($box);\n}\n", "read_it", "put", "job"),
}


class Propagators(Base):
    def test_to_receiver(self):
        for lang, (name, code, source, put, sink) in CASES.items():
            with self.subTest(lang):
                src = os.path.join(self.d, lang)
                os.mkdir(src)
                write(src, name, code)
                extra = {"package": "corp"} if lang == "js" else {}
                records = [dict(r, lang=lang, **extra) for r in ({"role": "source", "call": source}, {"role": "sink", "call": sink, "class": "command"},
                                                                  {"role": "propagator", "call": put, "arg": 0, "to": "receiver"})]
                for keep, want in ((2, 0), (3, 1)):
                    got, out = run("vorwatch-userflow", write(self.d, "u.json", {"records": records[:keep]}), src)
                    self.assertEqual(got, want, out)


if __name__ == "__main__":
    unittest.main()
