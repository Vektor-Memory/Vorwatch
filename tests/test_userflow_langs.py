"""python tests/test_userflow_langs.py - your own sources, sinks and sanitisers on JavaScript, Go, Ruby and PHP.

Every case is a small program that must be found (positive) or must not (negative).
A case listed in KNOWN_GAPS is one the engine gets wrong: it is run, and reported as an expected failure.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-userflow")


def records(lang, source, sink, clean, package=None, arg=0):
    rows = [{"lang": lang, "role": "source", "call": source},
            {"lang": lang, "role": "sink", "call": sink, "class": "command", "arg": arg},
            {"lang": lang, "role": "sanitiser", "call": clean, "class": "command"}]
    return [dict(r, package=package) if package else r for r in rows]


RECORDS = {
    "js": records("js", "readTicket", "runJob", "clean", "corp"),
    "go": records("go", "corp.ReadTicket", "corp.RunJob", "corp.Clean"),
    "ruby": records("ruby", "Corp.read_ticket", "Corp.run_job", "Corp.clean"),
    "php": records("php", "read_ticket", "run_job", "clean_job"),
}

JS = "const corp = require('corp');\n"
GO = "package a\nimport \"corp\"\n"
PHP = "<?php\n"

# language -> case -> (wanted, {file: code})
CASES = {
    "js": {
        "direct": (True, {"a.js": JS + "function f() {\n  corp.runJob(corp.readTicket());\n}\n"}),
        "through_variable_and_join": (True, {"a.js": JS + "function f() {\n  const x = corp.readTicket();\n  const y = 'job ' + x;\n  corp.runJob(y);\n}\n"}),
        "template_string": (True, {"a.js": JS + "function f() {\n  const x = corp.readTicket();\n  corp.runJob(`job ${x}`);\n}\n"}),
        "es_import": (True, {"a.js": "import { readTicket, runJob } from 'corp';\nfunction f() {\n  runJob(readTicket());\n}\n"}),
        "helper_same_file": (True, {"a.js": JS + "function go(v) {\n  corp.runJob(v);\n}\nfunction f() {\n  go(corp.readTicket());\n}\n"}),
        "helper_other_file": (True, {"a.js": JS + "const h = require('./h');\nfunction f() {\n  h.go(corp.readTicket());\n}\n",
                                     "h.js": JS + "function go(v) {\n  corp.runJob(v);\n}\nmodule.exports = { go };\n"}),
        "constant": (False, {"a.js": JS + "function f() {\n  const x = corp.readTicket();\n  corp.runJob('fixed');\n}\n"}),
        "cleaned": (False, {"a.js": JS + "function f() {\n  const x = corp.clean(corp.readTicket());\n  corp.runJob(x);\n}\n"}),
        "other_package": (False, {"a.js": "const other = require('other');\nfunction f() {\n  other.runJob(other.readTicket());\n}\n"}),
    },
    "go": {
        "direct": (True, {"a.go": GO + "func f() {\n\tcorp.RunJob(corp.ReadTicket())\n}\n"}),
        "through_variable_and_join": (True, {"a.go": GO + "func f() {\n\tx := corp.ReadTicket()\n\ty := \"job \" + x\n\tcorp.RunJob(y)\n}\n"}),
        "format_call": (True, {"a.go": "package a\nimport (\n\t\"corp\"\n\t\"fmt\"\n)\nfunc f() {\n\tx := corp.ReadTicket()\n\tcorp.RunJob(fmt.Sprintf(\"job %s\", x))\n}\n"}),
        "helper_same_file": (True, {"a.go": GO + "func g(v string) {\n\tcorp.RunJob(v)\n}\nfunc f() {\n\tg(corp.ReadTicket())\n}\n"}),
        "helper_other_file": (True, {"a.go": GO + "func f() {\n\tg(corp.ReadTicket())\n}\n",
                                     "h.go": GO + "func g(v string) {\n\tcorp.RunJob(v)\n}\n"}),
        "constant": (False, {"a.go": GO + "func f() {\n\tx := corp.ReadTicket()\n\t_ = x\n\tcorp.RunJob(\"fixed\")\n}\n"}),
        "cleaned": (False, {"a.go": GO + "func f() {\n\tx := corp.Clean(corp.ReadTicket())\n\tcorp.RunJob(x)\n}\n"}),
        "overwritten": (False, {"a.go": GO + "func f() {\n\tx := corp.ReadTicket()\n\tx = \"fixed\"\n\tcorp.RunJob(x)\n}\n"}),
    },
    "ruby": {
        "direct": (True, {"a.rb": "def f\n  Corp.run_job(Corp.read_ticket)\nend\n"}),
        "through_variable_and_join": (True, {"a.rb": "def f\n  x = Corp.read_ticket\n  y = 'job ' + x\n  Corp.run_job(y)\nend\n"}),
        "interpolation": (True, {"a.rb": "def f\n  x = Corp.read_ticket\n  Corp.run_job(\"job #{x}\")\nend\n"}),
        "no_parentheses": (True, {"a.rb": "def f\n  x = Corp.read_ticket\n  Corp.run_job x\nend\n"}),
        "helper_same_file": (True, {"a.rb": "def g(v)\n  Corp.run_job(v)\nend\ndef f\n  g(Corp.read_ticket)\nend\n"}),
        "helper_other_file": (True, {"a.rb": "require_relative 'h'\ndef f\n  g(Corp.read_ticket)\nend\n",
                                     "h.rb": "def g(v)\n  Corp.run_job(v)\nend\n"}),
        "constant": (False, {"a.rb": "def f\n  x = Corp.read_ticket\n  Corp.run_job('fixed')\nend\n"}),
        "cleaned": (False, {"a.rb": "def f\n  x = Corp.clean(Corp.read_ticket)\n  Corp.run_job(x)\nend\n"}),
        "overwritten": (False, {"a.rb": "def f\n  x = Corp.read_ticket\n  x = 'fixed'\n  Corp.run_job(x)\nend\n"}),
    },
    "php": {
        "direct": (True, {"a.php": PHP + "function f() {\n  run_job(read_ticket());\n}\n"}),
        "through_variable_and_join": (True, {"a.php": PHP + "function f() {\n  $x = read_ticket();\n  $y = 'job ' . $x;\n  run_job($y);\n}\n"}),
        "interpolation": (True, {"a.php": PHP + "function f() {\n  $x = read_ticket();\n  run_job(\"job $x\");\n}\n"}),
        "helper_same_file": (True, {"a.php": PHP + "function g($v) {\n  run_job($v);\n}\nfunction f() {\n  g(read_ticket());\n}\n"}),
        "helper_other_file": (True, {"a.php": PHP + "require 'h.php';\nfunction f() {\n  g(read_ticket());\n}\n",
                                     "h.php": PHP + "function g($v) {\n  run_job($v);\n}\n"}),
        "constant": (False, {"a.php": PHP + "function f() {\n  $x = read_ticket();\n  run_job('fixed');\n}\n"}),
        "cleaned": (False, {"a.php": PHP + "function f() {\n  $x = clean_job(read_ticket());\n  run_job($x);\n}\n"}),
        "overwritten": (False, {"a.php": PHP + "function f() {\n  $x = read_ticket();\n  $x = 'fixed';\n  run_job($x);\n}\n"}),
    },
}

def body(lang, *lines):
    text = "".join("  " + l + "\n" for l in lines)
    return {"js": JS + "function f(c) {\n%s}\n", "go": GO + "func f(c bool) {\n%s}\n",
            "ruby": "def f(c)\n%send\n", "php": PHP + "function f($c) {\n%s}\n"}[lang] % text


def case(lang, name, wanted, code):
    CASES[lang][name] = (wanted, {"a." + {"ruby": "rb"}.get(lang, lang): code})


# harder shapes: containers, branches, objects, callbacks
case("js", "object_field", True, body("js", "const o = {};", "o.v = corp.readTicket();", "corp.runJob(o.v);"))
case("js", "array_element", True, body("js", "const a = [];", "a.push(corp.readTicket());", "corp.runJob(a[0]);"))
case("js", "arrow_callback", True, body("js", "[corp.readTicket()].forEach((v) => corp.runJob(v));"))
case("js", "promise_then", True, body("js", "Promise.resolve(corp.readTicket()).then((v) => corp.runJob(v));"))
case("js", "destructured", True, body("js", "const { v } = { v: corp.readTicket() };", "corp.runJob(v);"))
case("js", "class_method", True, JS + "class A {\n  go(v) { corp.runJob(v); }\n  run() { this.go(corp.readTicket()); }\n}\n")
case("js", "cleaned_one_branch", True, body("js", "let x = corp.readTicket();", "if (c) { x = corp.clean(x); }", "corp.runJob(x);"))
case("go", "struct_field", True, body("go", "var o struct{ v string }", "o.v = corp.ReadTicket()", "corp.RunJob(o.v)"))
case("go", "slice_range", True, body("go", "a := []string{}", "a = append(a, corp.ReadTicket())", "for _, v := range a {", "  corp.RunJob(v)", "}"))
case("go", "goroutine_closure", True, body("go", "x := corp.ReadTicket()", "go func() { corp.RunJob(x) }()"))
case("go", "method", True, GO + "type A struct{}\nfunc (a A) g(v string) {\n\tcorp.RunJob(v)\n}\nfunc f() {\n\ta := A{}\n\ta.g(corp.ReadTicket())\n}\n")
case("go", "multiple_return", True, body("go", "x, err := corp.ReadTicket()", "_ = err", "corp.RunJob(x)"))
case("go", "cleaned_one_branch", True, body("go", "x := corp.ReadTicket()", "if c {", "  x = corp.Clean(x)", "}", "corp.RunJob(x)"))
case("ruby", "hash_value", True, body("ruby", "h = {}", "h[:v] = Corp.read_ticket", "Corp.run_job(h[:v])"))
case("ruby", "block_each", True, body("ruby", "[Corp.read_ticket].each do |v|", "  Corp.run_job(v)", "end"))
case("ruby", "instance_variable", True, "class A\n  def load\n    @v = Corp.read_ticket\n  end\n  def run\n    Corp.run_job(@v)\n  end\nend\n")
case("ruby", "class_method", True, "class A\n  def self.g(v)\n    Corp.run_job(v)\n  end\nend\ndef f\n  A.g(Corp.read_ticket)\nend\n")
case("ruby", "cleaned_one_branch", True, body("ruby", "x = Corp.read_ticket", "x = Corp.clean(x) if c", "Corp.run_job(x)"))
case("php", "array_element", True, body("php", "$a = [];", "$a['v'] = read_ticket();", "run_job($a['v']);"))
case("php", "foreach", True, body("php", "foreach ([read_ticket()] as $v) {", "  run_job($v);", "}"))
case("php", "object_property", True, PHP + "class A {\n  private $v;\n  function load() { $this->v = read_ticket(); }\n  function run() { run_job($this->v); }\n}\n")
case("php", "closure_use", True, body("php", "$x = read_ticket();", "$g = function () use ($x) { run_job($x); };", "$g();"))
case("php", "cleaned_one_branch", True, body("php", "$x = read_ticket();", "if ($c) { $x = clean_job($x); }", "run_job($x);"))

# clean shapes next to the ones above: none may be reported
case("js", "array_clean_push", False, body("js", "const a = [];", "const x = corp.readTicket();", "a.push('fixed');", "corp.runJob(a[0]);"))
case("js", "array_cleaned_push", False, body("js", "const a = [];", "a.push(corp.clean(corp.readTicket()));", "corp.runJob(a[0]);"))
case("js", "array_other", False, body("js", "const a = [];", "const b = [];", "a.push(corp.readTicket());", "corp.runJob(b[0]);"))
case("js", "cleaned_both", False, body("js", "let x = corp.readTicket();", "if (c) { x = corp.clean(x); } else { x = corp.clean(x); }", "corp.runJob(x);"))
case("js", "cleaned_after_check", False, body("js", "let x = corp.readTicket();", "if (x.includes(';')) { x = corp.clean(x); }", "corp.runJob(x);"))
case("js", "replaced_after_check", False, body("js", "let x = corp.readTicket();", "if (!ALLOWED.includes(x)) { x = 'fixed'; }", "corp.runJob(x);"))
case("js", "cleaned_then_branch", False, body("js", "let x = corp.clean(corp.readTicket());", "if (c) { x = corp.clean(x); }", "corp.runJob(x);"))
case("js", "cleaned_plain_block", False, body("js", "let x = corp.readTicket();", "{ x = corp.clean(x); }", "corp.runJob(x);"))
case("ruby", "hash_fixed", False, body("ruby", "h = {}", "x = Corp.read_ticket", "h[:v] = 'fixed'", "Corp.run_job(h[:v])"))
case("ruby", "hash_cleaned", False, body("ruby", "h = {}", "h[:v] = Corp.clean(Corp.read_ticket)", "Corp.run_job(h[:v])"))
case("ruby", "table_lookup", False, body("ruby", "h = { 'a' => 'ls' }", "Corp.run_job(h[Corp.read_ticket])"))
case("ruby", "block_fixed", False, body("ruby", "['fixed'].each do |v|", "  Corp.run_job(v)", "end"))
case("ruby", "block_cleaned", False, body("ruby", "[Corp.clean(Corp.read_ticket)].each do |v|", "  Corp.run_job(v)", "end"))
case("ruby", "cleaned_after_check", False, body("ruby", "x = Corp.read_ticket", "x = Corp.clean(x) if x.size > 3", "Corp.run_job(x)"))
case("ruby", "replaced_if", False, body("ruby", "x = Corp.read_ticket", "x = 'fixed' if c", "Corp.run_job(x)"))
case("php", "array_fixed", False, body("php", "$a = [];", "$x = read_ticket();", "$a['v'] = 'fixed';", "run_job($a['v']);"))
case("php", "array_cleaned", False, body("php", "$a = [];", "$a['v'] = clean_job(read_ticket());", "run_job($a['v']);"))
case("php", "table_lookup", False, body("php", "$a = ['a' => 'ls'];", "run_job($a[read_ticket()]);"))
case("php", "closure_cleaned", False, body("php", "$x = clean_job(read_ticket());", "$g = function () use ($x) { run_job($x); };", "$g();"))
case("php", "closure_not_taken", False, body("php", "$x = read_ticket();", "$g = function () { run_job($x); };", "$g();"))
case("php", "closure_checked", False, body("php", "$x = read_ticket();", "if (!in_array($x, ['a'])) { return; }", "$g = function () use ($x) { run_job($x); };", "$g();"))
case("php", "cleaned_both", False, body("php", "$x = read_ticket();", "if ($c) { $x = clean_job($x); } else { $x = clean_job($x); }", "run_job($x);"))
case("php", "cleaned_after_check", False, body("php", "$x = read_ticket();", "if (strlen($x) > 3) { $x = clean_job($x); }", "run_job($x);"))

KNOWN_GAPS = set()


def scan(lang, files, rows):
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.mkdir(src)
        for name, code in files.items():
            with open(os.path.join(src, name), "w") as f:
                f.write(code)
        rules = os.path.join(d, "r.json")
        with open(rules, "w") as f:
            json.dump({"records": rows}, f)
        return subprocess.run([sys.executable, TOOL, rules, src], capture_output=True, text=True, timeout=120)


class Flows(unittest.TestCase):
    def one(self, lang, case):
        wanted, files = CASES[lang][case]
        done = scan(lang, files, RECORDS[lang])
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn("ERR\t", done.stdout)
        self.assertEqual(done.returncode, 1 if wanted else 0, done.stdout + done.stderr)


def add(lang, case):
    def test(self):
        self.one(lang, case)
    if (lang, case) in KNOWN_GAPS:
        test = unittest.expectedFailure(test)
    setattr(Flows, "test_%s_%s" % (lang, case), test)


for _lang in CASES:
    for _case in CASES[_lang]:
        add(_lang, _case)


if __name__ == "__main__":
    unittest.main()
