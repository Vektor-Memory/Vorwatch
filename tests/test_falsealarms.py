"""python test_falsealarms.py - common false alarms from scans of open-source projects stay quiet; the real shapes stay found.

Each case writes one file and runs the language follower on it. "-maybe" results count here too, because these
shapes used to be reported as -maybe (extra tier) and are not risky calls at all."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("fa" + name.replace("-", "_"), os.path.join(BIN, "vorwatch-" + name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def rules(mod, name, text):
    with tempfile.TemporaryDirectory() as root:
        path = os.path.join(root, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return {rule for rule, _, _ in mod.Flow(mod.Project(root)).scan_file(path, text)}


class FalseAlarms(unittest.TestCase):
    def test_php_assert_expression_is_not_code(self):
        php = load("phpflow")
        quiet = "<?php\nfunction f($a) {\n    assert($a instanceof Foo);\n    assert($a !== null, 'msg ' . $a);\n    assert(is_string($a));\n}\n"
        self.assertFalse({r for r in rules(php, "a.php", quiet) if r.startswith("code")})
        loud = "<?php\n$x = $_GET['x'];\nassert($x);\neval($x);\n"
        self.assertIn("code", rules(php, "b.php", loud))

    def test_ruby_eval_with_block_is_not_code(self):
        rb = load("rbflow")
        quiet = "def make(base, &block)\n  base.class_eval(&block)\n  base.instance_eval { binding }\n  base.instance_exec(base, &block)\nend\n"
        self.assertFalse({r for r in rules(rb, "a.rb", quiet) if r.startswith("code")})
        loud = "def make(base, text)\n  base.class_eval(text)\nend\n"
        self.assertTrue({r for r in rules(rb, "b.rb", loud) if r.startswith("code")})

    def test_go_terminal_writer_is_not_a_page(self):
        go = load("goflow")
        quiet = 'package p\nimport ("fmt"; "io")\nfunc usage(w io.Writer, s string) {\n\tfmt.Fprintf(w, "%s", s)\n\tw.Write([]byte(s))\n}\n'
        self.assertFalse({r for r in rules(go, "a.go", quiet) if r.startswith("xss")})
        loud = ('package p\nimport ("fmt"; "net/http")\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
                '\tfmt.Fprintf(w, "<b>%s", r.FormValue("n"))\n}\n')
        self.assertIn("xss", rules(go, "b.go", loud))

    def test_go_json_output_is_not_html(self):
        go = load("goflow")
        quiet = ('package p\nimport ("encoding/json"; "net/http")\nfunc h(w http.ResponseWriter, v any) {\n'
                 '\tb, _ := json.Marshal(v)\n\tw.Write(b)\n}\n')
        self.assertFalse({r for r in rules(go, "a.go", quiet) if r.startswith("xss")})

    def test_sample_paths(self):
        vwp = load("pcommon")
        for p in ("tests/a.py", "Tests/A.php", "src/jvmTest/x.kt", "docs/a.md", "README.md", "examples/a/index.js", "src/FooTest.java"):
            self.assertTrue(vwp.NONPROD_PATH.search(p), p)
        for p in ("src/main/Audit.java", "lib/latest/a.js", "app/contest.py", "src/attest/x.go"):
            self.assertFalse(vwp.NONPROD_PATH.search(p), p)
        self.assertTrue(vwp.MADE_UP.search("xoxp-XXXXXXXXXX-XXXX"))
        self.assertFalse(vwp.MADE_UP.search('KEY = "%s"' % ("AIza" + "Sy" + "Q7r" * 11)))  # not a real key

    def test_first_party_tag_is_extra_tier(self):
        ci = load("cicheck")
        self.assertIn("pin-1p", [k for k, _ in ci.workflow("  - uses: actions/checkout@v4\n")])
        self.assertIn("pin-3p", [k for k, _ in ci.workflow("  - uses: someone/thing@v1\n")])


if __name__ == "__main__":
    unittest.main()
