"""review fixes: statement-only 'enter', self-quoted SQL text, closure calls, built requests, hostile sizes"""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)


def load(name):
    loader = importlib.machinery.SourceFileLoader("r3_" + name, os.path.join(BIN, "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def scan(body, top=""):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "c.php")
        with open(path, "w", encoding="utf-8") as f:
            f.write("<?php\n%sfunction a($request, $db) {\n%s\n}\n" % (top, body))
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-phpflow"), path], capture_output=True, text=True, timeout=60)
        return sorted({line.split("\t")[1] for line in out.stdout.splitlines() if "\t" in line})


class Php(unittest.TestCase):
    def test_later_branch_keeps_taint(self):
        self.assertIn("file", scan("  if ($f = $_GET['f']) {\n    $f = trim($f);\n  }\n  if ($d) {\n    $f = 'x';\n  }\n  readfile($f);"))

    def test_self_quoted_value(self):
        head = "  $a = addslashes($_GET['a']);\n"
        for code in ("$v = \"'$a'\";", "$v = \"'\" . $a . \"'\";"):
            self.assertEqual(scan(head + "  " + code + "\n  mysqli_query($db, \"SELECT * FROM t WHERE n=\" . $v);"), [], code)
        self.assertIn("sql", scan(head + "  $v = \"x\" . $a;\n  mysqli_query($db, \"SELECT * FROM t WHERE n=\" . $v);"))

    def test_quoting_helper(self):
        top = "function q($v) { return \"'\" . addslashes($v) . \"'\"; }\n"
        self.assertEqual(scan("  mysqli_query($db, \"SELECT * FROM t WHERE n=\" . q($_GET['a']));", top), [])

    def test_call_of_own_closure(self):
        self.assertEqual(scan("  $h = fn($x) => $x . $_GET['a'];\n  $h(1);"), [])
        self.assertIn("code", scan("  $h = $_GET['a'];\n  $h(1);"))

    def test_built_requests(self):
        for made in ("$this->factory->createRequest($method, 'https://api.example/x')", "new Request($method, 'https://api.example/x')"):
            self.assertEqual(scan("  $req = %s;\n  echo $req->getBody();" % made), [], made)

    def test_many_calls_are_not_slow(self):
        for line in ("$fs->copy($u, $v);\n", "$a->get($u);\n"):
            start = time.time()
            scan("use_it();\n" + line * 20000)
            self.assertLess(time.time() - start, 20, line)


class Others(unittest.TestCase):
    def test_hostile_advisory_text(self):
        reach = load("reach")
        for text in ("a" * 20000, "a." * 10000):
            start = time.time()
            reach.guessed_functions({"details": text}, "pkg")
            self.assertLess(time.time() - start, 2)
        self.assertEqual(reach.guessed_functions({"details": "`bad()` is flawed, `good()` is safe"}, "pkg"), ["bad"])

    def test_redacted_header_is_not_seen(self):
        line = b'{"request":{"headers":{"Cookie":["REDACTED"]}}}'
        self.assertIsNone(load("block").header_in(line, "Cookie"))


if __name__ == "__main__":
    unittest.main()
