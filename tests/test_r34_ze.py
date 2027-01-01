#!/usr/bin/env python3
"""ze: review fixes to the r34 changes: PHP false alarms, guessed names, GitHub verification depth, Referer rules.
Invented names, no network."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_r34_zc as zc          # noqa: E402  (reach, label, adv)


def load(name):
    loader = importlib.machinery.SourceFileLoader("vw_ze_" + name, os.path.join(HERE, "..", "bin", "vorwatch-" + name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php, domain, block = load("phpflow"), load("domain"), load("block")


def rules(body):
    return {r for r, *_ in php.scan_text("<?php\n" + body)}


class Php(unittest.TestCase):
    def quiet(self, body, rule="sql"):
        self.assertNotIn(rule, rules(body), body)

    def found(self, body, rule="sql"):
        self.assertIn(rule, rules(body), body)

    def test_quote_opened_before_append(self):
        head = "$v = addslashes($_GET['a']);\n$q = \"SELECT * FROM t WHERE n = '\";\n"
        self.quiet(head + "$q .= $v . \"'\";\n$db->query($q);")
        self.found(head + "$q .= \"' AND id=\" . $v;\n$db->query($q);")

    def test_message_quoted_later(self):
        self.quiet("$n = addslashes($_POST['n']);\n$msg = 'Hello ' . $n;\n$db->query(\"INSERT INTO log VALUES ('$msg')\");")
        self.found("$n = addslashes($_POST['n']);\n$msg = 'Hello ' . $n;\n$db->query(\"SELECT * FROM t WHERE id=\" . $msg);")

    def test_comment_apostrophe(self):
        self.quiet("$v = addslashes($_GET['a']);\n$db->query(\"SELECT * /* user's */ FROM t WHERE a='$v'\");")
        self.found("$v = addslashes($_GET['a']);\n$db->query(\"SELECT * /* user's */ FROM t WHERE a=$v\");")

    def test_number_map_then_closure(self):
        self.quiet("$ids = array_map('intval', $_POST['ids']);\narray_walk($ids, function($i) use ($db){ "
                   "$db->query('DELETE FROM t WHERE id=' . $i); });")
        self.found("$ids = array_map('trim', $_POST['ids']);\narray_walk($ids, function($i) use ($db){ "
                   "$db->query('DELETE FROM t WHERE id=' . $i); });")

    def test_getters(self):
        self.quiet("function f($request){ echo $request->getContentLength(); }", "xss")
        self.quiet("function f($request){ echo $request->getContentType(); }", "xss")
        self.quiet("function f($request){ include $request->getDataDir() . '/x.php'; }", "include")
        self.quiet("function f($req){ file_get_contents($req->getInputPath()); }", "file")
        sent = "$request = new \\GuzzleHttp\\Psr7\\Request('GET', 'https://api.example.com');\n"
        self.quiet(sent + "echo $request->getHeaderLine('Accept');\necho $request->getBody();", "xss")
        self.found("function f($request){ echo $request->getHeaderLine('Accept'); }", "xss")
        self.found("function f($request){ echo $request->getParsedBody()['a']; }", "xss")


class Guess(unittest.TestCase):
    def test_safe_replacement(self):
        a = zc.adv("`zorblib.load()` is unsafe. Use `zorblib.safe_load()` instead.")
        got = zc.label("PyPI", {"a.py": "import zorblib\nzorblib.safe_load(x)\n"}, a)
        self.assertNotIn("seen: zorblib", got[1])
        got = zc.label("PyPI", {"a.py": "import zorblib\nzorblib.load(x)\n"}, a)
        self.assertIn("affected function seen: zorblib.load", got[1])
        g = zc.reach.guessed_functions(zc.adv("`unpack()` is bad; please use `unpack_checked()`."), "zorblib")
        self.assertEqual(g, ["unpack"])

    def test_generic_names(self):
        for eco, file, text in (("RubyGems", "a.rb", "require 'zorblib'\nFile.open(x)\n"),
                                ("Maven", "A.java", "import com.thoughtworks.xstream.XStream;\nclass A { void f() { in.open(); } }\n")):
            got = zc.label(eco, {file: text}, zc.adv("Traversal when `open()` is given a path."))
            self.assertNotIn("affected function seen", got[1], eco)


class Domain(unittest.TestCase):
    def test_one_label_below(self):
        old, env = domain.txt_values, os.environ.get("VORWATCH_HOSTING_OWNER")
        domain.txt_values, os.environ["VORWATCH_HOSTING_OWNER"] = lambda n: ["x"], "github:me"
        try:
            kept = lambda n: domain.kept_by_service(n, "me.github.io", ["mine.example"])
            self.assertTrue(kept("mine.example"))
            self.assertTrue(kept("a.mine.example"))
            self.assertEqual(kept("deep.a.mine.example"), "")
        finally:
            domain.txt_values = old
            os.environ.pop("VORWATCH_HOSTING_OWNER")
            if env is not None:
                os.environ["VORWATCH_HOSTING_OWNER"] = env


class Referer(unittest.TestCase):
    def test_local_page_address(self):
        r = block.Rule("/a/{any}", ["ssrf"], ["GET"], place="referer")
        for v in ("http://localhost:3000/app", "http://10.1.2.3/intranet"):
            self.assertFalse(r.fits(v), v)
        self.assertTrue(r.fits("https://a.example/?u=http://10.1.2.3/"))
        self.assertTrue(block.Rule("/a/{any}", ["ssrf"], ["GET"], place="header:X-Callback").fits("http://10.1.2.3/"))


if __name__ == "__main__":
    unittest.main()
