"""vorwatch-goflow, -phpflow, -rbflow: self-tests, follower cases, tiers and the wiring. Our own samples."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
PKG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".")
BIN = os.path.join(PKG, "bin")
NAMES = ("vorwatch-flowcore", "vorwatch-goflow", "vorwatch-phpflow", "vorwatch-rbflow")


def load(name):
    loader = importlib.machinery.SourceFileLoader("t_" + name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


GO, PHP, RB = load("vorwatch-goflow"), load("vorwatch-phpflow"), load("vorwatch-rbflow")


def rules(module, text):
    return {r for r, _ in module.scan_text(text)}


class Followers(unittest.TestCase):
    def test_self_tests(self):
        for m in (GO, PHP, RB):
            self.assertIsNone(m.self_test())

    def test_go_closure_and_chain(self):
        text = ('func s() {\nh := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {\nt := "https://" + req.Host\n'
                'http.Redirect(w, req, t, 302)\n})\n}\n')
        self.assertIn(("redirect", 4), GO.scan_text(text))
        self.assertIn("sql", rules(GO, 'func f(req *http.Request) {\nq := "a=" + req.FormValue("a")\ndb.Model(x).\n  Where(q).\n  Select()\n}\n'))

    def test_go_not_a_database(self):
        self.assertEqual(rules(GO, 'func f(p string) {\nsshClient.Exec(fmt.Sprintf("sh %s", p))\n}\n'), set())

    def test_not_traced_is_maybe(self):
        self.assertEqual(rules(PHP, "<?php function f($c) { system($c); }"), {"command-maybe"})
        self.assertEqual(rules(RB, "def f(c)\n  system(c)\nend\n"), {"command-maybe"})

    def test_php_route_and_property(self):
        self.assertIn("sql", rules(PHP, "<?php Route::get('a', function($n) {\n DB::raw(\"select $n\");\n});"))
        self.assertIn("file", rules(PHP, "<?php function f($request) { readfile($request->path); }"))

    def test_ruby_safe_forms(self):
        for text in ("def a\n  User.where(user_id: params[:id])\nend\n", "def a\n  params = 'x=1'\n  system(\"run #{params}\")\nend\n",
                     "def a\n  redirect_to \"/x\"\n  render plain: params[:n]\nend\n"):
            self.assertFalse({r for r in rules(RB, text) if not r.endswith("-maybe")}, text)

    def test_ruby_parameterised_finders(self):
        for line in ("User.find(params[:id])", "a.users.find params[:id]", "User.find_by!(token: params[:t], id: params[:id])",
                     "User.find_or_create_by!(name: params[:n])", "User.where.not(id: params[:id])",
                     "User.where.not(id: nil).where('a = ?', params[:a])", "User.find_by!(\n    slug: params[:s]\n  )"):
            self.assertNotIn("sql", rules(RB, "def a\n  %s\nend\n" % line), line)
        for line in ('User.find_by("n = \'#{params[:n]}\'")', 'User.find_by!("n = \'#{params[:n]}\'")', "User.find_by!(params[:q])",
                     'User.where.not("n = \'#{params[:n]}\'")', 'User.find(:all, :conditions => "n = \'#{params[:n]}\'")',
                     'User.where("n = " + params[:n])', "User.where(params[:q])", 'User.find("#{params[:q]}")'):
            self.assertIn("sql", rules(RB, "def a\n  %s\nend\n" % line), line)

    def test_broken_input(self):
        for m in (GO, PHP, RB):
            for text in ("", "(((((", '"unterminated', "}}}}\n)\n", "\x00\xff" * 50, "a = \n" * 2000):
                m.scan_text(text)


class Wiring(unittest.TestCase):
    def test_followed_from_code_check(self):
        more, coderules = load("vorwatch-coderules-more"), load("vorwatch-coderules")
        cases = (("go", "goflow", "a.go", 'func f(r *http.Request) {\nos.Open(r.FormValue("p"))\n}\n'),
                 ("php", "phpflow", "a.php", "<?php\nsystem($_GET['c']);\n"),
                 ("ruby", "rbflow", "a.rb", "def f\n  send_file params[:p]\nend\n"))
        with tempfile.TemporaryDirectory() as tmp:
            for lang, name, filename, text in cases:
                self.assertEqual(more.FOLLOWERS[lang][0], name)
                reader = more.Followed(name)
                self.assertIsNone(reader.problem)
                got = reader.findings(tmp, os.path.join(tmp, filename), text, more.scan_text(text, lang, []), lang)
                self.assertEqual(len(got), 1, got)
                self.assertEqual(coderules.tier(got[0][0], got[0][1], got[0][3], text.split("\n")), "default")
        self.assertEqual(coderules.tier("a.php", 1, "x [php-command-maybe]", ["x"]), "extra")

    def test_packaged(self):
        with open(os.path.join(PKG, "install.sh"), encoding="utf-8") as f:
            install = f.read()
        with open(os.path.join(PKG, "package.json"), encoding="utf-8") as f:
            package = json.load(f)
        for name in NAMES:
            self.assertIn(" %s " % name, install)
            self.assertIn("bin/" + name, package["files"])
            self.assertIn("bin/" + name, package["scripts"]["postinstall"])


if __name__ == "__main__":
    unittest.main()
