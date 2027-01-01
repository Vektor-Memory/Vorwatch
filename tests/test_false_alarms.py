"""Ordinary safe code stays quiet; the unsafe twin is still reported."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


RULES, PHP = load("vorwatch-coderules"), load("vorwatch-phpflow")
FLASK = "from flask import Flask, request, send_file, send_from_directory\napp = Flask(__name__)\n@app.route('/f/<path:name>')\ndef f(name):\n    return %s\n"
JS = "app.get('/i/:id', async (req, res) => {\n  const id = %s;\n  await db.query(`SELECT * FROM items WHERE id = ${id}`);\n});\n"
H = "<?php\nfunction h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }\n"


class FalseAlarms(unittest.TestCase):
    def rules(self, name, text):
        return [r for r, _, _ in RULES.check_file(name, text)]

    def test_flask_file_answer(self):
        self.assertNotIn("xss", self.rules("a.py", FLASK % "send_from_directory('/srv/u', name)"))
        self.assertIn("xss", self.rules("a.py", FLASK % "'<p>' + name"))
        self.assertTrue(self.rules("a.py", FLASK % "send_file(name)"))

    def test_number_parse_int(self):
        self.assertNotIn("sqli", self.rules("s.js", JS % "Number.parseInt(req.params.id, 10)"))
        self.assertIn("sqli", self.rules("s.js", JS % "req.params.id"))

    def test_fixed_choice(self):
        js = "app.get('/l', async (req, res) => {\n  const d = %s;\n  await db.query('SELECT * FROM t ORDER BY n ' + d);\n});\n"
        self.assertNotIn("sqli", self.rules("s.js", js % "req.query.d === 'x' ? 'DESC' : 'ASC'"))
        self.assertIn("sqli", self.rules("s.js", js % "req.query.d ? req.query.d : 'ASC'"))

    def test_fixed_choice_template(self):
        js = "app.get('/l', async (req, res) => {\n  const d = %s;\n  await db.query(`SELECT * FROM t ORDER BY n ${d}`);\n});\n"
        self.assertNotIn("sqli", self.rules("s.js", js % "req.query.d === 'x' ? 'DESC' : 'ASC'"))
        self.assertIn("sqli", self.rules("s.js", js % "req.query.d === 'x' ? req.query.d : 'ASC'"))

    def kinds(self, text):
        return str(PHP.scan_text(text))

    def test_php_cast_in_parentheses(self):
        q = "<?php\n$p = %s;\n$db->query('SELECT * FROM t LIMIT 10 OFFSET ' . $p * 10);\n"
        self.assertNotIn("sql", self.kinds(q % "(int)($_GET['p'] ?? 0)"))
        self.assertIn("sql", self.kinds(q % "($_GET['p'] ?? 0)"))

    def test_php_own_escaper(self):
        self.assertNotIn("xss", self.kinds(H + "echo '<p>' . h($_GET['q']) . '</p>';\n"))
        self.assertIn("xss", self.kinds(H + "echo '<p>' . $_GET['q'] . '</p>';\n"))
        self.assertIn("xss", self.kinds("<?php\nfunction h($s) { return $s; }\necho h($_GET['q']);\n"))


if __name__ == "__main__":
    unittest.main()
