"""Safe code that was reported: a check that ends in abort(), a checked or fixed value in JavaScript, a name cut to its
last part, a bound Swift value, and room made with malloc. Each has a twin that must still be reported."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


cr, more = load("vorwatch-coderules"), load("vorwatch-coderules-more")


def py(body):
    return "from flask import request, abort\nimport requests\ndef f():\n    u = request.args['u']\n" + body


def js(body):
    return "const HOSTS = new Set(['a.example']);\nconst SORTS = ['name', 'date'];\nfunction h(req, res) {\n" + body + "}\n"


PATH = "  const p = path.resolve(ROOT, req.query.p);\n  %s\n  fs.createReadStream(p);\n"
URL = "  const u = new URL(req.query.u);\n  %s\n  fetch(u);\n"
GO = "  const to = String(req.query.to);\n  %s\n  res.redirect(to);\n"
SORT = "  const s = %s;\n  db.query(`select * from t order by ${s}`);\n"

# (language or file, rule, safe, still reported)
CASES = [
    ("a.py", "ssrf", py("    if not u.startswith('https://a.example/'):\n        abort(400)\n    requests.get(u)\n"),
     py("    if not u.startswith('https://a.example/'):\n        print(400)\n    requests.get(u)\n")),
    ("a.js", "pathtraver", js(PATH % "if (!p.startsWith(ROOT + path.sep)) return res.sendStatus(403);"),
     js(PATH % "if (!p.startsWith(ROOT)) return res.sendStatus(403);")),
    ("a.js", "pathtraver", js("  res.sendFile(req.query.n, { root: ROOT });\n"), js("  res.sendFile(req.query.n, { maxAge: 1 });\n")),
    ("a.js", "ssrf", js(URL % "if (u.protocol !== 'https:' || !HOSTS.has(u.hostname)) return res.sendStatus(400);"),
     js(URL % "if (u.protocol !== 'https:') return res.sendStatus(400);")),
    ("a.js", "redirect", js(GO % "if (!to.startsWith('/') || to.startsWith('//')) return res.redirect('/');"),
     js(GO % "if (!to.startsWith('/')) return res.redirect('/');")),
    ("a.js", "sqli", js(SORT % "SORTS.includes(req.query.s) ? req.query.s : 'name'"),
     js(SORT % "SORTS.includes(req.query.other) ? req.query.s : 'name'")),
    ("swift", "sql", 'let a = req.query["a"]\ntry await db.raw("select \\(bind: a)").run()',
     'let a = req.query["a"]\ntry await db.raw("select \\(bind: a) \\(a)").run()'),
    ("kotlin", "file", '@GetMapping\nfun f(@RequestParam a: String) {\n  File("/srv", File(a).name).readText()\n}',
     '@GetMapping\nfun f(@RequestParam a: String) {\n  File("/srv", File(a).path).readText()\n}'),
    ("rust", "file", "async fn h(Query(q): Query<P>) {\n    let n = Path::new(&q).file_name();\n    std::fs::read(n);\n}",
     "async fn h(Query(q): Query<P>) {\n    let n = Path::new(&q);\n    std::fs::read(n);\n}"),
    ("c", "buffer", "int main(int c, char **argv) {\n  char *d = malloc(strlen(argv[1]) + 1);\n  strcpy(d, argv[1]);\n}",
     "int main(int c, char **argv) {\n  char *d = malloc(strlen(argv[0]) + 1);\n  strcpy(d, argv[1]);\n}"),
]


def rules(where, code):
    if where.startswith("a."):
        return {f[0] for f in cr.check_file("/x/" + where, code)}
    return {r for r, _ in more.scan_text(code, where)}


class Guards(unittest.TestCase):
    def test_safe(self):
        for where, rule, safe, _ in CASES:
            with self.subTest(code=safe):
                self.assertNotIn(rule, rules(where, safe))

    def test_still_flagged(self):
        for where, rule, _, bad in CASES:
            with self.subTest(code=bad):
                self.assertIn(rule, rules(where, bad))


if __name__ == "__main__":
    unittest.main()
