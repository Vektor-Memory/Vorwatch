"""python tests/test_patterns.py - the added pattern syntax for your own rules (vorwatch-patterns)."""
import importlib.machinery
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")


def load(name, file):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, file))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


cr = load("cr", "vorwatch-coderules")
Rule = load("vwpat", "vorwatch-patterns").build(vars(cr))
failed = 0


def check(name, ok, got=""):
    global failed
    failed += not ok
    print(("pass  " if ok else "FAIL  ") + name + ("" if ok else " %s" % (got,)))


def rule(lang="py", **more):
    return Rule(dict({"id": "t", "message": "m", "languages": [lang]}, **more))


def lines(pattern, code, lang="py", **more):
    return rule(lang, pattern=pattern, **more).lines(code, lang)


def same(name, want, got):
    check(name, got == want, got)


# existing word and symbol rules behave as before
for pattern, code, lang in (("f($X)", "f(a)\nf(a, b)\nm.f(c)", "py"), ("f(...)", "f()\nf(a, (b, c))", "py"),
                            ("$X = $X", "a = a\na = b", "py"), ("eval(...)", "// eval(a)\neval(c)", "js"),
                            ('h("md5")', "h('md5')\nh('sha1')", "py"), ("eval", "x = eval\n", "py")):
    old = cr.Rule({"id": "t", "message": "m", "languages": [lang], "pattern": pattern}).lines(code, lang)
    same("as before: " + pattern, old, lines(pattern, code, lang))
with open(os.path.join(HERE, "..", "docs", "custom-rules-example.json"), encoding="utf-8") as f:
    for data in json.load(f)["rules"]:
        for example in data["tests"]["match"] + data["tests"]["clean"]:
            lang = data["languages"][0]
            same("example rule %s: %r" % (data["id"], example), cr.Rule(data).lines(example, lang), Rule(data).lines(example, lang))

# several arguments
same("$...A repeats", [1], lines("same(f($...A), g($...A))", "same(f(1, 2), g(1, 2))\nsame(f(1), g(2))"))
same("$...A may be empty", [1, 2], lines("f($X, $...R)", "f(a)\nf(a, b, c)\nf()"))

# statements in order
leak = dict(pattern="$F = open(...)\n...\nsend($F)")
same("later statement in the block", [2], rule(**leak).lines("def a():\n    f = open(p)\n    x = 1\n    send(f)\n", "py"))
same("not across blocks", [], rule(**leak).lines("def a():\n    f = open(p)\ndef b():\n    send(f)\n", "py"))
same("same name later", [], rule(**leak).lines("f = open(p)\nsend(g)\n", "py"))
closed = dict(pattern="$F = open(...)", **{"not": "$F = open(...)\n...\n$F.close()"})
same("closed is not reported", [], rule(**closed).lines("def a():\n    f = open(p)\n    f.close()\n", "py"))
same("not closed is reported", [1], rule(**closed).lines("g = open(p)\nf.close()\n", "py"))
same("braces end a block", [1], lines("lock($L);\n...\nwait();", "f(){ lock(a); x(); wait(); }\ng(){ lock(b); }\nh(){ wait(); }", "c"))

# inside and not-inside
loop = dict(pattern="db.query(...)", inside="for $X in $Y:")
same("inside a python block", [3], rule(**loop).lines("db.query(a)\nfor i in ids:\n    db.query(i)\ndb.query(b)\n", "py"))
same("inside braces", [2], lines("q()", "while (x)\n{ q(); }\nq();", "js", inside="while (...)"))
same("inside shares names", [2], lines("free($P)", "void f(char *a) {\n free(a);\n free(b);\n}", "c", inside="void f(char *$P)"))
same("not-inside", [3], lines("run($X)", "with sandbox():\n    run(a)\nrun(b)\n", **{"not-inside": "with sandbox():"}))
same("not-inside a call", [2], lines("danger()", "safe(danger())\ndanger()", "js", **{"not-inside": "safe(...)"}))

# has
same("has", [1], lines("q($SQL)", "q('a' + request.args['x'])\nq('a')", has={"$SQL": "request.args"}))
same("has needs one of", [1, 2], lines("q($S)", "q(a.body)\nq(b.query)\nq(c)", "js", has={"$S": ["$R.body", "$R.query"]}))

# per language
both = rule("py", languages=["py", "js"], **{"for": {"py": {"pattern": "os.system($C)"}, "js": {"pattern": "exec($C)"}}})
same("python pattern", [1], both.lines("os.system(c)\nexec(c)", "py"))
same("js pattern", [2], both.lines("os.system(c)\nexec(c)", "js"))

for bad in ({"pattern": "..."}, {"pattern": "f("}, {"pattern": "$...A"}, {"extra": 1}, {"has": {"$Y": "a"}},
            {"inside": 3}, {"for": {"go": {"pattern": "f()"}}}, {"for": {"py": {"severity": "LOW"}}}):
    try:
        rule(**dict({"pattern": "f($X)"}, **bad))
        check("refuses %s" % bad, False)
    except ValueError:
        check("refuses %s" % bad, True)

try:
    lines("a($...A, $...B, $...C, z)\n...\nb()", "a(%s)\n" % ", ".join("x" * 150) * 40)
    check("cost is bounded", True)
except cr.Spent:
    check("cost is bounded", True)

print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
