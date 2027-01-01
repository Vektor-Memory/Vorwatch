"""python tests/test_userrules.py - your own rules: patterns, "rules test" and "rules run"."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "bin", "vorwatch-coderules")
loader = importlib.machinery.SourceFileLoader("cr", TOOL)
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("cr", loader))
loader.exec_module(cr)
failed = 0


def check(name, ok, got=""):
    global failed
    failed += not ok
    print(("pass  " if ok else "FAIL  ") + name + ("" if ok else " %s" % (got,)))


def lines(pattern, code, lang="py", **more):
    return cr.Rule(dict({"id": "t", "message": "m", "languages": [lang], "pattern": pattern}, **more)).lines(code, lang)


check("arguments across lines", lines("f($X)", "\nf(\n  a + b\n)") == [2])
check("one expression only", lines("f($X)", "f(a, b)") == [])
check("... takes the rest", lines("f(...)", "f()\nf(a, (b, c))") == [1, 2])
check("... before and after", lines("g(..., v=False, ...)", "g(v=False)\ng(1, v=False, t=2)\ng(v=True)") == [1, 2])
check("same name, same code", lines("$X = $X", "a = a\na = b") == [1])
check("method is not the function", lines("eval(...)", "m.eval()\neval(x)") == [2])
check("method by metavariable", lines("$O.eval(...)", "a.b.eval()") == [1])
check("strings and comments are not code", lines("eval(...)", "s = 'eval(x)'\n# eval(x)") == [])
check("js comments", lines("eval(...)", "// eval(a)\n/* eval(b) */\neval(c)", "js") == [3])
check("any string", lines('h("...")', "h('a')\nh(a)") == [1])
check("exact string, either quote", lines('h("md5")', "h('md5')\nh('sha1')") == [1])
check("where", lines("f($X)", "f(abc)\nf(1)", where={"$X": "^a"}) == [1])
check("unbalanced code does not crash", lines("f(...)", "f((((\n)") == [])

for bad in ({"pattern": "..."}, {"pattern": "f("}, {"severity": "BAD"}, {"languages": ["x"]}, {"extra": 1}, {"where": {"$Y": "a"}}):
    try:
        cr.Rule(dict({"id": "t", "message": "m", "languages": ["py"], "pattern": "f($X)"}, **bad))
        check("refuses %s" % bad, False)
    except ValueError:
        check("refuses %s" % bad, True)


def tool(*args):
    return subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True, timeout=60)


example = os.path.join(HERE, "..", "docs", "custom-rules-example.json")
r = tool("rules", "test", example)
check("the documented examples pass", r.returncode == 0 and "3 rule(s), 0 failed" in r.stdout, r.stdout + r.stderr)
with tempfile.TemporaryDirectory() as t:
    wrong = os.path.join(t, "wrong.json")
    with open(wrong, "w") as f:
        json.dump({"rules": [{"id": "w", "message": "m", "languages": ["py"], "pattern": "f()", "tests": {"match": ["g()"]}}]}, f)
    r = tool("rules", "test", wrong)
    check("a failing example fails", r.returncode == 1 and "not found" in r.stdout, r.stdout)
    check("not a rule file", tool("rules", "test", os.path.join(t, "none.json")).returncode == 2)
    with open(os.path.join(t, "a.py"), "w") as f:
        f.write("import yaml\nyaml.load(x)\n")
    r = tool("rules", "run", example, t)
    check("rules run reports file and line", r.returncode == 0 and "a.py:2" in r.stdout and "[rule py-yaml-load]" in r.stdout, r.stdout + r.stderr)

    al = importlib.machinery.SourceFileLoader("vwa", os.path.join(os.path.dirname(TOOL), "vorwatch-appscan"))
    ap = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwa", al))
    al.exec_module(ap)
    scan = ap.Scan(60, 1000)
    ap.check_custom(scan, [t], example)
    check("the app scan runs your rules", any(f[2].endswith("a.py:2") and "[rule py-yaml-load]" in f[3] and f[1] == "HIGH" for f in scan.finds),
          (scan.finds, scan.errors))
    scan = ap.Scan(60, 1000)
    ap.check_custom(scan, [t], wrong + ".missing")
    check("a bad rule file is reported", not scan.finds and "not run" in scan.errors[0][1], scan.errors)

check("built-in rules still pass their self-test", cr.self_test() is None, cr.self_test())
print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
