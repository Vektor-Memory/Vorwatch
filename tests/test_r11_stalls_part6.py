"""Round 11 stalls: small crafted files that held one pattern for minutes, and the same rules on normal files.
Go weak random numbers (18 KB file: 101 s, 36 KB: past the 240 s scan limit), a Java file of many "x = null;" lines
(193 KB: 111 s) and a PHP line of "[" (42 KB: 13 s). The old patterns are kept here to check the new code agrees."""
import importlib.machinery
import importlib.util
import multiprocessing
import os
import random
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
LIMIT = 8
failed = 0


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


if "fork" not in multiprocessing.get_all_start_methods():
    print("SKIP: the time limit needs a forked process, which this system does not have")
    sys.exit(0)


def report(name, ok, got=""):
    global failed
    failed += not ok
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)), flush=True)


def quick(name, work):
    """work() in a forked process, stopped at the limit: one long pattern match holds the interpreter until it ends"""
    t, proc = time.time(), multiprocessing.get_context("fork").Process(target=work, daemon=True)
    proc.start()
    proc.join(LIMIT)
    slow = proc.is_alive()
    if slow:
        proc.kill()
        proc.join()
    report("%s (%.1f s)" % (name, time.time() - t), not slow and proc.exitcode == 0, "over %d s" % LIMIT if slow else "exit %s" % proc.exitcode)


more, java, php, triage = [load("vorwatch-" + n) for n in ("coderules-more", "javaflow", "phpflow", "triage")]

# ---- Go: math/rand used for a secret
go_slow = 'package main\n' + 'import "math/rand"\n' * 300 + 'func main() {\n' + 'token=' * 5000 + '\n}\n'
quick("Go, many math/rand imports and a long line of token=", lambda: more.scan_text(go_slow, "go"))
real = 'package main\nimport "math/rand"\nfunc tok() int {\n    token := rand.Int()\n    return token\n}\n'
report("Go, math/rand for a token is still found", ("weakrand", 2) in more.scan_text(real, "go"))
report("Go, with crypto/rand as well it is not", not any(r == "weakrand" for r, _ in
       more.scan_text(real.replace('import "math/rand"', 'import (\n"math/rand"\n"crypto/rand"\n)'), "go")))
report("Go, math/rand for a plain number is not", not any(r == "weakrand" for r, _ in more.scan_text(real.replace("token", "count"), "go")))
report("Go, the padded file with a real use after the padding is found",
       ("weakrand", 2) in more.scan_text(go_slow.replace("\n}\n", "\n    secret := rand.Intn(9)\n}\n"), "go"))
OLD_GO = re.compile(r'"math/rand(?:/v2)?"(?=[\s\S]*?(?i:token|secret|password|nonce|salt|csrf|sessionid)\w*\s*:?=(?!=)[^\n]*\brand\.\w+\()')
OLD_HANDED = re.compile(r"^[ \t]*(\w+)\s*=\s*(?:0(?:\.0)?[fFdD]?|null)\s*;(?=[\s\S]*?(?:[(,=]\s*\1\s*[,);]|return\s+\1\b))", re.M)
OLD_UNQUOTED = re.compile(r"""\[[^\]\n"'$]*[=<>]\s*(?:\{?\$\w|["']\s*\.\s*\$)""")
rnd = random.Random(11)
toks = ['"math/rand"', '"math/rand/v2"', "token", "myToken", "csrf", "x", "Salt_1", " ", "\n", "=", ":=", "==", "rand.Int()",
        "rand.Read(b)", "crand.Read(", "(", ")", ",", "return ", "a", "b", "null", "0", "0.0f", ";", "\t", "f(a)", "g(b, a)",
        "[", "]", "@n", "$x", "'", '"', ".", "<"]
diff = []
for _ in range(20000):
    t = "".join(rnd.choice(toks) for _ in range(rnd.randint(1, 25)))
    if [m.start() for m in OLD_GO.finditer(t)] != [m.start() for m in getattr(more, "go_weakrand", OLD_GO.finditer)(t)]:
        diff.append(("go", t))
    if bool(OLD_HANDED.search(t)) != bool(java.HANDED.search(t)):
        diff.append(("java", t))
    if bool(OLD_UNQUOTED.search(t)) != bool(php.UNQUOTED.search(t)):
        diff.append(("php", t))
report("the new code agrees with the old patterns on 20000 made-up texts", not diff, diff[:3])

# ---- Java: a local set to null and handed on later
handed = "class A {\n void f() {\n" + "".join("  a%d = null;\n" % i for i in range(12000)) + "}}\n"
quick("Java, 12000 lines of x = null;", lambda: java.HANDED.search(handed))
report("Java, a null handed to a call later is seen", bool(java.HANDED.search("x = null;\nfoo(a, x);\n")))
report("Java, returned later is seen", bool(java.HANDED.search("x = 0;\nreturn x;\n")))
report("Java, used only before it is set is not", not java.HANDED.search("foo(x);\nx = null;\n"))

# ---- PHP: a line of "["
quick("PHP, a line of 42000 [", lambda: php.scan_text("<?php\n$q = $_GET['q'];\n" + "[" * 42000 + "\n"))
report("PHP, an unquoted XPath value is still seen", bool(php.UNQUOTED.search('$x->xpath("//u[@n=$name]");')))
report("PHP, a quoted one is not", not php.UNQUOTED.search('$x->xpath("//u[@n=\'$name\']");'))

# ---- triage: many findings in one file were compared each with each
def finding(line, what="weak hash (MD5 or SHA-1) is used [go-hash]", check="code", tool="vorwatch", ids=(), path="a.go"):
    return {"ids": list(ids), "check": check, "what": what, "path": path, "line": line, "tool": tool, "sev": "LOW", "package": "", "version": ""}


many = [finding(i) for i in range(1, 6001)]
quick("triage, 6000 findings in one file", lambda: triage.merge(many))
groups = triage.merge([finding(3), finding(3, tool="semgrep"), finding(4), finding(0, "looks like it contains AWS access key", "secrets"),
                       finding(9, "looks like it contains AWS access key", "secrets", "gitleaks"), finding(0, "x", "libs", ids=["CVE-1"]),
                       finding(0, "y", "libs", ids=["CVE-1", "GHSA-x"]), finding(5, "y", "libs", ids=["CVE-2"])])
report("triage still joins what is the same and nothing else", sorted(len(g) for g in groups) == [1, 1, 2, 2, 2], [len(g) for g in groups])

# ---- the default path: vorwatch ci on the Go file ends well inside the old time and still reports the use
d = tempfile.mkdtemp()
with open(os.path.join(d, "main.go"), "w") as f:
    f.write(go_slow.replace("\n}\n", "\n    secret := rand.Intn(9)\n}\n"))
t = time.time()
r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), d, "--out", os.path.join(d, "out"), "--fail-on", "MEDIUM"],
                   cwd=d, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=200)
took = time.time() - t
report("vorwatch ci on the crafted Go file: %.0f s, found, gate fails" % took,
       took < 60 and r.returncode == 1 and "weakrand" in r.stdout and "not checked:" not in r.stdout, r.stdout[-600:])

print("%d failed" % failed)
sys.exit(1 if failed else 0)
