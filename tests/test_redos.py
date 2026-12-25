"""Every expression CodeQL reported as able to backtrack badly, read from the source and timed on the input it named."""
import ast
import os
import re
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:300])


def patterns(helper, marker):
    """the expressions written in a helper that hold `marker`"""
    with open(os.path.join(BIN, helper), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    found = sorted({n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and marker in n.value})
    check("%s still holds %s" % (helper, marker), bool(found))
    return found


def quick(helper, marker, *inputs, flags=0):
    for pattern in patterns(helper, marker):
        rx = re.compile(pattern, flags)
        for text in inputs:
            start = time.perf_counter()
            rx.search(text)
            took = time.perf_counter() - start
            check("%s %s: %.3f s on %d characters" % (helper, marker, took, len(text)), took < 2, pattern)


def finds(helper, marker, text, flags=0):
    check("%s %s still matches %r" % (helper, marker, text[:50]),
          any(re.search(p, text, flags) for p in patterns(helper, marker)))


N = 2000
BEGIN = "-----BEGIN PRIVATE KEY-----"
BODY = "A" * 40
# the private key expression is two joined literals; take the compiled one
import importlib.machinery
import importlib.util

loader = importlib.machinery.SourceFileLoader("appscan", os.path.join(BIN, "vorwatch-appscan"))
appscan = importlib.util.module_from_spec(importlib.util.spec_from_loader("appscan", loader))
loader.exec_module(appscan)
key = dict(appscan.SECRET_PATTERNS)["private key"]
for text in (BEGIN + "\tVersion:" + "\tCharset:" * N, BEGIN + "\nVersion:" + "\t" * N):
    start = time.perf_counter()
    key.search(text)
    check("private key: quick on %d characters" % len(text), time.perf_counter() - start < 2)
for label, text in (("plain", BEGIN + "\n" + BODY), ("escaped", BEGIN + "\\n" + BODY), ("crlf", BEGIN + "\r\n" + BODY),
                    ("headers", BEGIN + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n" + BODY),
                    ("escaped headers", BEGIN + "\\r\\nVersion: 1\\r\\n\\r\\n" + BODY)):
    check("private key still found: " + label, bool(key.search(text)))
check("private key: the BEGIN line alone stays quiet", not key.search(BEGIN + "\n...\n"))

IMG = r"^(?:RUN )?\|\d+ "
quick("vorwatch-imagescan", IMG, "|0 " + "!== " * N)
check("build arguments still removed", all(re.sub(p, "", "|2 A=1 B=x=y /bin/sh -c ls") == "/bin/sh -c ls"
                                           for p in patterns("vorwatch-imagescan", IMG)))

PHP = r"\bmatch\s*\([^{}]*\)\s*\{"
quick("vorwatch-phpflow", PHP, "match(){" + "00<=>" * N, "match(){" + "\t<=>0" * N, "match(){" + "00=>0" * N)
for text in ("match ($a) { 'x' => 'ls', default => 'id' }", "match($a){1, 2 => 3,\n 4 => 'b',\n}"):
    finds("vorwatch-phpflow", PHP, text)

TPL = r"\{\{-?\s*\.Values\."
quick("vorwatch-tplrules", TPL, "{{.Values..|default\t" + "!|default\x00" * N, "{{.Values..|default" + "\t\x00!|default" * N)
for text in ("{{ .Values.a | default 1 | quote }}", "{{- .Values.a.b|default \"x\" -}}", "{{ .Values.a | default .Chart.Name }}"):
    finds("vorwatch-tplrules", TPL, text)

# reported by CodeQL, unambiguous because each repeat ends at white space: timed so that it stays so
quick("vorwatch-artifactscan", r"FROM\s+(?:--\S+\s+)*", "from\t--" + "!\x00--" * N)
quick("vorwatch-confscan", r"FROM\s+(?:--\S+\s+)*", "from\t--" + "!\x00--" * N)
quick("vorwatch-iacrules", r"gpg\s+(?:--\S+\s+)*", "gpg --" + "!\x00--" * N)
quick("vorwatch-iacrules", r"\bchmod\s+(?:-\S+\s+)*", "chmod -" + "!\x00-" * N)
quick("vorwatch-iacrules", r"(?:dist-|full-)?upgrade", "apt -" + "!\x00-" * N)
for marker, text in ((r"(?:--\S+\s+)*--(?:security", "--" + "!\x00--" * N), (r"(?:--\S+\s+)*cd\s", "--" + "!\x00--" * N)):
    for pattern in patterns("vorwatch-iacrules", marker):   # used with re.match
        start = time.perf_counter()
        re.match(pattern, text)
        check("vorwatch-iacrules %s: quick" % marker, time.perf_counter() - start < 2)
sys.exit(1 if failed else 0)
