"""Small crafted files that made a scanner run for minutes (round 8), and the results that must not change.
Every file is made here from runs of quotes, backslashes and brackets; nothing in it is a real value."""
import importlib.machinery
import importlib.util
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:300])


def load(name):
    loader = importlib.machinery.SourceFileLoader("r8_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def run(args, files, env=None, limit=20):
    """(seconds, output) of one helper on a folder holding these files"""
    d = tempfile.mkdtemp()
    try:
        for name, text in files.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(text)
        e = dict(os.environ, HOME=d, VORWATCH_OFFLINE="true", VORWATCH_PAR_ROOTS=d, VORWATCH_APP_DIRS=d, http_proxy="http://127.0.0.1:9",
                 https_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", **(env or {}))
        start = time.time()
        try:
            out = subprocess.run([sys.executable, os.path.join(BIN, args[0])] + [a.replace("@", d) for a in args[1:]], env=e,
                                 capture_output=True, text=True, timeout=limit).stdout
        except subprocess.TimeoutExpired:
            out = "TIMEOUT"
        return time.time() - start, out
    finally:
        shutil.rmtree(d)


JAVA = ("import javax.servlet.http.*;\nclass A { void f(HttpServletRequest r) throws Exception { Runtime.getRuntime().exec(r.getParameter(\"q\")); }\n")
C = '#include <stdlib.h>\nint main(int c, char **v) { system(getenv("Q")); \n'
JS = "const cp=require('child_process');const app=require('express')();\napp.get('/x',(req,res)=>{cp.exec('ls '+req.query.a)});\n"
GO = 'package main\nimport ("net/http"; "os/exec")\nfunc h(w http.ResponseWriter, r *http.Request) { exec.Command("sh", "-c", r.URL.Query().Get("q")).Run() }\n'
PHP = "<?php\n$q = $_GET['q'];\nsystem('ls ' . $q);\n"
BQ = 'x = "' + '\\"' * 20000          # an unclosed string of escaped quotes: read again from every quote inside it
MIX = "\\'\\\"" * 10000

# a 200-byte Java text block of backslashes: overlapping choices in the text-block pattern took hours
secs, out = run(["vorwatch-javaflow", "@"], {"A.java": JAVA + ' String s = """' + "\\" * 60 + "\n}\n"})
check("javaflow: unclosed text block of backslashes is read at once", secs < 10 and "TIMEOUT" not in out, "%.1f s" % secs)
for name, head, scanner in (("A.java", JAVA, "vorwatch-javaflow"), ("a.c", C, "vorwatch-cflow"), ("C.cs", "class C { void F(string q) { System.Diagnostics.Process.Start(q); }\n", "vorwatch-csflow"),
                            ("a.go", GO, "vorwatch-goflow"), ("a.php", PHP, "vorwatch-phpflow"), ("a.js", JS, "vorwatch-jsflow")):
    for label, tail in (("escaped quotes", BQ), ("mixed escapes", MIX)):
        secs, out = run([scanner, "@/" + name if scanner == "vorwatch-jsflow" else "@"], {name: head + tail + "\n"})
        check("%s: %s in an unclosed string" % (scanner, label), secs < 10 and "TIMEOUT" not in out, "%.1f s" % secs)
secs, out = run(["vorwatch-aiscan", "@"], {"a.py": "import os\n" + BQ + "\n"})
check("aiscan: unclosed string of escaped quotes", secs < 10 and "TIMEOUT" not in out, "%.1f s" % secs)

# Terraform: a long run of words with no block was read again from every word
secs, out = run(["vorwatch-confscan"], {"main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n' + "4111 " * 8000 + "\n"})
check("confscan: a run of words in a .tf file", secs < 15 and "TIMEOUT" not in out, "%.1f s" % secs)
check("confscan: the bucket before the run is still read", "public" in out.lower() or "acl" in out.lower(), out[-300:])
ia = load("vorwatch-iacrules")
root = ia.parse('a b c = 1\nres "x" "y" {\n  k = "v"\n}\nd e\n')
check("iacrules: attribute after words kept", root.attrs.get("c", ("",))[0] == "1" and root.blocks and root.blocks[0].labels == ["x", "y"],
      (root.attrs, [(b.name, b.labels) for b in root.blocks]))

# C/C++: a long run of "List<" was read as type arguments from every "<"; an unclosed "[" at the end crashed the reader
secs, out = run(["vorwatch-cflow", "@"], {"a.cpp": C + "List<" * 8000 + "\n"})
check("cflow: a long run of List<", secs < 15 and "TIMEOUT" not in out, "%.1f s" % secs)
secs, out = run(["vorwatch-cflow", "@"], {"a.c": C + "[[[[\n"})
check("cflow: unclosed [ at the end is not a crash", "Traceback" not in out and "finding" in out, out[-300:])
secs, out = run(["vorwatch-coderules-more"], {"a.c": C + "[[[[\n"})
check("coderules-more: the command is still found when the file ends in an unclosed [", "c-command" in out, out[-300:])
cm = load("vorwatch-coderules-more")


class Boom:
    def __init__(self, *a):
        pass

    def scan_file(self, *a):
        raise ValueError("made up")


reader = cm.Followed("cflow")
reader.flow.Flow, reader.flow.Project = Boom, Boom
reader.raw("/r", "/r/a.c", C, set())
check("coderules-more: a file the follower trips on is remembered for a note", reader.failed == ["/r/a.c"], reader.failed)

# JavaScript: many import lines, and a run of exec( with no closing bracket
secs, out = run(["vorwatch-jsflow", "@/a.js"], {"a.js": JS + "import os\n" * 4000})
check("jsflow: 4000 import lines", secs < 10 and "TIMEOUT" not in out, "%.1f s" % secs)
js = load("vorwatch-jsflow")
check("jsflow: import over lines still bound", js.bound_packages("import {\n  exec,\n  spawn\n} from 'child_process';\nimport x, { y } from 'z';\n")
      == {"exec": ("child_process", "exec"), "spawn": ("child_process", "spawn"), "x": ("z", ""), "y": ("z", "y")},
      js.bound_packages("import {\n  exec,\n  spawn\n} from 'child_process';\nimport x, { y } from 'z';\n"))
cr = load("vorwatch-coderules")
start = time.time()
list(cr.injections(JS + "exec(" * 8000, False))
check("coderules: 8000 unclosed exec( calls", time.time() - start < 10, "%.1f s" % (time.time() - start))
check("coderules: injection still found", list(cr.injections(JS, False)), "")
for label, tail in (("escaped quotes", BQ), ("unclosed comments", "/*a" * 13000), ("unclosed triple quotes", "'''a" * 10000)):
    start = time.time()
    toks = cr.tokens("x = 1\n" + tail, "js")
    check("rules tokens: %s" % label, time.time() - start < 5 and toks[:3] == [("name", "x", 1), ("op", "=", 1), ("num", "1", 1)],
          "%.1f s" % (time.time() - start))
check("rules tokens: closed strings and comments as before", [t[1] for t in cr.tokens('a("b") /* c */ d', "js")] == ["a", "(", '"b"', ")", "d"], "")
secs, out = run(["vorwatch-taint", "--seconds", "60", "@"], {"a.js": JS + "exec(" * 8000})
check("taint: 8000 unclosed exec( calls", secs < 20 and "time limit" not in out and "TIMEOUT" not in out, "%.1f s %s" % (secs, out[-200:]))
check("taint: injection still found", "FIND" in out, out[-300:])
secs, out = run(["vorwatch-taint", "--seconds", "60", "@"], {"a.js": JS + "http://" * 6000})
check("taint: a line of http:// (a long comment after a colon)", secs < 20 and "time limit" not in out and "TIMEOUT" not in out, "%.1f s" % secs)
for name, head in (("a.php", PHP), ("a.rb", "class C < ApplicationController\n def s\n  system(\"ls #{params[:q]}\")\n end\nend\n")):
    secs, out = run(["vorwatch-%sflow" % name[2:], "@"], {name: head + ("<<<EOT\n" if name.endswith("php") else "<<EOT\n") * 8000})
    check("%s: 8000 unclosed here-documents" % name, secs < 10 and "TIMEOUT" not in out and "command" in out, "%.1f s %s" % (secs, out[-200:]))
start = time.time()
cm.strip_comments("<<A\n" * 10000, "shell")
check("coderules-more: 10000 unclosed shell here-documents", time.time() - start < 2, "%.1f s" % (time.time() - start))
check("coderules-more: shell here-document still blanked", cm.strip_comments("cat <<EOF\n# x\nEOF\n# y\n", "shell") == "cat <<EOF\n\nEOF\n\n",
      repr(cm.strip_comments("cat <<EOF\n# x\nEOF\n# y\n", "shell")))
fcm = load("vorwatch-flowcore")
php = fcm.Lang.__new__(fcm.Lang)
php.name, php.line_comment = "php", ("//", "#")
check("flowcore: closed here-document still one string", fcm.uncomment("$a = <<<EOT\nx \"y\"\nEOT;\n$b = 1;\n", php) == "$a = \"x 'y' \"\n\n;\n$b = 1;\n",
      repr(fcm.uncomment("$a = <<<EOT\nx \"y\"\nEOT;\n$b = 1;\n", php)))
ta = load("vorwatch-taint")
check("taint: typed assignment still read", [m.group(1) for m in ta.ASSIGN.finditer("let a: string = req.query.q;\nb = a;")] == ["a", "b"], "")
check("taint: typed method still found", [f[0] for f in ta.functions("class A {\n  async run(x): Promise<void> {\n  }\n}\n")] == ["run"], "")


def close_old(code, i):
    depth = 0
    for j in range(i, len(code)):
        if code[j] in "([{":
            depth += 1
        elif code[j] in ")]}":
            depth -= 1
            if not depth:
                return j
    return len(code) - 1


def split_old(code, a, b):
    parts, depth, s = [], 0, a
    for j in range(a, b):
        if code[j] in "([{":
            depth += 1
        elif code[j] in ")]}":
            depth -= 1
        elif code[j] == "," and depth <= 0:
            parts.append((s, j))
            s = j + 1
    if code[s:b].strip():
        parts.append((s, b))
    return parts


random.seed(8)
same = True
for _ in range(3000):
    code = "".join(random.choice("()[]{},a ") for _ in range(random.randint(1, 24)))
    for i, c in enumerate(code):
        if c in "([{" and (ta.close_of(code, i) != close_old(code, i) or ta.split_top(code, i + 1, ta.close_of(code, i)) != split_old(code, i + 1, close_old(code, i))):
            same = False
check("taint: bracket map gives what the old reading gave", same)

for line in failed:
    print("FAILED: " + line)
sys.exit(1 if failed else 0)
