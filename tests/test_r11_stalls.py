"""Files made to hold a scan up: blank lines, comments and blocks that never close. Each was over 10 seconds, most over a
minute; the limit here is loose so a slow machine passes. What those rules find in normal files is checked as well."""
import faulthandler
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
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


def report(name, ok, got=""):
    global failed
    failed += not ok
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)), flush=True)


def quick(name, work):
    """work() ends in time; a refusal (ValueError) is an answer too, the scan says the file was not checked"""
    def run():
        try:
            work()
        except ValueError:
            pass
    faulthandler.dump_traceback_later(90, exit=True)      # one long pattern match cannot be interrupted any other way
    t, thread = time.time(), threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(LIMIT)
    faulthandler.cancel_dump_traceback_later()
    report("%s (%.1f s)" % (name, time.time() - t), not thread.is_alive(), "over %d s" % LIMIT)


lib, rb, conf, iac, k8s, taint = [load("vorwatch-" + n) for n in ("libscan", "rbflow", "confscan", "iacrules", "k8s", "taint")]
d = tempfile.mkdtemp()


def gradle(text):
    path = os.path.join(d, "build.gradle")
    with open(path, "w") as f:
        f.write(text)
    return lib.gradle_build(path)


def k8s_files(name, text):
    folder = tempfile.mkdtemp(dir=d)
    with open(os.path.join(folder, name), "w") as f:
        f.write(text)
    return folder


blank, opens = "\n" * 200000, "/* a\n" * 40000
quick("build.gradle, blank lines", lambda: gradle(blank))
quick("build.gradle, open comments", lambda: gradle(opens))
quick("Ruby, blank lines", lambda: rb.scan_text(blank + "x = 1\n"))
quick("Terraform, open comments", lambda: list(conf.terraform(opens)))
quick("Terraform, open blocks", lambda: list(conf.terraform("ingress {\n" * 20000)))
quick("Terraform, strings with /*", lambda: list(conf.terraform("a = \"b/*\"\n" * 20000)))
quick("compose, long run of spaces", lambda: list(conf.compose("services:\n" + " " * 100000 + "\n")))
quick("JavaScript, repeated open functions", lambda: taint.functions("function f(" * 20000))
for pattern, _, _ in k8s.DF:
    quick("Dockerfile rule, blank lines: " + ascii(pattern[:40]), lambda: k8s.re.search(pattern, blank))

# the same rules still read normal files
got = gradle("/* a */\n\n  def v = '1.2.3'\n\n  ext.lib = [\n    core : '2.0.1',\n  ]\ndependencies {\n\n  implementation \"org.a:b:$v\"\n"
             "  implementation 'org.c:d:3.1' // x\n  implementation \"org.e:f:${lib.core}\"\n}\n")
report("Gradle versions are read", {k[1:] for k in got} == {("org.a:b", "1.2.3"), ("org.c:d", "3.1"), ("org.e:f", "2.0.1")}, got)
got = list(conf.terraform("/* a\n b */\nresource \"aws_security_group\" \"x\" {\n  ingress {\n    from_port = 22\n    to_port = 22\n"
                          "    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"))
report("an open port in Terraform is found", any(line in (3, 4, 5) for _, line in got), got)
try:
    list(conf.terraform("resource \"a\" \"b\" {}\n/* never closed\n"))
    report("Terraform with a comment never closed is said to be not checked", False)
except ValueError:
    report("Terraform with a comment never closed is said to be not checked", True)
planted = "k9Tq" + "2mZp" + "7Lw4"
for shape, row in (("list", "      - DB_PASSWORD="), ("map", "      DB_PASSWORD: "), ("spaced list", "  -   DB_PASSWORD=")):
    report("compose, a value in a " + shape, "c-secret" in {k for k, _ in conf.compose("services:\n" + row + planted + "\n")})
report("a secrets file copied into an image", any(k8s.re.search(p, "FROM a\n\n  COPY .env /app/\n") for p, _, _ in k8s.DF))

# a file refused this way must not pass a merge gate unseen
ci = tempfile.mkdtemp(dir=d)
with open(os.path.join(ci, "a.js"), "w") as f:
    f.write("function f(" * 20000)
r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), ci], cwd=ci, capture_output=True, text=True,
                   encoding="utf-8", errors="replace", timeout=120)
report("vorwatch ci says the file was not read, and fails", r.returncode and "parameter lists" in r.stdout + r.stderr, r.stdout[-900:])

# a CI scan leaves this machine's own packages out
seen = []
lib.npm_global = lambda: seen.append("npm") or {}
lib.pip_installed = lambda: seen.append("pip") or {}
walked = []
real = lib.os.path.isdir
lib.os.path.isdir = lambda p: walked.append(str(p)) or real(p)
lib.ROOTS = [d]
os.makedirs(os.path.join(d, "venv", "own-1.0.dist-info"))
with open(os.path.join(d, "venv", "own-1.0.dist-info", "METADATA"), "w") as f:
    f.write("Name: own\nVersion: 1.0\n")
os.environ["VORWATCH_PAR_NO_PIP"] = "1"
own = lib.dist_infos()
report("the project's own installed packages are read", ("PyPI", "own", "1.0") in own, own)
report("this machine's folders are not, in a CI scan", walked and not [p for p in walked if "local/lib" in p.replace("\\", "/")], walked)
walked.clear()
del os.environ["VORWATCH_PAR_NO_PIP"]
lib.dist_infos()
report("they are read on a server", "/usr/local/lib" in walked, walked)
lib.os.path.isdir = real
with open(os.path.join(BIN, "vorwatch-ci"), encoding="utf-8") as f:
    text = f.read()
report("the CI library check asks for that", text.count('"VORWATCH_PAR_NO_PIP": "1"},') + text.count('"VORWATCH_PAR_NO_PIP": "1", "VORWATCH_LIB_DEPTH": CI_DEPTH},') >= 2)

print("%d failed" % failed, flush=True)
import shutil
shutil.rmtree(d, ignore_errors=True)
os._exit(1 if failed else 0)
