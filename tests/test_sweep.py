"""Regressions: secrets left in alert text, and hostile files that hid findings or stalled a scan. No network."""
import importlib.machinery
import importlib.util
import os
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
        print("      " + str(detail)[:500])


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def quick(name, fn):
    start = time.perf_counter()
    fn()
    took = time.perf_counter() - start
    check("%s: %.1f s" % (name, took), took < 5)


cloud = load("vorwatch-cloud")
for text, secret in (("DB_PASSWORD=hunter2abc", "hunter2abc"), ("client_secret: abcd1234efgh", "abcd1234efgh"),
                     ("PGPASSWORD=s3cretpw1", "s3cretpw1"), ('{"password": "Zq8vLm2pTr"}', "Zq8vLm2pTr"),
                     ("--password=abc", "abc"), ("SECRET_KEY='two words'", "two words"), ("password hunter2x", "hunter2x")):
    check("redacted: " + text, secret not in cloud.redact(text), cloud.redact(text))
TOKEN = "gh" + "p_" + "A1b2" * 9
for tool in ("vorwatch-notify-more", "vorwatch-notify-chat"):
    out = load(tool).clean("x" * 484 + " " + TOKEN)
    out = out[0] if isinstance(out, tuple) else out
    check(tool + ": a secret across the cut is not sent", "A1b2" not in out, out[-60:])

pc = load("vorwatch-pcommon")
with tempfile.TemporaryDirectory(prefix="vwsw-") as tmp:
    path = os.path.join(tmp, "a.js")
    with open(path, "wb") as f:
        f.write(b"//\0\nbad()\n")
    check("a NUL byte does not hide a script", "bad()" in (pc.Run().read(path, "deps") or ""))
    behave = load("vorwatch-behave")
    deep = os.path.join(tmp, "package.json")
    with open(deep, "w") as f:
        f.write("[" * 20000)
    run = pc.Run()
    behave.hook_files(run, tmp, deep)
    behave.manifest(run, deep)
    check("a deeply nested package file is noted, not fatal", bool(run.errors))
    res = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-gobin"), "--list", os.path.join(tmp, "none")],
                         capture_output=True, text=True, timeout=60)
    check("a missing folder is noted", "was not found" in res.stdout, res.stdout)
    with open(os.path.join(tmp, "img.tar"), "wb") as f:
        f.write(b"not a tar")
    res = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-deepsecrets"), "image", f.name],
                         capture_output=True, text=True, timeout=60)
    check("a bad image exits 2", res.returncode == 2, res.stdout + res.stderr)
    repo = os.path.join(tmp, "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, ".gitattributes"), "w") as f:
        f.write("*.py -diff\n")
    with open(os.path.join(repo, "a.py"), "w") as f:
        f.write('TOKEN = "%s"\n' % TOKEN)
    git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run(git + args, check=True, capture_output=True)
    res = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-deepsecrets"), "history", repo],
                         capture_output=True, text=True, timeout=60)
    check(".gitattributes cannot hide a file", res.returncode == 1 and "a.py" in res.stdout and TOKEN not in res.stdout,
          res.stdout + res.stderr)

lang = load("vorwatch-langrules")
quoted = next(k for k, v in lang.LANGS.items() if '"' in v[4])
quick("unterminated quotes", lambda: lang.strip('"' + '\\"' * 200000, quoted))
reach = load("vorwatch-reach")
for eco, text in (("npm", "\n" * 200000), ("Go", "\n" * 200000), ("Go", "import (\n" * 30000), ("Go", "/*" * 100000),
                  ("RubyGems", "\n" * 200000), ("Maven", "\n" * 200000)):
    code = reach.Code.__new__(reach.Code)
    code.names, code.files, code.why, code.go = set(), 0, "", []
    quick("imports, %s, %d lines" % (eco, text.count("\n")), lambda: code.add(eco, text))
tpl = load("vorwatch-tplrules")
quick("blank lines in a template", lambda: tpl.yaml_load("a: 1\n" + "\n" * 100000))
sys.exit(1 if failed else 0)
