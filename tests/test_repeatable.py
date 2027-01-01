#!/usr/bin/env python3
"""The same project gives the same findings in every run, and a project of many files is read once, not again and again.
Both went wrong on a large Go project: its files were read about 16 times, so the scan met its time limit, and how far
it got differed from run to run."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("goflow", os.path.join(BIN, "vorwatch-goflow"))
go = importlib.util.module_from_spec(importlib.util.spec_from_loader("goflow", _l))
_l.exec_module(go)
fc = go.fc
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:400])


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def scan(root):
    flow, out = go.Flow(go.Project(root)), set()
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(base, name)
            with open(path, encoding="utf-8") as f:
                out |= {(rule, os.path.relpath(p, root).replace("\\", "/"), line) for rule, p, line in flow.scan_file(path, f.read())}
    return sorted(out)


def stores():
    """an interface with more types behind it than are followed; which ones are followed must not be a matter of luck"""
    files = {"web/h.go": "package web\nimport \"net/http\"\ntype Store interface {\n\tFetch(p string) string\n\tClose(p string) string\n}\n"
                         "func h(w http.ResponseWriter, r *http.Request, s Store) {\n\ts.Fetch(r.FormValue(\"p\"))\n}\n"}
    # the two methods are written in opposite orders, so the types come in another order by the one than by the other
    files["disk/a.go"] = "package disk\n" + "".join("type Disk%02d struct {\n\tn int\n}\nfunc (d *Disk%02d) Fetch(p string) string {\n\tos.Remove(p)\n\treturn p\n}\n"
                                                    % (i, i) for i in range(40))
    files["disk/b.go"] = "package disk\n" + "".join("func (d *Disk%02d) Close(p string) string {\n\treturn p\n}\n" % i for i in reversed(range(40)))
    return files


if len(sys.argv) > 1:
    print(scan(sys.argv[1]))
    sys.exit(0)

with tempfile.TemporaryDirectory() as root:
    write(root, stores())
    said = set()
    for seed in range(1, 7):        # what the order of a set hangs on
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        said.add(subprocess.run([sys.executable, os.path.abspath(__file__), root], capture_output=True, text=True, env=env, timeout=120).stdout)
    report("six runs say the same", len(said) == 1 and "file" in str(said), said)

# 600 files that all call into each other: more than were kept at one time before
with tempfile.TemporaryDirectory() as root:
    write(root, {"m%03d/f.go" % i: "package m%03d\nimport \"net/http\"\nfunc H%d(w http.ResponseWriter, r *http.Request) {\n\tm%03d.Step%d(r.FormValue(\"p\"))\n}\n"
                                   "func Step%d(p string) {\n\tm%03d.End%d(p)\n}\nfunc End%d(p string) {\n\tos.Remove(p)\n}\n"
                                   % (i, i, (i + 300) % 600, (i + 300) % 600, i, (i + 150) % 600, (i + 150) % 600, i) for i in range(600)})
    made, first = [0], fc.Reader.__init__

    def counted(self, *a, **k):
        made[0] += 1
        first(self, *a, **k)

    fc.Reader.__init__ = counted
    whole = scan(root)
    report("each of 600 files is read once", made[0] <= 610, made[0])
    report("every one of the 600 holes is found", len({p for rule, p, _ in whole if rule == "file"}) == 600, len(whole))
    fc.MAX_HELD, made[0] = 20000, 0         # memory stays bounded: files not used for longest go, and are read again
    small = scan(root)
    report("a small memory limit gives the same findings, with more reading", small == whole and made[0] > 700, (made[0], len(small), len(whole)))
    fc.Reader.__init__ = first

# a function is known by its file, its text and its place, never by its address in memory
one, two = (fc.Reader(go.Go(), text, "/x/a.go") for text in ("package a\nfunc F(p string) {\n}\n", "package a\nfunc G(p string) {\n}\n"))
report("two texts of one file are not mixed up", len({u.id for r in (one, two) for u in r.units}) == 4)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
