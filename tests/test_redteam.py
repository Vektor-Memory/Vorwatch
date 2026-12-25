"""hostile archives and lock files stay small and quick. All inputs are built here; harmless."""
import gzip
import importlib.machinery
import importlib.util
import os
import sys
import tarfile
import tempfile
import time
import tracemalloc
import zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


s2, more = load("vorwatch-secrets2"), load("vorwatch-morelocks")
failed = []


def check(name, ok, seen=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      %r" % (seen,))


def scan(path):
    run = s2.vwp.Run()
    tracemalloc.start()
    start = time.time()
    n = s2.archive(run, os.path.dirname(path), path)
    peak = tracemalloc.get_traced_memory()[1] >> 20
    tracemalloc.stop()
    return n, peak, time.time() - start, run


with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "a.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_BZIP2) as z:
        z.writestr("a.env", b"\0" * (64 << 20))
    with open(p, "rb") as f:
        raw = bytearray(f.read())
    at = raw.rfind(b"PK\x01\x02")
    raw[at + 24:at + 28] = (10).to_bytes(4, "little")     # the directory lies about the size
    with open(p, "wb") as f:
        f.write(raw)
    n, peak, took, run = scan(p)
    check("bzip2 zip member is not unpacked", peak < 16 and run.errors, (peak, run.errors))

    p = os.path.join(d, "b.tar.gz")
    head = tarfile.TarInfo("././@LongLink")
    head.type, head.size = tarfile.GNUTYPE_LONGNAME, 16 << 20
    with gzip.open(p, "wb") as f:
        f.write(head.tobuf(tarfile.GNU_FORMAT))
        f.write(b"a" * head.size)
        f.write(tarfile.TarInfo("x").tobuf(tarfile.GNU_FORMAT) + b"\0" * 1024)
    n, peak, took, run = scan(p)
    check("huge tar long-name is refused", peak < 8 and took < 5 and run.errors, (peak, took, run.errors))

    src = os.path.join(d, "k.env")
    with open(src, "w") as f:
        f.write("K='npm_%s'\n" % ("a1B2" * 9))
    for ext, mode in (("tar", "w"), ("tar.gz", "w:gz"), ("tgz", "w:gz"), ("tar.bz2", "w:bz2"), ("tar.xz", "w:xz")):
        p = os.path.join(d, "ok." + ext)
        with tarfile.open(p, mode) as t:
            t.add(src, "n" * 150 + ".env")
        n, peak, took, run = scan(p)
        check("normal %s still searched" % ext, n == 1 and run.finds and not run.errors, (n, run.errors))

for reader in (more.cabal_freeze, more.stack_lock):
    start = time.time()
    reader("x", lambda p: "\n" * 200000, lambda *a: None)
    check("%s: blank lines are quick" % reader.__name__, time.time() - start < 3, time.time() - start)

sys.exit(1 if failed else 0)
