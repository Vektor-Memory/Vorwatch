"""Image scan: hardlinked package files are read, or said to be not checked."""
import gzip
import importlib.machinery
import importlib.util
import io
import os
import shutil
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-imagescan")
loader = importlib.machinery.SourceFileLoader("imagescan", TOOL)
scan = importlib.util.module_from_spec(importlib.util.spec_from_loader("imagescan", loader))
loader.exec_module(scan)
STATUS = b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\n\n"
failed = []


def layer(*entries):
    """(name, bytes) is a file; (name, "target") a hardlink"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if isinstance(data, str):
                info.type, info.linkname = tarfile.LNKTYPE, data
                t.addfile(info)
            else:
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return io.BytesIO(gzip.compress(buf.getvalue()))


def read(*layers):
    files, notes, budget = {}, set(), [scan.MAX_MEMBERS, scan.MAX_KEPT]
    tmp = tempfile.mkdtemp(prefix="vwlink-")
    try:
        for one in layers:
            scan.read_layer(one, files, notes, budget, tmp)
    finally:
        shutil.rmtree(tmp)
    return files, notes


def check(name, ok, detail):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:600])


want = [("OS", "openssl", "3.0.1", "")]
db = "var/lib/dpkg/status"

files, notes = read(layer(("data/blob", STATUS), (db, "data/blob")))
check("a hardlinked package file is read", files.get(db) == want and not notes, (files, notes))
files, notes = read(layer(("data/blob", STATUS), ("data/two", "data/blob"), (db, "./data/two")))
check("a chain of hardlinks is read", files.get(db) == want and not notes, (files, notes))
files, notes = read(layer(("data/blob", STATUS), (db, "data/blob"), ("data/blob", b"other")))
check("the file as it was when linked", files.get(db) == want, (files, notes))
for name, entries in (("missing target", [(db, "nowhere")]),
                      ("path escape", [(db, "../../../../etc/passwd")]),
                      ("self link", [(db, db)]),
                      ("loop", [("a", "b"), ("b", "a"), (db, "a")])):
    files, notes = read(layer(*entries))
    check(name + " is said to be not checked", db not in files and any("not checked" in n for n in notes), (files, notes))
files, notes = read(layer((db, STATUS)), layer((db, "gone")))
check("a link over a lower file is not checked", db not in files and any("not checked" in n for n in notes), (files, notes))
files, notes = read(layer(("usr/bin/a", "nowhere")))
check("a link that names no package file is quiet", not notes, notes)
sys.exit(1 if failed else 0)
