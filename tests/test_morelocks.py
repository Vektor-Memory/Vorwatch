"""renv.lock, Podfile.lock and cpanfile.snapshot readers. No network."""
import importlib.machinery
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("m", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-morelocks"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("m", _l))
_l.exec_module(m)

gaps = []


def run(name, text):
    del gaps[:]
    return sorted(m.READERS[name](name, lambda p: text, lambda p, names, why: gaps.extend(names)))


got = run("renv.lock", json.dumps({"Packages": {
    "a": {"Package": "a", "Version": "1.0", "Source": "Repository", "Repository": "CRAN"},
    "b": {"Package": "b", "Version": "2.0", "Source": "Bioconductor"},
    "c": {"Package": "c", "Version": "0.1", "Source": "GitHub"}}}))
assert got == [("Bioconductor", "b", "2.0"), ("CRAN", "a", "1.0")] and gaps == ["c"], (got, gaps)
got = run("Podfile.lock", "PODS:\n  - AF/Core (4.0.1):\n    - Dep (= 1)\n  - AF (4.0.1)\n\nDEPENDENCIES:\n  - No (9.9)\n")
assert got == [("CocoaPods", "AF", "4.0.1")], got
got = run("cpanfile.snapshot", "# carton\nDISTRIBUTIONS\n  HTTP-Tiny-0.080\n    pathname: x\n    provides:\n      HTTP::Tiny 0.080\n  Odd\n")
assert got == [("CPAN", "HTTP-Tiny", "0.080")] and gaps == ["Odd"], (got, gaps)
print("ok  morelocks")
