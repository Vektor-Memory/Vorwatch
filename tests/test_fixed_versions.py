"""The "fixed in" column: only versions newer than the installed one, in version order, nearest first. No network."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("lib", os.path.join(BIN, "vorwatch-libscan"))
lib = importlib.util.module_from_spec(importlib.util.spec_from_loader("lib", loader))
loader.exec_module(lib)


def record(*fixed, name="debug"):
    return {"affected": [{"package": {"name": name, "ecosystem": "npm"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": v}]} for v in fixed]}]}


def got(installed, *fixed):
    return lib.fixed_of(record(*fixed), "npm", "debug", installed)


assert got("4.1.1", "2.6.9", "3.1.0", "3.2.7", "4.3.1") == "4.3.1"
assert got("2.0.0", "10.0.0", "4.3.1", "2.6.9", "3.1.0") == "2.6.9,3.1.0,4.3.1"      # version order, not text order
assert got("9.0.0", "10.0.1", "9.0.2") == "9.0.2,10.0.1"
assert got("5.0.0", "4.3.1") == "no fix listed"
assert got("4.3.1", "4.3.1") == "no fix listed"
assert got("2.0.0-rc.1", "2.0.0") == "2.0.0"
assert got("v1.2.0", "1.10.0", "1.3.0") == "1.3.0,1.10.0"
assert got("?", "3.1.0", "10.0.0") == "3.1.0,10.0.0"                                  # installed not a version: nothing dropped
assert lib.fixed_of(record("10.0.0", "9.0.0"), "npm", "debug") == "9.0.0,10.0.0"
assert lib.fixed_of(record(">=2.0", name="Made-Up"), "CPAN", "Made-Up", "1.0") == ">=2.0"
print("ok   fixed versions")
