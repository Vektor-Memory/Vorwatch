"""Hijacked Trivy references in workflows, and library problems with no fixed version. No network."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


ci = load("vorwatch-cicheck")
vwg = load("vorwatch-ci").vwg


def keys(text):
    return [k for k, _ in ci.workflow("permissions: {}\n" + text) if k.startswith("trivy")]


for ref in ("0.34.2", "0.0.1", "0.28.0"):
    assert keys("  - uses: aquasecurity/trivy-action@%s\n" % ref) == ["trivy-tag"], ref
for ref in ("0.35.0", "v0.34.0", "0.36.1", "a" * 40):
    assert keys("  - uses: aquasecurity/trivy-action@%s\n" % ref) == [], ref
for v in ("0.69.4", "0.69.5", "0.69.6"):
    assert keys("  image: aquasec/trivy:%s\n" % v) == ["trivy-bad"], v
assert keys("  image: aquasec/trivy:0.69.3\n  # aquasec/trivy:0.69.4\n") == []
step = "  - uses: aquasecurity/setup-trivy@v0.2.6\n    with:\n      version: v0.69.4\n"
assert dict(ci.workflow(step))["trivy-bad"] == 3
assert keys("      version: 0.69.4\n") == []     # another tool's version

with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "libs.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("OK\tself-test\n")
        for name, fixed in (("aaa", "no fix listed"), ("bbb", "2.0")):
            f.write("\t".join(["FIND", "PyPI", name, "1.0", "CVE-2000-0001", "HIGH", fixed, "/x/requirements.txt"]) + "\n")
    finds = vwg.read_inputs([path])[0]
fixes = dict((f["package"], f["fix"]) for f in finds)
assert fixes["aaa"].startswith("no fixed version listed"), fixes
assert fixes["bbb"] == "upgrade bbb (fixed in: 2.0)", fixes
eng = importlib.machinery.SourceFileLoader("vwe", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-engines"))
engines = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwe", eng))
eng.exec_module(engines)
with tempfile.TemporaryDirectory() as d:
    for version, bad in (("0.69.4", True), ("0.69.6", True), ("0.69.3", False), ("0.77.0", False)):
        fake = os.path.join(d, "trivy%s.py" % version)
        with open(fake, "w") as f:
            f.write("print('Version: %s')\n" % version)
        os.environ["VORWATCH_TRIVY"] = "%s %s" % (sys.executable, fake)
        if " " not in sys.executable + d:
            assert (engines.command("trivy") is None) is bad, version
    os.environ.pop("VORWATCH_TRIVY")

print("ok")
