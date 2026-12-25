"""CPAN advisories: version ranges, matching, and the scan itself. Made-up data, no network."""
import json
import os
import subprocess
import sys
import tempfile
import importlib.machinery
import importlib.util

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("m", os.path.join(BIN, "vorwatch-morelocks"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("m", _l))
_l.exec_module(m)

for version, expr, want in (("0.074", "<0.076", True), ("0.076", "<0.076", False), ("0.08", "<0.080", False),
                            ("1.5", ">1.40", True), ("1.38_01", "==1.38_01", True), ("v1.2.3", ">=1.0,<1.3", True),
                            ("2.0", ">=1.0,<2.0", False), ("abc", "<1", None), ("1", "junk", None)):
    assert m.cpan_in(version, expr) is want, (version, expr, m.cpan_in(version, expr))

DB = {"dists": {"Made-Up": {"advisories": [
    {"id": "CPANSA-Made-Up-1", "affected_versions": ["<2.0"], "fixed_versions": [">=2.0"], "cves": ["CVE-2000-0001"], "severity": "high"},
    {"id": "CPANSA-Made-Up-2", "affected_versions": [">=3.0"], "fixed_versions": [], "cves": [], "severity": None}]}}}
hits, records, unsure = m.cpan_hits(json.dumps(DB).encode(), [("CPAN", "Made-Up", "1.0", "f"), ("CPAN", "Other", "1.0", "f")])
assert hits == [("CPAN", "Made-Up", "1.0", "f", ["CPANSA-Made-Up-1"])] and not unsure, (hits, unsure)
assert not m.cpan_hits(json.dumps(DB).encode(), [("CPAN", "Made-Up", "2.0", "f")])[0]
for bad in (b"{}", b"[]", b"<html>"):
    try:
        m.cpan_hits(bad, [])
    except ValueError:
        continue
    raise AssertionError(bad)

with tempfile.TemporaryDirectory() as top:
    def scan(**env):
        keep = {"PATH": os.environ.get("PATH", ""), "HOME": top, "USERPROFILE": top, "VORWATCH_OFFLINE": "true",
                "VORWATCH_LIB_CACHE": os.path.join(top, "c.json"), "SystemRoot": os.environ.get("SystemRoot", "")}
        keep.update(env)
        sbom = os.path.join(top, "b.json")
        with open(sbom, "w") as f:
            json.dump({"bomFormat": "CycloneDX", "components": [{"name": "Made-Up", "purl": "pkg:cpan/AUTHOR/Made-Up@1.0"}]}, f)
        return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-libscan"), "--sbom", sbom],
                              env=keep, capture_output=True, text=True, timeout=60).stdout
    path = os.path.join(top, "db.json")
    with open(path, "w") as f:
        json.dump(DB, f)
    osv = os.path.join(top, "osv")     # offline database folder: OSV is not asked in this test
    os.mkdir(osv)
    text = scan(VORWATCH_CPANSA_FILE=path, VORWATCH_OSV_DB=osv)
    assert "FIND\tCPAN\tMade-Up\t1.0\tCPANSA-Made-Up-1\tHIGH\t>=2.0\t" in text and "CVE-2000-0001" in text, text
    text = scan(VORWATCH_OSV_DB=osv)
    assert "GAP\tCPAN: 1 package(s) listed but not checked" in text and "FIND" not in text, text
    with open(path, "w") as f:
        f.write("<html>")
    text = scan(VORWATCH_CPANSA_FILE=path, VORWATCH_OSV_DB=osv)
    assert "ERR\t1 CPAN package(s) NOT checked" in text, text
print("ok  cpan")
