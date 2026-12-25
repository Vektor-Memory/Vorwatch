"""OpenVEX import. No network."""
import json
import os
import subprocess
import sys
import tempfile

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-openvex")
tmp = tempfile.mkdtemp(prefix="vwov-")
doc = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
    {"vulnerability": {"name": "CVE-2020-0001"}, "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
     "products": [{"@id": "pkg:oci/app", "subcomponents": [{"@id": "pkg:npm/lodash@4.17.15"}]}]},
    {"vulnerability": "CVE-2020-0002", "status": "fixed", "products": ["pkg:pypi/Django@3.0"]},
    {"vulnerability": {"name": "CVE-2020-0003"}, "status": "not_affected", "products": ["pkg:npm/x@1"]},
    {"vulnerability": {"name": "CVE-2020-0004"}, "status": "affected", "products": ["pkg:npm/noversion"]}]}
src, out = os.path.join(tmp, "v.json"), os.path.join(tmp, "d.json")
with open(src, "w") as f:
    json.dump(doc, f)
r = subprocess.run([sys.executable, TOOL, src, "--decisions", out], capture_output=True, text=True, timeout=60)
with open(out) as f:
    got = [(d["id"], d["package"], d["version"], d["state"]) for d in json.load(f)]
assert got == [("CVE-2020-0001", "npm:lodash", "4.17.15", "not_affected"),
               ("CVE-2020-0002", "PyPI:django", "3.0", "resolved")], (got, r.stdout, r.stderr)
assert r.returncode == 1 and "CVE-2020-0003" in r.stdout and "CVE-2020-0004" in r.stdout, r.stdout
print("ok  openvex")
