"""CPAN advisories: version ranges, matching, and the scan itself. Made-up data, no network."""
import contextlib
import io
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

# the download itself, from a stand-in server on this machine: it may pass 8 MB, and a failure says why and is not kept
import http.server
import threading

BIG = json.dumps(dict(DB, padding="x" * (9 << 20))).encode()
ANSWERS = {"/big": (200, BIG, 0), "/cut": (200, BIG, 1000), "/html": (200, b"<html>", 0), "/gone": (404, b"", 0)}


class Stand(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code, body, missing = ANSWERS[self.path]
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(OSError):       # the reader stops at its limit
            self.wfile.write(body[:len(body) - missing])
        self.close_connection = True

    def log_message(self, *a):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
threading.Thread(target=server.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as top:
    os.environ.update(VORWATCH_CLOUD_CONF=os.path.join(top, "cloud.conf"), VORWATCH_CLOUD_LEDGER=os.path.join(top, "out.jsonl"),
                      VORWATCH_CONFIG=os.path.join(top, "none"), VORWATCH_DIR=top, VORWATCH_LIB_CACHE=os.path.join(top, "c.json"))
    for name in ("VORWATCH_OFFLINE", "VORWATCH_CPANSA_FILE"):
        os.environ.pop(name, None)
    with open(os.environ["VORWATCH_CLOUD_CONF"], "w") as f:
        f.write("VORWATCH_CLOUD_CPAN_ADVISORIES=on\n")
    _l = importlib.machinery.SourceFileLoader("lib", os.path.join(BIN, "vorwatch-libscan"))
    lib = importlib.util.module_from_spec(importlib.util.spec_from_loader("lib", _l))
    _l.exec_module(lib)
    saved = os.path.join(top, "vorwatch-cpansa.json")

    def fetch(path, limit=lib.CPANSA_MAX):
        lib.CPANSA_URL, lib.CPANSA_MAX = "http://127.0.0.1:%d%s" % (server.server_port, path), limit
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            found = lib.cpan_scan([("CPAN", "Made-Up", "1.0", "f")])[0]
        return found, said.getvalue()
    for path, limit, why in (("/cut", 32 << 20, "stopped after %d of %d bytes" % (len(BIG) - 1000, len(BIG))), ("/html", 32 << 20, "not JSON"),
                             ("/gone", 32 << 20, "HTTP Error 404"), ("/big", 1 << 20, "larger than 1 MB")):
        found, said = fetch(path, limit)
        assert not found and "1 CPAN package(s) NOT checked" in said and why in said, (path, said)
        assert not os.path.exists(saved), path
    found, said = fetch("/big", 32 << 20)
    assert found and not said and os.path.getsize(saved) == len(BIG), said
server.shutdown()
server.server_close()
print("ok  cpan")
