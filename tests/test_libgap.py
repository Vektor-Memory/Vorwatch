"""An advisory whose detail was not fetched must be counted in a GAP line. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
tmp = tempfile.mkdtemp(prefix="vwlg-")
os.environ["VORWATCH_LIB_CACHE"] = os.path.join(tmp, "cache.json")
os.environ["VORWATCH_LIB_MAX_DETAIL"] = "1"
loader = importlib.machinery.SourceFileLoader("lib", os.path.join(BIN, "vorwatch-libscan"))
lib = importlib.util.module_from_spec(importlib.util.spec_from_loader("lib", loader))
loader.exec_module(lib)
lib.walk_lockfiles = lambda notes=None: []
lib.npm_global = lib.pip_installed = lambda: {}
lib.trivy_added = lambda pk: []
lib.dist_infos = lambda: {("PyPI", "demo", "1.0"): "x"}
lib.self_test = lambda: None
lib.get = lambda path, *a, **k: {"id": path.rsplit("/", 1)[-1]}
lib.post = lambda path, body, *a, **k: ({"vulns": [{"id": "C"}]} if path == "/query" else
                          {"results": [{"vulns": [{"id": "A-1"}, {"id": "A-2"}]} for _ in body.get("queries", [])]})
out = io.StringIO()
with contextlib.redirect_stdout(out):
    lib.main()
text = out.getvalue()
ok = "detail of 1 advisories was not fetched" in text and text.rstrip().endswith("OK\tcomplete")
print("ok   the missing detail is counted" if ok else "FAIL the missing detail is counted\n" + text)
sys.exit(0 if ok else 1)
