"""python tests/test_incremental.py : the file cache gives the same results, sees changes, and skips are said"""
import importlib.machinery, importlib.util, json, os, shutil, sys, tempfile
sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-appscan")
loader = importlib.machinery.SourceFileLoader("appscan", BIN)
a = importlib.util.module_from_spec(importlib.util.spec_from_loader("appscan", loader))
loader.exec_module(a)


def put(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


tmp = tempfile.mkdtemp()
try:
    apps = os.path.join(tmp, "apps")
    shell = "const { exec } = require('child_process');\napp.get('/p', (req, res) => { exec('ping ' + req.query.h); });\n"
    put(apps, "site/package.json", "{}")
    put(apps, "site/server.js", shell)
    put(apps, "node/bin/node", "x")
    put(apps, "node/include/node/node_version.h", "// version\n")
    put(apps, "node/include/node/bad.c", "int main(){system(getenv(\"QUERY_STRING\"));}\n")
    put(apps, "node/mine.js", shell)
    os.environ.update(VORWATCH_APP_DIRS=apps, VORWATCH_WEB_ROOTS="none", VORWATCH_ADMIN_URLS="none",
                      VORWATCH_APP_EXTERNAL="false", VORWATCH_APP_PROOF="false", VORWATCH_TAINT="false")
    ledger = os.path.join(tmp, "state", "ledger.json")
    os.makedirs(os.path.dirname(ledger))
    code = lambda out: sorted(x.split("\t")[3] for x in out if x.startswith("FIND\tcode"))
    first = a.scan_all(ledger)
    assert any("server.js" in w for w in code(first)), first
    assert any("mine.js" in w for w in code(first)), "files beside a runtime are still read"
    assert not any("bad.c" in w for w in code(first))
    assert "Node.js runtime" in first[-1], first[-1]
    with open(os.path.join(tmp, "state", "file-cache.json"), encoding="utf-8") as f:
        kept = f.read()
    assert json.loads(kept)["files"] and "ping " not in kept, "no file contents in the cache"
    assert code(a.scan_all(ledger)) == code(first)
    put(apps, "site/server.js", "// fixed\n")
    assert not any("server.js" in w for w in code(a.scan_all(ledger))), "a changed file is read again"
    print("ok")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
