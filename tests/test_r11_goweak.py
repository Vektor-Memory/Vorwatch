"""The Go rules for MD5/SHA-1, DES/RC4 and math/rand had no wording, so the first match ended the check for every
remaining file ("the check crashed: KeyError: 'hash'"). They report now, and the files after them are read."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
FILES = {
    "go.mod": "module a\n",
    "a.go": "package a\nimport \"crypto/md5\"\nfunc token(password string) string {\n\treturn hex(md5.Sum([]byte(password)))\n}\n",
    "b.go": "package a\nimport \"crypto/des\"\nfunc c(k []byte) {\n\tdes.NewCipher(k)\n}\n",
    "c.go": "package a\nimport \"math/rand\"\nfunc t() {\n\ttoken := rand.Int63()\n\tuse(token)\n}\n",
    "z.go": "package a\nimport \"net/http\"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tdb.Query(\"select \" + r.FormValue(\"a\"))\n}\n",
}
failed = 0


def check(name, ok, got=""):
    global failed
    failed += not ok
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % got))


loader = importlib.machinery.SourceFileLoader("more", os.path.join(BIN, "vorwatch-coderules-more"))
more = importlib.util.module_from_spec(importlib.util.spec_from_loader("more", loader))
loader.exec_module(more)
check("the self-test passes", more.self_test() is None, more.self_test())
kept = more.INFO.pop("hash")
check("the self-test names a rule with no wording", "hash" in (more.self_test() or ""), more.self_test())
more.INFO["hash"] = kept
with tempfile.TemporaryDirectory() as d:
    for name, text in FILES.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), d, "--extra-tier"], cwd=d, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = r.stdout + r.stderr
    check("no crash", "crashed" not in out, out[-600:])
    for where, what in (("a.go:4", "weak hash"), ("b.go:4", "outdated cipher"), ("c.go:2", "predictable random"), ("z.go:4", "database query")):
        check("%s: %s" % (where, what), any(where in l and what in l for l in out.splitlines()), out[-1500:])
print("%d failed" % failed)
sys.exit(1 if failed else 0)
