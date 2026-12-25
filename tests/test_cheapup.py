"""base64 and archive secrets, CycloneDX input, deps.json, gems.locked, cabal and stack. Stand-in OSV, no network.
Planted values are built here from pieces; none is a real credential."""
import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import zipfile
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


s2, lib, more = load("vorwatch-secrets2"), load("vorwatch-libscan"), load("vorwatch-morelocks")
failed = []


def check(name, ok, seen=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      %r" % (seen,))


NPM, AWS = "npm_" + "a1B2" * 9, "AKIA" + "Q7RT2MZP" + "7LW4XC8R"
b64 = lambda s: base64.b64encode(s.encode()).decode()

# base64
got = s2.find("a.yml", "data:\n  t: %s\n" % b64(NPM))
check("base64 token", [n for n, k in got if k.startswith("npm token (base64")] == [2], got)
got = s2.find("a.txt", "k=%s\n" % b64("id " + AWS + "\n"))
check("base64 first-pass format", any(k == "AWS access key (base64 encoded)" for _, k in got), got)
for name, text in (("plain words", b64("just an ordinary sentence here")), ("binary", base64.b64encode(bytes(range(60))).decode()),
                   ("placeholder", b64("npm_" + "x" * 36))):
    got = s2.find("a.txt", text + "\n")
    check("no: " + name, not any("base64" in k for _, k in got), got)

# archives
top = tempfile.mkdtemp()
with zipfile.ZipFile(os.path.join(top, "a.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("../../escape.env", "T=%s\n" % NPM)
    z.writestr("big.txt", "a" * (s2.vwp.MAX_READ + 1))
    z.writestr("k.txt", AWS + "\n")
with tarfile.open(os.path.join(top, "b.tar.gz"), "w:gz") as t:
    info = tarfile.TarInfo("/etc/x.env")
    data = ("T=%s\n" % NPM).encode()
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))
    link = tarfile.TarInfo("l")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    t.addfile(link)
with open(os.path.join(top, "bad.zip"), "wb") as f:
    f.write(b"not a zip")
before = sorted(os.listdir(top))
os.environ["VORWATCH_PAR_ROOTS"] = top
run = s2.vwp.Run()
s2.scan(run)
where = " ".join(f[2] for f in run.finds)
check("zip member", "a.zip!../../escape.env:1" in where, where)
check("zip member, first-pass format", "a.zip!k.txt:1" in where, where)
check("tar member", "b.tar.gz!/etc/x.env:1" in where, where)
check("value never printed", NPM not in repr(run.finds) and AWS not in repr(run.finds))
check("nothing written", sorted(os.listdir(top)) == before and not os.path.exists(os.path.join(top, "..", "..", "escape.env")))
errors = " ".join(m for _, m in run.errors)
check("large member reported", "a.zip was only partly searched (a member over 1 MB)" in errors, errors)
check("damaged archive reported", "bad.zip could not be read" in errors, errors)

s2.MAX_MEMBERS = 2
got = list(s2.members(os.path.join(top, "a.zip")))
check("member count cap", got[-1][2] == "more than 2 members", [g[2] for g in got])
s2.MAX_MEMBERS, s2.MAX_UNPACKED = 1000, 5
for name in ("a.zip", "b.tar.gz"):
    got = list(s2.members(os.path.join(top, name)))
    check("unpacked size cap, " + name, len(got) == 1 and got[0][1] is None and "unpacked" in got[0][2], got)
s2.MAX_ARCHIVE = 10
run = s2.vwp.Run()
check("archive size cap", s2.archive(run, top, os.path.join(top, "a.zip")) == 0 and "not searched" in run.errors[0][1], run.errors)


# readers
def write(name, text):
    path = os.path.join(top, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def read(path):
    return sorted(lib.parse_file(path))


got = read(write("app.deps.json", json.dumps({"libraries": {"app/1.0.0": {"type": "project"}, "Newtonsoft.Json/12.0.1": {"type": "package"}}})))
check("deps.json", got == [("NuGet", "Newtonsoft.Json", "12.0.1")], got)
got = read(write("gems.locked", "GEM\n  specs:\n    rack (2.0.1)\n"))
check("gems.locked", got == [("RubyGems", "rack", "2.0.1")], got)
got = read(write("cabal.project.freeze", "constraints: any.aeson ==2.1.0.0,\n             aeson +flag,\n             any.text ==2.0\n"))
check("cabal freeze", got == [("Hackage", "aeson", "2.1.0.0"), ("Hackage", "text", "2.0")], got)
out = io.StringIO()
with redirect_stdout(out):
    got = read(write("stack.yaml.lock", "packages:\n- completed:\n    hackage: acme-missiles-0.3@sha256:ab,1\n  original:\n    hackage: acme-missiles-0.3\nsnapshots:\n- completed: {}\n"))
check("stack lock", got == [("Hackage", "acme-missiles", "0.3")] and "not checked" in out.getvalue(), (got, out.getvalue()))
for name in ("app.deps.json", "gems.locked", "cabal.project.freeze", "stack.yaml.lock"):
    check("found by the walk: " + name, lib.is_manifest(top, name))

# CycloneDX input
bom = write("in.cdx.json", json.dumps({"bomFormat": "CycloneDX", "components": [
    {"name": "lodash", "purl": "pkg:npm/lodash@4.17.15", "components": [{"name": "b", "purl": "pkg:npm/%40a/b@1.0.0?x=1"}]},
    {"name": "log4j", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}, {"name": "libc", "type": "library"}]}))
asked = []


def post(path, body, timeout=40):
    if path == "/query":
        return {"vulns": [{"id": "X"}]}
    asked.extend((q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in body["queries"])
    return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] == "lodash" else {} for q in body["queries"]]}


lib.post, lib.get = post, lambda path, timeout=20: {"id": "GHSA-1", "database_specific": {"severity": "HIGH"}}
lib.CACHE = os.path.join(top, "cache.json")


def main(*args):
    sys.argv = ["x"] + list(args)
    out = io.StringIO()
    with redirect_stdout(out):
        lib.main()
    return out.getvalue()


text = main("--sbom", bom)
check("sbom packages asked", sorted(asked) == [("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"), ("npm", "@a/b", "1.0.0"), ("npm", "lodash", "4.17.15")], asked)
check("sbom finding and gap", "FIND\tnpm\tlodash" in text and "GAP\t" in text and "OK\tcomplete" in text, text)
for name, args in (("missing file", ("--sbom", os.path.join(top, "none"))), ("not CycloneDX", ("--sbom", write("s.json", "{}"))),
                   ("no purls", ("--sbom", write("e.json", '{"bomFormat":"CycloneDX"}')))):
    text = main(*args)
    check("sbom " + name, "ERR\t" in text and "OK\tcomplete" not in text, text)


def down(*a, **k):
    raise OSError("unreachable")


lib.post = down
text = main("--sbom", bom)
check("OSV unreachable", "could not be reached" in text and "OK\tcomplete" not in text, text)
shutil.rmtree(top)
print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
