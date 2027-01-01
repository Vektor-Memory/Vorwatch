"""GOPRIVATE (or GOPROXY) set in GOROOT/go.env, where a company or distribution build of Go keeps its defaults, was not
read: the private module's name was sent to proxy.golang.org. No network: public() is a stand-in."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_pa05", os.path.join(BIN, "vorwatch-fixpr"))
fixpr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(fixpr)

NAME = "git.corp.example/team/lib"
asked, failed = [], []


def stand_in(kind, path, name, raw=False):
    asked.append(name)
    raise fixpr.Refuse("stand-in")


fixpr.public = stand_in
files = {"go.mod": "module x\n\nrequire %s v1.0.0\n" % NAME, "go.sum": "%s v1.0.0 h1:x\n" % NAME}
for k in [k for k in os.environ if k.startswith("GO")]:
    del os.environ[k]
with tempfile.TemporaryDirectory() as t:
    user, root = os.path.join(t, "env"), os.path.join(t, "goroot")
    os.mkdir(root)
    for goenv, written, private in (("GOPRIVATE=*.corp.example\n", "", True), ("GOPROXY=https://go.corp.example,direct\n", "", True),
                                    ("GOPRIVATE=*.corp.example\n", "GOROOT=%s\n" % root, True),
                                    ("GOPROXY=https://proxy.golang.org,direct\n", "", False),
                                    ("GOPRIVATE=*.corp.example\n", "GOPRIVATE=other.example\n", False)):
        with open(user, "w") as f:
            f.write(written)
        with open(os.path.join(root, "go.env"), "w") as f:
            f.write(goenv)
        os.environ["GOENV"] = user
        if not written.startswith("GOROOT"):
            os.environ["GOROOT"] = root
        del asked[:]
        try:
            fixpr.edit_gomod(files.get, "go.mod", NAME, "1.0.0", "1.0.1", None)
        except fixpr.Refuse:
            pass
        if bool(asked) == private:
            failed.append((goenv, written, asked[:]))
        os.environ.pop("GOROOT", None)
print("FAIL %s" % failed if failed else "ok   GOROOT/go.env keeps private Go modules off the public proxy")
sys.exit(1 if failed else 0)
