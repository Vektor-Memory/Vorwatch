"""A Go module the user's settings mark private is not named to the public proxy. No network: public() is a stand-in."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_go", os.path.join(BIN, "vorwatch-fixpr"))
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
    conf = os.path.join(t, "env")
    for env, written, private in (({"GOPRIVATE": "*.corp.example"}, "", True), ({"GONOSUMDB": "git.corp.example/team"}, "", True),
                                  ({}, "GOPRIVATE=git.corp.example\n", True), ({"GOPROXY": "https://go.corp.example"}, "", True),
                                  ({"GOPRIVATE": "other.example"}, "", False)):
        with open(conf, "w") as f:
            f.write(written)
        os.environ.update(env, GOENV=conf)
        del asked[:]
        try:
            fixpr.edit_gomod(files.get, "go.mod", NAME, "1.0.0", "1.0.1", None)
        except fixpr.Refuse:
            pass
        if bool(asked) == private:
            failed.append((env, written, asked[:]))
        for k in env:
            del os.environ[k]
print("FAIL %s" % failed if failed else "ok   private Go modules stay off the public proxy")
sys.exit(1 if failed else 0)
