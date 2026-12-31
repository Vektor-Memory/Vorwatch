"""On macOS "go env -w" writes ~/Library/Application Support/go/env: a GOPRIVATE kept there keeps the module off the
public proxy. No network: public() is a stand-in."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_ma04", os.path.join(BIN, "vorwatch-fixpr"))
fixpr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(fixpr)

NAME = "git.corp.example/team/lib"
asked = []


def stand_in(kind, path, name, raw=False):
    asked.append(name)
    raise fixpr.Refuse("stand-in")


fixpr.public = stand_in
files = {"go.mod": "module x\n\nrequire %s v1.0.0\n" % NAME, "go.sum": "%s v1.0.0 h1:x\n" % NAME}
for k in [k for k in os.environ if k.startswith("GO") or k == "XDG_CONFIG_HOME"]:
    del os.environ[k]
failed = []
with tempfile.TemporaryDirectory() as home:
    os.makedirs(os.path.join(home, "Library", "Application Support", "go"))
    with open(os.path.join(home, "Library", "Application Support", "go", "env"), "w") as f:
        f.write("GOPRIVATE=git.corp.example\n")
    os.environ["HOME"] = home
    real, fixpr.sys.platform = fixpr.sys.platform, "darwin"
    try:
        fixpr.edit_gomod(files.get, "go.mod", NAME, "1.0.0", "1.0.1", None)
    except fixpr.Refuse:
        pass
    finally:
        fixpr.sys.platform = real
    if asked:
        failed.append("macOS go env file not read: %s" % asked)
print("FAIL %s" % failed if failed else "ok   macOS Go settings keep private modules off the public proxy")
sys.exit(1 if failed else 0)
