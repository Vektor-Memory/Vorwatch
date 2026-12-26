"""vorwatch-reach function level for Python and JavaScript; invented packages, no network"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vw_reach", os.path.join(BIN, "vorwatch-reach"))
reach = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(reach)
bad = []


def run(eco, sources, symbols, extra=None):
    with tempfile.TemporaryDirectory() as root:
        manifest = os.path.join(root, "requirements.txt" if eco == "PyPI" else "package-lock.json")
        for path, text in [(manifest, "{}" if eco == "npm" else "")] + \
                [(os.path.join(root, k), v) for k, v in sources.items()]:
            with open(path, "w") as f:
                f.write(text)
        entry = {"package": {"name": "zorblib"}, "ecosystem_specific": {"affected_functions": symbols}}
        adv = {"affected": [entry] + (extra or [])}
        return reach.label([(eco, "zorblib", "1", "X", manifest)], {"X": adv}, {})[0][4:]


def check(what, got, start, label="imported"):
    if got[0] != label or not got[1].startswith(start):
        bad.append("%s: %r" % (what, got))


S, N, U = "affected function seen: ", "affected functions not seen: ", "affected functions unknown: "
P = lambda text, sym="zorblib.boom", **kw: run("PyPI", dict({"a.py": text}, **kw), [sym])
J = lambda text, sym="boom", **kw: run("npm", dict({"a.js": text}, **kw), [sym])

check("py call", P("import zorblib\nzorblib.boom(1)\n"), S)
check("py alias", P("import zorblib as z\nz.core.boom()\n", "zorblib.core.boom"), S)
check("py from", P("from zorblib import boom as b\nb()\n"), S)
check("py other", P("import zorblib\nzorblib.fine()\n"), N)
check("py from other", P("from zorblib import fine\nfine()\n"), N)
check("py method on object", P("import zorblib\nc = zorblib.C()\nc.boom()\n", "C.boom"), U)
check("py getattr", P("import zorblib\ngetattr(zorblib, n)()\n"), U)
check("py star", P("from zorblib import *\n"), U)
check("py passed", P("import zorblib\nrun(zorblib)\n"), U)
check("py broken file", P("import zorblib\n", **{"b.py": "def (:\n"}), U)
check("py none listed", run("PyPI", {"a.py": "import zorblib\n"}, []), U + "none listed")
check("py partial", run("PyPI", {"a.py": "import zorblib\n"}, ["boom"], [{"package": {"name": "zorblib"}}]), U)
check("py not imported", P("import os\n"), "", "not seen")

Z = lambda text, sym="zorblib::boom": run("crates.io", {"a.rs": text}, [sym])
check("rs call", Z("use zorblib::boom;\nfn main() { boom(1); }\n"), S)
check("rs method", Z("fn f(c: zorblib::C) { c.boom(); }\n", "zorblib::C::boom"), S)
check("rs other", Z("use zorblib::fine;\nfn main() { fine(); }\n"), "affected functions not named")
check("rs passed", Z("use zorblib::boom as b;\nfn main() { b(); }\n"), U)
check("rs none listed", run("crates.io", {"a.rs": "use zorblib::x;\n"}, []), U + "none listed")
check("rs comment only", Z("// use zorblib::boom;\n"), "no use", "unknown")
check("rs own module", Z("fn main() { crate::zorblib::boom(); }\n"), "no use", "unknown")

check("js member", J("const z = require('zorblib')\nz.boom(1)\n"), S)
check("js named", J("import {boom as b} from 'zorblib'\nb()\n"), S)
check("js destructure", J("const {boom} = require('zorblib')\n"), S)
check("js subpath", J("const b = require('zorblib/boom')\n"), S)
check("js inline", J("require('zorblib').boom()\n"), S)
check("js other", J("import * as z from 'zorblib'\nz.fine()\n"), N)
check("js default call", J("const z = require('zorblib')\nz(1)\n"), N)
check("js default is it", J("const z = require('zorblib')\nz(1)\n", "zorblib"), S)
check("js bracket", J("const z = require('zorblib')\nz[n]()\n"), U)
check("js passed", J("import z from 'zorblib'\nuse(z)\n"), U)
check("js reexport", J("export * from 'zorblib'\n"), U)
check("js arg require", J("use(require('zorblib'))\n"), U)
check("js computed", J("const z = require('zorblib')\nrequire(name)\n"), U)
check("js elsewhere", J("const z = require('zorblib')\nz.fine()\n", **{"b.js": "obj.boom()\n"}), U)

import time
for text in ("const z = require('zorblib')\n" + "import " + " " * 100000, "require('zorblib');\n" * 3000,
             "import z from 'zorblib'\n" + "import a " * 20000):
    start = time.time()
    J(text)
    if time.time() - start > 10:
        bad.append("slow: %r" % text[:40])

print("\n".join(bad) or "reach functions: all passed")
sys.exit(1 if bad else 0)
