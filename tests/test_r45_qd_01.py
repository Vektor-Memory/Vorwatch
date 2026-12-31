"""reach: a TypeScript fix placed in a .ts source that the package ships beside its built .js must not rule a call path out.
The app calls the built function; before the fix this read 'no call path found' (ruled out). Invented package, no network."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vw_reach_qd01", os.path.join(BIN, "vorwatch-reach"))
reach = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(reach)


def put(root, files):
    for name, text in files.items():
        path = os.path.join(root, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


LIB = {"index.js": "const { mergeAll } = require('./dist/pax')\nexports.load = function (a, b) { return mergeAll(a, b) }\nexports.fine = function (x) { return x }\n",
       "dist/pax.js": "class Pax {}\nfunction mergeAll (header, extended) {\n  const merged = Object.assign({}, header)\n"
                      "  for (const key of Object.keys(extended)) {\n    merged[key] = extended[key]\n  }\n  return merged\n}\nexports.mergeAll = mergeAll\n",
       "src/pax.ts": "export class Pax {}\n" + "\n" * 30 + "export function mergeAll(header: Header, extended: Partial<Header>): Header {\n" + "\n" * 5 +
                     "  const merged: Header = Object.assign({}, header)\n  for (const key of Object.keys(extended)) {\n    merged[key] = extended[key]\n  }\n  return merged\n}\n",
       "package.json": json.dumps({"version": "1.0", "main": "index.js"})}
FIX = ("diff --git a/src/pax.ts b/src/pax.ts\n--- a/src/pax.ts\n+++ b/src/pax.ts\n@@ -40,5 +40,6 @@ export class Pax {\n"
       "   const merged: Header = Object.assign({}, header)\n   for (const key of Object.keys(extended)) {\n"
       "-    merged[key] = extended[key]\n+    if (safe(key)) merged[key] = extended[key]\n   }\n   return merged\n")


def run(app):
    with tempfile.TemporaryDirectory() as root:
        root = os.path.realpath(root)
        put(root, {"p/a.js": app, "p/package-lock.json": "{}"})
        put(root, {"p/node_modules/zorblib/" + k: v for k, v in LIB.items()})
        put(root, {"fixes/zorb-zorblib-abcdef1234567.patch": FIX})
        os.environ["VORWATCH_FIX_DIR"] = os.path.join(root, "fixes")
        os.environ["VORWATCH_CLOUD_CONF"] = os.path.join(root, "no.conf")
        adv = {"affected": [{"package": {"name": "zorblib"}, "ecosystem_specific": {"affected_functions": []}}],
               "references": [{"type": "WEB", "url": "https://github.com/zorb/zorblib/commit/abcdef1234567"}]}
        return reach.label([("npm", "zorblib", "1.0", "X", os.path.join(root, "p", "package-lock.json"))], {"X": adv}, {}, reach.call_graphs())[0][4:]


class T(unittest.TestCase):
    def test_built_function_called(self):
        got = run("const z = require('zorblib')\nz.load({}, {})\n")
        self.assertEqual(got[0], "called", got)
        self.assertIn("dist/pax.js:mergeAll", got[1])

    def test_not_called_is_not_ruled_out(self):
        got = run("const z = require('zorblib')\nz.fine(1)\n")
        self.assertIn("but", got[1], got)


if __name__ == "__main__":
    unittest.main()
