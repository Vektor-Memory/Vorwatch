"""A registry named in pnpm-workspace.yaml was not seen, so a private package's name was sent to registry.npmjs.org.
Stand-ins only, no network."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_r48fix02", os.path.join(BIN, "vorwatch-fixpr"))
fixpr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(fixpr)
fixpr._npm_user_registry = lambda: False

NAME = "@corp/secretlib"
LOCK = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '%s':
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '%s@1.0.0':
    resolution: {integrity: sha512-AAAA}

snapshots:

  '%s@1.0.0': {}
""" % (NAME, NAME, NAME)


def asked(workspace):
    names = []

    def registry(name, version):
        names.append(name)
        raise fixpr.Refuse("stand-in")

    try:
        fixpr.edit_pnpm({"pnpm-lock.yaml": LOCK, "pnpm-workspace.yaml": workspace}.get, "pnpm-lock.yaml", NAME,
                        "1.0.0", "1.0.1", registry)
    except fixpr.Refuse:
        pass
    return names


class T(unittest.TestCase):
    def test_own_registry_not_asked(self):
        for text in ("registries:\n  '@corp': https://npm.corp.example/\n", "registry: https://npm.corp.example/\n",
                     "registries: {default: 'https://npm.corp.example/'}\n"):
            self.assertEqual(asked(text), [], text)

    def test_plain_workspace_still_asked(self):
        self.assertEqual(asked("packages:\n  - 'apps/*'\n"), [NAME])


if __name__ == "__main__":
    unittest.main()
