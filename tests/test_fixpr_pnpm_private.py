"""A pnpm package that came from somewhere else than the public registry is not named to registry.npmjs.org. No network."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_pnpm", os.path.join(BIN, "vorwatch-fixpr"))
fixpr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(fixpr)
fixpr._npm_user_registry = lambda: False

NAME, failed = "@corp/secretlib", []
for resolution in ("{integrity: sha512-AAAA, tarball: https://npm.corp.example/download/x}",
                   "{tarball: https://npm.corp.example/x.tgz}"):
    text = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '%s':
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '%s@1.0.0':
    resolution: %s

snapshots:

  '%s@1.0.0': {}
""" % (NAME, NAME, resolution, NAME)
    asked = []

    def registry(name, version):
        asked.append(name)
        raise fixpr.Refuse("stand-in")

    try:
        fixpr.edit_pnpm({"pnpm-lock.yaml": text}.get, "pnpm-lock.yaml", NAME, "1.0.0", "1.0.1", registry)
    except fixpr.Refuse:
        pass
    if asked:
        failed.append(resolution)
print("FAIL the name was sent for %s" % failed if failed else "ok   private pnpm packages stay off the public registry")
sys.exit(1 if failed else 0)
