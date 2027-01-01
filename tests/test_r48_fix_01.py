"""OSV lists Guava's fix as 32.0.0-android only, so a project on 31.1-jre was moved to the Android build. The plan
keeps the installed flavor. Stand-ins only, no network."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vfp_r48fix01", os.path.join(BIN, "vorwatch-fixplan"))
fp = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(fp)

NAME = "com.google.guava:guava"
RECORD = {"id": "GHSA-x", "affected": [{"package": {"ecosystem": "Maven", "name": NAME}, "ranges": [
    {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "32.0.0-android"}]}]}]}


class T(unittest.TestCase):
    def test_flavor_kept(self):
        fp.libscan.post = lambda path, body, **k: {"results": [{} for _ in body["queries"]]}
        for current, want in (("31.1-jre", "32.0.0-jre"), ("31.1-android", "32.0.0-android")):
            self.assertEqual(fp.resolve("Maven", NAME, current, ["GHSA-x"], {"GHSA-x": RECORD})[0], want)


if __name__ == "__main__":
    unittest.main()
