"""a package with many CVEs is examined once, not once per CVE"""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-cvehistory")
_l = importlib.machinery.SourceFileLoader("cvehistory_speed", _p)
H = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(H)


class Speed(unittest.TestCase):
    def test_files_examined_once_per_package(self):
        calls = []
        real = H.in_use

        def counting(e, seen, files=H.package_files):
            calls.append(e["name"])
            return real(e, seen, files)

        H.in_use = counting
        try:
            with tempfile.TemporaryDirectory() as d:
                ids = ", ".join("CVE-2020-%d" % i for i in range(1000, 1500))
                H.record(d, "os", ["openssl 3.0: " + ids], "2026-01-01", seen=(set(), {}, False),
                         files=lambda name: [])
                entries = H.load(d)["entries"]
        finally:
            H.in_use = real
        self.assertEqual(len(entries), 500)
        self.assertEqual(calls, ["openssl"])
        self.assertEqual({e["run"] for e in entries}, {"unknown"})


if __name__ == "__main__":
    unittest.main()
