"""sd-03: vorwatch-swiftflow (and vorwatch-coderules-more through it) took about 8 s on 50 KB of '#'"""
import os
import subprocess
import sys
import tempfile
import time
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-swiftflow")


class SwiftflowHashes(unittest.TestCase):
    def timed(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.swift")
            with open(path, "w") as f:
                f.write(text)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, BIN, path], capture_output=True, text=True, timeout=20)
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-swiftflow did not finish in 20 s")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            return time.time() - start, out.stdout

    def test_hashes(self):
        self.assertLess(self.timed("#" * 50000)[0], 2.5)

    def test_raw_string_still_read(self):
        # a raw string holding a quote does not end early: the request value after it is still followed
        code = ('import Vapor\nfunc h(req: Request) throws -> String {\n    let q = req.query["p"] ?? ""\n'
                '    let s = #"a " b"#\n    return try String(contentsOfFile: q)\n}\n')
        t, out = self.timed(code)
        t2, out2 = self.timed(code.replace('#"a " b"#', '"ab"'))
        self.assertEqual(bool(out.strip()), bool(out2.strip()), out + "|" + out2)


if __name__ == "__main__":
    unittest.main()
