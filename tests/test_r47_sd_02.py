"""sd-02: vorwatch-phpflow took over 5 s on 50 KB of blank lines or carriage returns (CodeIgniter namespace search)"""
import os
import subprocess
import sys
import tempfile
import time
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-phpflow")


class PhpflowBlankLines(unittest.TestCase):
    def timed(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.php")
            with open(path, "w") as f:
                f.write(text)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, BIN, path], capture_output=True, text=True, timeout=20)
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-phpflow did not finish in 20 s")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            return time.time() - start

    def test_blank(self):
        self.assertLess(self.timed("\n" * 50000), 2.5)
        self.assertLess(self.timed("\r" * 50000), 2.5)


if __name__ == "__main__":
    unittest.main()
