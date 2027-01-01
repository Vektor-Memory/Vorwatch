"""Go: route calls that are never closed. Each route read its handler argument up to the end of the file and listed
every word in it, so a 50 KB file took about 9 s. It must stay fast and keep the route."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class GoUnclosed(unittest.TestCase):
    def test_fast(self):
        d = tempfile.mkdtemp()
        try:
            text = 'package main\nimport "github.com/gin-gonic/gin"\nfunc main(){ r := gin.Default()\n' + 'r.GET("/x", ' * 4000
            for name, body in (("go.mod", "module x\n"), ("main.go", text)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(body)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                     capture_output=True, text=True, timeout=60).stdout
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-routes took over 60 s")
            self.assertLess(time.time() - start, 3)
            self.assertIn("GET /x\t", out)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
