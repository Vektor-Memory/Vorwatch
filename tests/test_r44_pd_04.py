"""Go: routes on a group name that other functions also define. Each route looked up the function of every such
group again, so a 50 KB file took seconds. It must stay fast."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def program(funcs, routes):
    out = ["package main", 'import "github.com/gin-gonic/gin"']
    out += ['func f%d(r *gin.Engine) {\n\tg := r.Group("/a%d")\n\t_ = g\n}' % (i, i) for i in range(funcs)]
    out += ["func last(r *gin.Engine) {"] + ['\tg.GET("/y%d", h)' % i for i in range(routes)] + ["}"]
    out += ["func main() {\n\tr := gin.Default()\n\tg := r.Group(\"/v1\")\n\tg.GET(\"/ok\", h)\n}"]
    return "\n".join(out) + "\n"


class GoGroups(unittest.TestCase):
    def test_fast(self):
        d = tempfile.mkdtemp()
        try:
            for name, text in (("go.mod", "module x\n"), ("main.go", program(750, 750))):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            start = time.time()
            out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                 capture_output=True, text=True, timeout=60).stdout
            self.assertLess(time.time() - start, 3)
            self.assertIn("GET /v1/ok", out)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
