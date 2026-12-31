"""Express routers each mounted on many routers of the level above: the prefix walk tried every chain of mounts,
so a 25 KB file took minutes. It must finish in seconds and still list the full addresses."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def layered(levels, wide):
    out = ["const express = require('express');", "const app = express();"]
    out += ["const r%d_%d = express.Router();" % (k, i) for k in range(levels) for i in range(wide)]
    out += ["app.use('/a%d', r0_%d);" % (i, i) for i in range(wide)]
    out += ["r%d_%d.use('/p%d', r%d_%d);" % (k - 1, j, i, k, i) for k in range(1, levels) for i in range(wide) for j in range(wide)]
    out += ["r%d_%d.get('/x', (req, res) => res.end());" % (levels - 1, i) for i in range(wide)]
    return "\n".join(out) + "\n"


class ManyMounts(unittest.TestCase):
    def test_fast_and_full(self):
        d = tempfile.mkdtemp()
        try:
            for name, text in (("package.json", "{}"), ("app.js", layered(6, 14))):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                     capture_output=True, text=True, timeout=30).stdout
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-routes took over 30 s")
            self.assertLess(time.time() - start, 10)
            self.assertIn("GET /a0/p", out)
            self.assertIn("/x\t", out)
        finally:
            shutil.rmtree(d)


LOOP = """const express = require('express');
const app = express();
const r1 = express.Router();
const p = express.Router();
const r2 = express.Router();
app.use('/r1', r1);
r1.use('/p', p);
p.use('/back', r1);
p.use('/r2', r2);
r1.get('/one', (req, res) => res.end());
r2.get('/two', (req, res) => res.end());
"""


class MountLoop(unittest.TestCase):
    def test_loop_keeps_routes(self):
        """a walk cut short by a loop must not be reused for another router: r2's route was lost"""
        d = tempfile.mkdtemp()
        try:
            for name, text in (("package.json", "{}"), ("app.js", LOOP)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                 capture_output=True, text=True, timeout=30).stdout
            self.assertIn("GET /r1/one\t", out)
            self.assertIn("GET /r1/p/r2/two\t", out)
        finally:
            shutil.rmtree(d)

    def test_layers_with_loop_fast(self):
        d = tempfile.mkdtemp()
        try:
            text = layered(6, 14).replace("\nr5_0.get", "\nr5_0.use('/back', r0_0);\nr5_0.get", 1)
            for name, body in (("package.json", "{}"), ("app.js", text)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(body)
            start = time.time()
            try:
                subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                               capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-routes took over 30 s")
            self.assertLess(time.time() - start, 10)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
