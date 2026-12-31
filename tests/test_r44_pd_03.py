"""Flask blueprints each registered on many blueprints of the level above: the prefix walk tried every chain,
so a 60 KB file took many seconds. It must finish fast and still give the full addresses."""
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
    out = ["from flask import Flask, Blueprint", "app = Flask(__name__)"]
    out += ["b%d_%d = Blueprint('b%d_%d', __name__)" % (k, i, k, i) for k in range(levels) for i in range(wide)]
    out += ["app.register_blueprint(b0_%d, url_prefix='/a%d')" % (i, i) for i in range(wide)]
    out += ["b%d_%d.register_blueprint(b%d_%d, url_prefix='/p%d')" % (k - 1, j, k, i, i)
            for k in range(1, levels) for i in range(wide) for j in range(wide)]
    out += ["@b%d_%d.route('/x')\ndef f%d():\n    return ''" % (levels - 1, i, i) for i in range(wide)]
    return "\n".join(out) + "\n"


class ManyBlueprints(unittest.TestCase):
    def test_fast_and_full(self):
        d = tempfile.mkdtemp()
        try:
            for name, text in (("requirements.txt", "flask\n"), ("main.py", layered(6, 16))):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                     capture_output=True, text=True, timeout=40).stdout
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-routes took over 40 s")
            self.assertLess(time.time() - start, 5)
            self.assertIn("/a0/p", out)
            self.assertIn("/x\t", out)
        finally:
            shutil.rmtree(d)


LOOP = """from flask import Flask, Blueprint
app = Flask(__name__)
r1 = Blueprint('r1', __name__)
p = Blueprint('p', __name__)
r2 = Blueprint('r2', __name__)
app.register_blueprint(r1, url_prefix='/r1')
r1.register_blueprint(p, url_prefix='/p')
p.register_blueprint(r1, url_prefix='/back')
p.register_blueprint(r2, url_prefix='/r2')
@r1.route('/one')
def one():
    return ''
@r2.route('/two')
def two():
    return ''
"""


class BlueprintLoop(unittest.TestCase):
    def test_loop_keeps_routes(self):
        """a walk cut short by a loop must not be reused for another blueprint: r2's route was lost"""
        d = tempfile.mkdtemp()
        try:
            for name, text in (("requirements.txt", "flask\n"), ("main.py", LOOP)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-routes"), d],
                                 capture_output=True, text=True, timeout=30).stdout
            self.assertIn("GET /r1/one\t", out)
            self.assertIn("GET /r1/p/r2/two\t", out)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
