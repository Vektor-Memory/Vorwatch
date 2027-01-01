"""Flask named in a comma import is still read as a Flask application"""
import os
import subprocess
import sys
import tempfile
import unittest

ROUTES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-routes")


class CommaImport(unittest.TestCase):
    def test_import_os_flask(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write('import os, flask\napp = flask.Flask(__name__)\n@app.route("/p")\ndef p():\n    return "ok"\n')
            out = subprocess.run([sys.executable, "-I", ROUTES, d], capture_output=True, text=True, timeout=60).stdout
        self.assertIn("ROUTE\tGET /p\t", out)


if __name__ == "__main__":
    unittest.main()
