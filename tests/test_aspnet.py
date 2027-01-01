#!/usr/bin/env python3
"""C# controller parameters, bare Redirect; cloud switches without write access."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
loader = importlib.machinery.SourceFileLoader("csflow", os.path.join(BIN, "vorwatch-csflow"))
cs = importlib.util.module_from_spec(importlib.util.spec_from_loader("csflow", loader))
loader.exec_module(cs)

SQL = 'var c = new SqlCommand("select * from t where n=\'" + n + "\'");'


def found(method, cls=""):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "A.cs")
        with open(path, "w") as f:
            f.write("using System;\n%s\npublic class A : ControllerBase {\n%s\n}\n" % (cls, method))
        return {x[0] for x in cs.Flow(cs.Project(d)).scan_file(path)}


class Actions(unittest.TestCase):
    def test_reported(self):
        self.assertIn("sql", found('[HttpGet] public void F(string n) { %s }' % SQL))
        self.assertIn("sql", found('public void F(string n) { %s }' % SQL, "[ApiController]"))
        self.assertIn("command", found('[HttpPost("x")] public void F(string n) { System.Diagnostics.Process.Start(n); }'))
        self.assertIn("redirect", found('[HttpGet] public object F(string n) { return Redirect(n); }'))

    def test_left_alone(self):
        self.assertNotIn("sql", found('public void F(string n) { %s }' % SQL))
        self.assertNotIn("sql", found('[HttpGet] public void F(int n) { %s }' % SQL))
        self.assertNotIn("sql", found('[NonAction] public void F(string n) { %s }' % SQL, "[ApiController]"))
        self.assertNotIn("redirect", found('[HttpGet] public object F(string n) { return Redirect("/home"); }'))


class Cloud(unittest.TestCase):
    def test_no_write_access_is_a_message(self):
        with tempfile.TemporaryDirectory() as d:
            blocker = os.path.join(d, "file")
            open(blocker, "w").close()
            env = dict(os.environ, VORWATCH_CLOUD_CONF=os.path.join(blocker, "cloud.conf"))
            r = subprocess.run([sys.executable, "-B", os.path.join(BIN, "vorwatch-cloud"), "offline", "on"],
                               env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("nothing was changed", r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("now on", r.stdout)


if __name__ == "__main__":
    unittest.main()
