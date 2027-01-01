"""Three failures: a C++ range-for aborted cflow, a property of another file's object aborted taint, and a
Dockerfile of blank lines stalled the context check."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def put(folder, name, text):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write(text)


def run(tool, folder):
    p = subprocess.run([sys.executable, os.path.join(BIN, tool), folder], capture_output=True, text=True, timeout=120)
    return p.stdout + p.stderr


class Crashes(unittest.TestCase):
    def test_cflow_range_for(self):
        with tempfile.TemporaryDirectory() as d:
            put(d, "main.cpp", "#include <string>\n#include <vector>\nint main() {\n  std::vector<std::string> a = {\"x\"};\n"
                "  for (const auto& s : a) { puts(s.c_str()); }\n  int n[2] = {1, 2};\n  for (int v : n) { v++; }\n  return 0;\n}\n")
            out = run("vorwatch-cflow", d)
        self.assertNotIn("Traceback", out)
        self.assertNotIn("Error", out)

    def test_taint_property_of_another_file(self):
        with tempfile.TemporaryDirectory() as d:
            put(d, "lib.py", "class Version:\n    def __init__(self, text):\n        self.text = text\n\n"
                "    @property\n    def public(self):\n        return self.text\n")
            put(d, "app.py", "import os\nfrom flask import request\nfrom lib import Version\n\n\ndef go():\n"
                "    os.system(Version(request.args['v']).public)\n")
            out = run("vorwatch-taint", d)
        self.assertNotIn("not analysed", out)
        self.assertIn("FIND", out)

    def test_context_blank_lines(self):
        loader = importlib.machinery.SourceFileLoader("vw_ctx", os.path.join(BIN, "vorwatch-context"))
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("vw_ctx", loader))
        loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as d:
            here = os.path.join(d, "shop")
            os.mkdir(here)
            put(here, "Dockerfile", "FROM python:3\n" + "\n" * 60000 + "x\n")
            start = time.time()
            self.assertTrue(mod.built_here(here, "shop"))
            self.assertLess(time.time() - start, 5)


if __name__ == "__main__":
    unittest.main()
