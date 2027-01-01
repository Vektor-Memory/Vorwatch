#!/usr/bin/env python3
"""r44 pb-04: the cross-file pass lists 20 problems. 20 Python files that do not parse (old Python 2 code) filled the
list, so the script file limit that was hit later was not said, and the pass read as complete."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
loader = importlib.machinery.SourceFileLoader("vw_taint_pb04", os.path.join(BIN, "vorwatch-taint"))
T = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(T)


class LimitNotHidden(unittest.TestCase):
    def test_file_limit_said_after_many_unparsed_files(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(21):
                with open(os.path.join(d, "old%d.py" % i), "w") as f:
                    f.write('print "hi"\n')
            for i in range(30):
                with open(os.path.join(d, "s%d.js" % i), "w") as f:
                    f.write("const x%d = 1;\n" % i)
            T.MAX_FILES = 25
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = T.main([d])
        self.assertEqual(code, 2)
        self.assertIn("file limit", out.getvalue())


if __name__ == "__main__":
    unittest.main()
