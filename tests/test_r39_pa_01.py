#!/usr/bin/env python3
"""a decision whose id is a list or an object is reported as unusable instead of stopping triage. Synthetic data."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TRIAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-triage")


class IdNotText(unittest.TestCase):
    def test_list_or_object_id(self):
        with tempfile.TemporaryDirectory() as root:
            src = os.path.join(root, "a.py")
            with open(src, "w") as f:
                f.write("import os\n\ndef run(n):\n    os.system('ls ' + n)\n")
            scan = os.path.join(root, "scan.txt")
            with open(scan, "w") as f:
                f.write("FIND\tcode\tHIGH\t%s:4\tinput reaches a shell command [cmd]\twhy\tfix\n" % src)
            dec = os.path.join(root, "d.json")
            env = dict(os.environ, VORWATCH_DIR=root, http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9")
            for bad in (["x"], {"a": 1}):
                with open(dec, "w") as f:
                    json.dump([{"id": bad, "package": "npm:x", "state": "in_triage"}], f)
                for args in ([scan], ["filter", scan]):
                    r = subprocess.run([sys.executable, "-I", TRIAGE] + args + ["--decisions", dec], env=env,
                                       capture_output=True, text=True, timeout=60)
                    self.assertNotIn("Traceback", r.stderr, (bad, args))
                    self.assertIn("FIND" if args[0] == "filter" else "1 problem(s)", r.stdout)
                r = subprocess.run([sys.executable, "-I", TRIAGE, scan, "--decisions", dec], env=env,
                                   capture_output=True, text=True, timeout=60)
                self.assertIn("its id is not text", r.stdout)


if __name__ == "__main__":
    unittest.main()
