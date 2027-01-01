#!/usr/bin/env python3
"""the changelog said an anchored verdict is open on the dashboard only "until the next vorwatch triage", but triage
never records the file's new hash, so it stays open there until the verdict is recorded again. Synthetic code."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_l = importlib.machinery.SourceFileLoader("vwt_r39_pa_04", os.path.join(HERE, "..", "bin", "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)


class DashboardClaim(unittest.TestCase):
    def test_triage_does_not_renew_the_hash_and_the_text_says_so(self):
        with tempfile.TemporaryDirectory() as root:
            src, scan = os.path.join(root, "a.py"), os.path.join(root, "scan.txt")
            with open(src, "w") as f:
                f.write("import os\n\ndef run(n):\n    os.system('ls ' + n)\n")
            with open(scan, "w") as f:
                f.write("FIND\tcode\tHIGH\t%s:4\tinput reaches a shell command [cmd]\twhy\tfix\n" % src)
            dec = os.path.join(root, "decisions.json")
            os.environ["VORWATCH_DECISIONS"] = dec   # the default list keeps file and file_sha for the dashboard
            ident = t.triage(t.vwg.read_inputs([scan])[0])[0][0]["id"]
            t.false_alarm(ident, "checked", [scan], dec)
            with open(dec) as f:
                sha = json.load(f)[0]["file_sha"]
            with open(src, "a") as f:
                f.write("\n# edited\n")
            self.assertTrue(t.triage(t.vwg.read_inputs([scan])[0], decisions_file=dec)[0][0]["ignored"])
            with open(dec) as f:
                self.assertEqual(json.load(f)[0]["file_sha"], sha)
        with open(os.path.join(HERE, "..", "CHANGELOG.md"), encoding="utf-8") as f:
            self.assertNotIn("as open until the next `vorwatch triage`", f.read())


if __name__ == "__main__":
    unittest.main()
