"""A run that ends INCOMPLETE gets no grade: a Podfile.lock looked up offline must not print A and exit 3."""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True


class NoGrade(unittest.TestCase):
    def test_offline_podfile_lock(self):
        with tempfile.TemporaryDirectory() as d:
            app, db, out, kev = (os.path.join(d, x) for x in ("app", "db", "out", "kev.txt"))
            os.mkdir(app)
            os.mkdir(db, 0o700)
            with open(os.path.join(app, "Podfile.lock"), "w") as f:
                f.write("PODS:\n  - Alamofire (5.4.0)\n\nSPEC REPOS:\n  trunk:\n    - Alamofire\n\nCOCOAPODS: 1.15.2\n")
            with open(kev, "w") as f:
                f.write("CVE-2000-0001\n")
            r = subprocess.run([sys.executable, os.path.join(HERE, "..", "bin", "vorwatch-ci"), app, "--online-libs",
                                "--out", out, "--kev", kev], capture_output=True, text=True, timeout=600,
                               env=dict(os.environ, VORWATCH_OSV_DB=db, VORWATCH_OFFLINE="true"))
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
            self.assertIn("not graded", r.stdout)
            self.assertNotIn("grade: A", r.stdout)


if __name__ == "__main__":
    unittest.main()
