"""st-01: "vorwatch baseline" on a full disk (or killed part way) left a short baseline.txt and said it was captured,
so the critical file check was silently off. It is now replaced whole or not at all, and a damaged one is said."""
import os
import shutil
import subprocess
import tempfile
import unittest

from r48_st_shell import BASH, run

OLD = "# captured before\n## file_hashes\n"


@unittest.skipUnless(BASH, "needs a POSIX shell")
class Baseline(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "baseline.txt"), "w", newline="\n") as f:
            f.write(OLD)

    def read(self):
        with open(os.path.join(self.d, "baseline.txt")) as f:
            return f.read()

    def test_failed_write_keeps_the_old_one(self):
        os.mkdir(os.path.join(self.d, "baseline.txt.new"))
        os.mkdir(os.path.join(self.d, "baseline.txt.new", "baseline.txt"))     # the write and the rename both fail
        r = run(self.d, "cmd_baseline")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Baseline captured", r.stdout)
        self.assertEqual(self.read(), OLD)

    def test_good_write(self):
        r = run(self.d, "cmd_baseline")
        self.assertIn("Baseline captured", r.stdout, r.stderr)
        self.assertIn("## file_hashes", self.read())
        self.assertFalse(os.path.exists(os.path.join(self.d, "baseline.txt.new")))

    def test_cut_baseline_is_not_silent(self):
        with open(os.path.join(self.d, "baseline.txt"), "w") as f:
            f.write("# captured before\n## listening_ports\n")
        self.assertIn("cut short or damaged", run(self.d, "_gaps").stdout)


if __name__ == "__main__":
    unittest.main()
