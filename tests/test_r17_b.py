#!/usr/bin/env python3
"""round 17, part b: block enforce fails closed on logs that are no logs, a bad VORWATCH_BLOCK_ALLOW is not taken for the
owner's address, and fix-pr says when it asked the npm registry. A stand-in nginx and a loopback server only; no network."""
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_block as tb   # noqa: E402
import test_fixpr as tf   # noqa: E402


class Enforce(tb.InPlace):
    def test_a_log_that_is_no_log_stops_enforce(self):
        old = time.time() - 30 * 86400
        folder, pipe, text = self.d + "/folder", self.d + "/pipe", self.d + "/notes.txt"
        os.mkdir(folder)
        os.mkfifo(pipe)
        with open(text, "w") as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n")
        os.symlink("/dev/zero", self.d + "/zero")
        for bad in (folder, pipe, text, self.d + "/zero"):
            if not bad.endswith("zero"):
                os.utime(bad, (old, old))
            i = self.apply()
            out = self.vw("enforce", i, "--allow", "none", "--log", bad, "--yes", code=2)
            self.assertIn("was not enforced", out, bad)
            self.assertEqual((self.files(), self.called()), ([], []), bad)
            self.vw("undo", i)

    def test_a_quiet_real_log_is_still_fine(self):
        for body in ("", tb.combined("/x"), tb.combined("/x") * 3):
            with open(self.log, "w") as f:
                f.write(body)
            os.utime(self.log, (1, 1))
            i = self.apply()
            self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", "none", "--yes"))
            self.vw("undo", i)

    def test_only_old_logs_in_the_usual_places(self):
        root = self.d + "/root"
        os.makedirs(root + "/var/log/apache2")
        with open(root + "/var/log/apache2/access.log", "w") as f:
            f.write(tb.combined("/"))
        os.utime(root + "/var/log/apache2/access.log", (1, 1))
        del self.env["VORWATCH_HIT_LOGS"]
        self.env["VORWATCH_SYS_ROOT"] = root
        i = self.apply()
        self.assertIn("no web log was written to since", self.vw("enforce", i, "--allow", "none", "--yes", code=2))
        self.assertEqual((self.files(), self.called()), ([], []))
        with open(root + "/var/log/apache2/access.log", "a") as f:
            f.write(tb.combined("/shop/item/1"))
        self.assertIn("BLOCKING", self.vw("enforce", i, "--allow", "none", "--yes"))

    def test_a_bad_allow_setting_is_not_the_owners_address(self):
        for value in ("203.0.113.300", "0.0.0.0/0", "::/0", "203.0.113.9;", "203.0.113.9 nonsense"):
            i = self.apply()
            self.env["VORWATCH_BLOCK_ALLOW"] = value
            self.assertIn("VORWATCH_BLOCK_ALLOW holds a value", self.vw("enforce", i, "--yes", code=2), value)
            self.assertEqual((self.files(), self.called()), ([], []), value)
            self.vw("undo", i)
        i = self.apply()
        self.env["VORWATCH_BLOCK_ALLOW"] = "203.0.113.9, 2001:db8::/48"
        self.vw("enforce", i, "--yes")
        with open(self.rules + "/http-%s.conf" % i) as f:
            text = f.read()
        self.assertIn("    203.0.113.9/32 1;", text)
        self.assertIn("    2001:db8::/48 1;", text)


class FixPr(tf.Npm):
    def test_a_local_diff_says_what_it_asked(self):
        out = self.go()
        self.assertEqual([p for _, p, _ in self.server.seen], ["/npm/b/1.0.5"])
        self.assertNotIn("Nothing was sent", out)
        self.assertIn("the npm registry (1 package name(s) and version(s)", out)
        self.assertIn("OSV.dev", out)
        self.on("off")
        self.server.seen[:] = []
        out = self.go()
        self.assertEqual(self.server.seen, [])
        self.assertNotIn("npm registry (", out)
        self.assertIn("Asked: OSV.dev", out)


def load_tests(loader, tests, pattern):
    """only the tests written here, not those the base classes bring along"""
    suite = unittest.TestSuite()
    for cls in (Enforce, FixPr):
        suite.addTests(cls(n) for n in sorted(cls.__dict__) if n.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
