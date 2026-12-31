"""A file under integrations/ that shares its name with one in bin/ is a copy of it, and must stay one."""
import os
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(path):
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


def copies():
    """(copy, original) paths; logrotate/vorwatch only shares the program's name"""
    for folder, _, names in os.walk(os.path.join(ROOT, "integrations")):
        for name in names:
            original = os.path.join(ROOT, "bin", name)
            if os.path.isfile(original) and os.path.basename(folder) != "logrotate":
                yield os.path.join(folder, name), original


class Drift(unittest.TestCase):
    def test_copies_match_bin(self):
        found = list(copies())
        self.assertIn("vorwatch-notify-chat", [os.path.basename(c) for c, _ in found])
        for copy, original in found:
            with self.subTest(copy=os.path.relpath(copy, ROOT)):
                self.assertTrue(read(copy) == read(original), "copy bin/%s over it" % os.path.basename(original))


if __name__ == "__main__":
    unittest.main()
