"""Running a helper directly with --help prints its usage instead of an error about a file called --help."""
import pathlib
import subprocess
import sys
import unittest

BIN = pathlib.Path(__file__).resolve().parent.parent / "bin"


class Help(unittest.TestCase):
    def test_help(self):
        for name in ("imagescan", "jsflow", "markup", "openvex"):
            for flag in ("--help", "-h"):
                with self.subTest(name=name, flag=flag):
                    r = subprocess.run([sys.executable, "-B", str(BIN / f"vorwatch-{name}"), flag], capture_output=True, text=True, timeout=60)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertTrue(r.stdout.startswith(f"vorwatch-{name}"), r.stdout[:200] + r.stderr[-200:])


if __name__ == "__main__":
    unittest.main()
