"""C: a strlen test that covers one strcpy must not hide a second, unchecked strcpy on the same line."""
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_bug_false2 import cflow  # noqa: E402

C = "#include <string.h>\nint main(int argc, char **argv) {\n  char d[64];\n  char e[8];\n%s\n}\n"
GUARD = "if (strlen(argv[1]) >= sizeof(d)) return 1;\n"


class TwoCopies(unittest.TestCase):
    def test_line(self):
        for body, want in ((GUARD + "strcpy(d, argv[1]); strcpy(e, argv[2]);", True), (GUARD + "strcpy(d, argv[1]);", False)):
            with self.subTest(code=body):
                self.assertEqual("buffer" in {f[0] for f in cflow.scan_file("/x/a.c", text=C % body)}, want)


if __name__ == "__main__":
    unittest.main()
