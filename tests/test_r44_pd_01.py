"""strcpy after a strlen test whose block does not always leave: a return under another if, or no return at all
(the word only in a message), must still be reported as a buffer overflow."""
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_bug_false2 import C, cflow, more  # noqa: E402

COPY = "\nstrcpy(d, argv[1]);"
OPEN = ['if (strlen(argv[1]) >= sizeof(d)) { if (argc > 5) return 1; puts("long"); }' + COPY,
        'if (strlen(argv[1]) >= sizeof(d)) { puts("will not return"); }' + COPY,
        'if (strlen(argv[1]) >= 64) { warn(); if (argc) exit(1); }' + COPY]
SHUT = ['if (strlen(argv[1]) >= sizeof(d)) { puts("long"); return 1; }' + COPY,
        'if (strlen(argv[1]) >= 64) { if (argc) puts("x"); exit(1); }' + COPY]


class StrlenBlock(unittest.TestCase):
    def test_block(self):
        for body, want in [(b, True) for b in OPEN] + [(b, False) for b in SHUT]:
            with self.subTest(code=body):
                self.assertEqual("buffer" in {f[0] for f in cflow.scan_file("/x/a.c", text=C % body)}, want)
                self.assertEqual("buffer" in {r for r, _ in more.scan_text(C % body, "c")}, want)


if __name__ == "__main__":
    unittest.main()
