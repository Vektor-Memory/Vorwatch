"""execlp of a program that runs what its arguments say (another interpreter, a wrapper that starts a program) is
still a command finding; a plain program such as ping stays quiet."""
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_bug_false2 import C, cflow, more  # noqa: E402

RUNS = ["nodejs", "deno", "npx", "pypy3", "Rscript", "osascript", "time", "strace", "nsenter", "pkexec", "runuser", "tmux", "mksh"]


class Wrappers(unittest.TestCase):
    def test_programs(self):
        for prog, want in [(p, True) for p in RUNS] + [("ping", False), ("/bin/ls", False)]:
            body = 'execlp("%s", "%s", "-e", argv[1], NULL);' % (prog, prog)
            with self.subTest(program=prog):
                self.assertEqual("command" in {f[0] for f in cflow.scan_file("/x/a.c", text=C % body)}, want)
                self.assertEqual("command" in {r for r, _ in more.scan_text(C % body, "c")}, want)


if __name__ == "__main__":
    unittest.main()
