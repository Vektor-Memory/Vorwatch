#!/usr/bin/env python3
"""C: a wrapper that runs the program its own command line names (execvp(argv[1], argv + 1), no shell) is ordinary
and stays quiet; system() of a line built from argv, a program named by the environment and sh -c of argv are still
reported. Made-up programs."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
WRAPPER = """#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s PROGRAM [ARGS]\\n", argv[0]); return 2; }
    execvp(argv[1], argv + 1);
    perror("execvp");
    return 127;
}
"""
FLAWED = """#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char *argv[]) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "ls %s", argv[1]);
    system(cmd);
    execvp(getenv("CMD"), argv);
    execl("/bin/sh", "sh", "-c", argv[1], (char *)0);
    return 1;
}
"""


def run(text):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "m.c"), "w", encoding="utf-8") as f:
            f.write(text)
        p = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-cflow"), d], capture_output=True, text=True, timeout=120)
    return [line for line in p.stdout.splitlines() if "  command  " in line]


class Test(unittest.TestCase):
    def test_wrapper_quiet(self):
        self.assertEqual(run(WRAPPER), [])

    def test_flaws_still_reported(self):
        lines = {int(re.search(r":(\d+)\s", x).group(1)) for x in run(FLAWED)}
        self.assertEqual(lines, {7, 8, 9})


if __name__ == "__main__":
    unittest.main()
