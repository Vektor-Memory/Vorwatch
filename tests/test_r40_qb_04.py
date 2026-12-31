#!/usr/bin/env python3
"""C: a wrapper that runs the program its own command line names stays quiet only when nothing else from outside reaches
the call: execl(argv[1], argv[1], "-c", <network data>) or a program from argv given a line read from stdin is still
reported. Made-up programs."""
import importlib.machinery
import importlib.util
import os
import re
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")
import subprocess
import tempfile

FLAWED = """#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    char buf[256];
    recv(0, buf, sizeof buf, 0);
    execl(argv[1], argv[1], "-c", buf, (char *)0);
    char line[128];
    fgets(line, sizeof line, stdin);
    execlp(argv[1], argv[1], line, (char *)0);
    return 1;
}
"""
WRAPPERS = """#include <stdio.h>
#include <unistd.h>
static void run(char *p, char **a) { execvp(p, a); }
int main(int argc, char **argv) {
    char *prog = argv[1];
    execvp(prog, &argv[1]);
    execv(argv[1], argv + 1);
    run(argv[1], argv + 1);
    return 127;
}
"""


def run(text):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "m.c"), "w", encoding="utf-8") as f:
            f.write(text)
        p = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-cflow"), d], capture_output=True, text=True, timeout=120)
    return {int(re.search(r":(\d+)\s", x).group(1)) for x in p.stdout.splitlines() if "  command  " in x}


class Test(unittest.TestCase):
    def test_other_sources_reported(self):
        self.assertEqual(run(FLAWED), {7, 10})

    def test_wrappers_quiet(self):
        self.assertEqual(run(WRAPPERS), set())


if __name__ == "__main__":
    unittest.main()
