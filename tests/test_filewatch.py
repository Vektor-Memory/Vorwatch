#!/usr/bin/env python3
"""FILE-WATCH: the limit on alerts loses nothing, and odd file names hide nothing."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RUN = r'''
set -uo pipefail
for f in _save_state _drop_own _fim_hold_back check_file_tree; do eval "$(sed -n "/^$f() {/,/^}/p" "$1")"; done
alert() { echo "$1"; }
sudo() { shift; "$@"; }
STATE_WRITE_FAILED=""; INSTALL_MANIFEST=/nonexistent; FIM_CHECKS=true; FIM_SKIP='^$'; DIR="$2"; SYS_ROOT="$3"; VORWATCH_FIM_DIRS=/etc
check_file_tree
'''


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class FileWatch(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.mkdir(os.path.join(self.d, "etc"))
        os.mkdir(os.path.join(self.d, "state"))

    def put(self, name, text):
        with open(os.path.join(self.d, "etc", name), "w") as f:
            f.write(text)

    def check(self):
        r = subprocess.run(["bash", "-c", RUN, "t", os.path.join(ROOT, "bin", "vorwatch"), os.path.join(self.d, "state"), self.d],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def test_limit_loses_nothing(self):
        names = ["a%03d" % i for i in range(70)]
        for n in names + ["shadow", "gone"]:
            self.put(n, "old")
        self.assertEqual(self.check(), [])
        for n in names + ["shadow", "new"]:
            self.put(n, "new")
        os.remove(os.path.join(self.d, "etc", "gone"))
        first = self.check()
        self.assertIn("/etc/shadow", first[0])
        self.assertEqual(len(first), 51, first)
        second = self.check()
        seen = first[:50] + second
        for n in names + ["shadow", "new", "gone"]:
            self.assertEqual(sum(line.endswith("/etc/" + n) for line in seen), 1, n)
        self.assertEqual(self.check(), [])

    def test_tab_in_name(self):
        self.put("x\ty", "old")
        self.check()
        self.put("x\ty", "new")
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("contents", out[0])


if __name__ == "__main__":
    unittest.main()
