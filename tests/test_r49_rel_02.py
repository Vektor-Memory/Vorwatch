#!/usr/bin/env python3
"""npm can skip postinstall (--ignore-scripts, and npm 12 by default), and a Windows pack holds no executable bits:
vorwatch must still find its helpers, which it runs through python3."""
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "bin")


@unittest.skipIf(os.name != "posix", "needs file modes")
class NoExecutableBits(unittest.TestCase):
    def test_helpers_are_found(self):
        with tempfile.TemporaryDirectory() as d:
            for f in glob.glob(os.path.join(BIN, "vorwatch*")):
                shutil.copyfile(f, os.path.join(d, os.path.basename(f)))
                os.chmod(os.path.join(d, os.path.basename(f)), 0o644)
            none = os.path.join(d, "none")
            # a real, empty folder: the test is about finding the helper, not about scanning this machine
            empty = os.path.join(d, "app")
            os.mkdir(empty)
            env = dict(os.environ, HOME=d, VORWATCH_DIR=os.path.join(d, "data"), VORWATCH_CONFIG=none,
                       VORWATCH_CLOUD_CONF=none, VORWATCH_OFFLINE="true", VORWATCH_LIB_ROOTS=none,
                       VORWATCH_APP_DIRS=empty, VORWATCH_SYS_ROOT=empty, VORWATCH_WEB_ROOTS="none", PATH="/usr/bin:/bin")
            res = subprocess.run(["bash", os.path.join(d, "vorwatch"), "app"], env=env,
                                 capture_output=True, text=True, timeout=300)
            self.assertNotIn("helper is missing", res.stdout + res.stderr)
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            self.assertNotRegex(f.read(), r'-x "\$d/vorwatch-')


if __name__ == "__main__":
    unittest.main()
