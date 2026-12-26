#!/usr/bin/env python3
"""As root, `uninstall --purge` from a copy must leave /etc/vorwatch when it was told to work somewhere else.

Nothing is deleted: only the text of cmd_uninstall is run, with stand-ins for every function and command it could
change the machine with. `id -u` is faked to say root, and _purge_dir only prints the folder it was given.
"""
import os
import re
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
SYSTEM = ("/usr/local/bin/vorwatch", "/usr/local/share/vorwatch/installed-files", "/etc/vorwatch/installed.sha256")
STUBS = ('id() { echo 0; }\n_uncron() { :; }\nok() { echo "$*"; }\nwarn() { echo "$*"; }\ngetent() { :; }\n'
         'rm() { echo "UNEXPECTED rm $*"; }\nrmdir() { :; }\n_purge_dir() { echo "PURGE $1"; }\n')


@unittest.skipIf(os.name != "posix" or not shutil.which("bash"), "the vorwatch command is a shell script for Linux")
@unittest.skipIf(any(os.path.exists(p) for p in SYSTEM), "Vorwatch is installed here, so the copy case cannot be shown")
class PurgeFromCopy(unittest.TestCase):
    def purge(self, env_dir="", config="/etc/vorwatch/vorwatch.conf"):
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            func = re.search(r"^cmd_uninstall\(\) \{.*?^\}\n", f.read(), re.M | re.S).group(0)
        script = STUBS + func + '_env_dir="$1"; CONFIG_FILE="$2"; DIR=/nonexistent/data; HOME=/nonexistent/home\n' \
                                'unset SUDO_USER\ncmd_uninstall --purge\n'
        r = subprocess.run(["bash", "-c", script, "not-installed", env_dir, config], capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("UNEXPECTED", r.stdout)
        return r.stdout.splitlines()

    def test_default_copy_still_purges_settings(self):
        self.assertIn("PURGE /etc/vorwatch", self.purge())

    def test_data_folder_elsewhere_keeps_settings(self):
        self.assertNotIn("PURGE /etc/vorwatch", self.purge(env_dir="/nonexistent/data"))

    def test_config_elsewhere_keeps_settings(self):
        self.assertNotIn("PURGE /etc/vorwatch", self.purge(config="/nonexistent/other.conf"))


if __name__ == "__main__":
    unittest.main()
