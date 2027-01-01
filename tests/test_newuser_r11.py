#!/usr/bin/env python3
"""Round 11 new-user walkthrough: the README puts the Vorwatch copy where the checks do not read it (its test files are
unsafe on purpose), and install.sh warns, before any question, when it runs from a folder the checks read."""
import os
import re
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def warn_block():
    text = read("install.sh")
    start = text.index("# the checks read /home, /root, /opt, /srv and /var/www")
    end = text.index("\nfi\n", start) + 4
    return text, start, text[start:end]


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class CopyOutsideScannedFolders(unittest.TestCase):
    def run_block(self, script_dir, has_tests=True):
        _, _, block = warn_block()
        if has_tests:   # the copy's own folders are faked, the folder name is what is tested
            block = block.replace('[ -d "$SCRIPT_DIR/parity/fixtures" ] || [ -d "$SCRIPT_DIR/tests" ]', "true")
        else:
            block = block.replace('[ -d "$SCRIPT_DIR/parity/fixtures" ] || [ -d "$SCRIPT_DIR/tests" ]', "false")
        return subprocess.run(["bash", "-c", block], env=dict(os.environ, SCRIPT_DIR=script_dir),
                              capture_output=True, text=True, timeout=30).stdout

    def test_warns_in_scanned_folders(self):
        for d in ("/home/dana/Vorwatch", "/root/Vorwatch", "/opt/Vorwatch", "/srv/x/Vorwatch", "/var/www/Vorwatch"):
            out = self.run_block(d)
            self.assertIn("[WARN] This copy of Vorwatch is in %s" % d, out, d)
            self.assertIn("/usr/local/src/Vorwatch", out, d)

    def test_quiet_elsewhere_and_for_npm(self):
        for d in ("/usr/local/src/Vorwatch", "/home2/Vorwatch", "/srvx/Vorwatch", "/rootfs/Vorwatch"):
            self.assertEqual(self.run_block(d), "", d)
        # the npm package has no test files: no warning even under /root
        self.assertEqual(self.run_block("/root/.nvm/lib/node_modules/@vektormemory/vorwatch", has_tests=False), "")

    def test_warning_comes_before_the_first_question(self):
        text, start, _ = warn_block()
        self.assertLess(start, text.index("read -rp"))

    def test_readme_clone_folder_is_not_read_by_default(self):
        readme = read("README.md")
        clone = re.search(r"git clone -b release-[^\n]*?\.git (/\S+)", readme)
        self.assertIsNotNone(clone, "README clones into a named folder")
        dest = clone.group(1)
        self.assertIn("cd %s" % dest, readme)
        self.assertIn("cd %s && sudo git pull" % dest, readme)   # upgrade uses the same folder
        # the default folders of the application, posture and library checks
        roots = set()
        app = read("bin", "vorwatch-appscan")
        m = re.search(r'for d in \(("/srv"[^)]*)\) if os\.path\.isdir', app)
        self.assertIsNotNone(m)
        roots |= set(re.findall(r'"(/[^"]+)"', m.group(1)))
        pc = read("bin", "vorwatch-pcommon")
        m = re.search(r'for d in \(("/home"[^)]*)\)\]', pc)
        self.assertIsNotNone(m)
        roots |= set(re.findall(r'"(/[^"]+)"', m.group(1)))
        self.assertTrue({"/home", "/root", "/opt", "/srv", "/var/www"} <= roots, roots)
        for r in roots:
            self.assertFalse(dest == r or dest.startswith(r + "/"), (dest, r))


class Hints(unittest.TestCase):
    def test_switch_hint_is_the_readme_command(self):
        """notify --test tells how to switch a channel on in the words README uses, with sudo"""
        import tempfile
        d = tempfile.mkdtemp()
        env = dict(os.environ, HOME=d, VORWATCH_CLOUD_CONF=os.path.join(d, "cloud.conf"),
                   VORWATCH_CONFIG=os.path.join(d, "none.conf"), http_proxy="http://127.0.0.1:9",
                   https_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9")
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-notify-chat"), "--test"], env=env,
                           capture_output=True, text=True, timeout=60)
        out = r.stdout + r.stderr
        self.assertIn("discord is off (turn it on with: sudo vorwatch cloud on discord)", out)
        self.assertNotIn("vorwatch-cloud on", out)
        self.assertIn("Blocklist not yet downloaded — run: sudo vorwatch check", read("bin", "vorwatch"))


if __name__ == "__main__":
    unittest.main()
