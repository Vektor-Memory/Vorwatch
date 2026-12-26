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
for f in _save_state _drop_own _fim_hold_back _fim_list check_file_tree; do eval "$(sed -n "/^$f() {/,/^}/p" "$1")"; done
eval "$(grep -m1 '^_FIM_PATH=' "$1")"
for f in _fim_held_first _fim_ages; do eval "$(sed -n "/^$f() {/,/^}/p" "$1")"; done
alert() { echo "$1"; }
sudo() { shift; "$@"; }
STATE_WRITE_FAILED=""; INSTALL_MANIFEST=/nonexistent; FIM_CHECKS=true; eval "$(grep -m1 '^FIM_SKIP=' "$1")"; DIR="$2"; SYS_ROOT="$3"; VORWATCH_FIM_DIRS=/etc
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
        env = dict(os.environ, LC_ALL="C.UTF-8")   # a UTF-8 locale, as on most servers
        r = subprocess.run(["bash", "-c", RUN, "t", os.path.join(ROOT, "bin", "vorwatch"), os.path.join(self.d, "state"), self.d],
                           capture_output=True, text=True, timeout=60, env=env, errors="replace")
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

    def path(self, name):
        return os.path.join(self.d, "etc", name)

    def test_links_are_watched(self):
        os.makedirs(self.path("systemd/system/multi-user.target.wants"))
        os.symlink("/usr/lib/a", self.path("alt"))
        self.assertEqual(self.check(), [])
        os.symlink("/tmp/x.so", self.path("ld.so.preload"))
        os.symlink("/tmp/evil.service", self.path("systemd/system/multi-user.target.wants/evil.service"))
        os.remove(self.path("alt"))
        os.symlink("/tmp/b", self.path("alt"))
        out = self.check()
        self.assertEqual(len(out), 3, out)
        self.assertTrue(any("added" in o and o.endswith("/etc/ld.so.preload") for o in out), out)
        self.assertTrue(any("added" in o and o.endswith("/evil.service") for o in out), out)
        self.assertTrue(any("changed contents" in o and o.endswith("/etc/alt") for o in out), out)

    def test_old_state_takes_links_in_quietly(self):
        self.put("a", "old")
        os.symlink("/usr/lib/a", self.path("alt"))
        self.check()
        st = os.path.join(self.d, "state", "fim-state.txt")
        with open(st) as f:
            lines = [l for l in f if not l.startswith("#links") and "\tl" not in l]
        with open(st, "w") as f:
            f.writelines(lines)   # as 0.17.0 wrote it
        self.assertEqual(self.check(), [])
        os.symlink("/tmp/x", self.path("new"))
        self.assertEqual(len(self.check()), 1)

    def test_skip_list_is_anchored(self):
        self.put("keep", "x")
        for n in ("profile.d/x.bak.sh", "cnix/evil", "ssh/sshd_config.d/z.swp.conf", "mtab.d/x"):
            os.makedirs(os.path.dirname(self.path(n)), exist_ok=True)
        self.check()
        for n in ("profile.d/x.bak.sh", "cnix/evil", "ssh/sshd_config.d/z.swp.conf", "mtab.d/x", "mtab", "x.bak", "cni/net.conf"):
            self.put(n, "new") if os.path.isdir(os.path.dirname(self.path(n))) else (os.makedirs(os.path.dirname(self.path(n))), self.put(n, "new"))
        out = self.check()
        self.assertEqual(sorted(o.split("/etc/", 1)[1] for o in out),
                         ["cnix/evil", "mtab.d/x", "profile.d/x.bak.sh", "ssh/sshd_config.d/z.swp.conf"], out)

    def test_name_not_utf8(self):
        self.put("keep", "x")
        self.check()
        with open(os.path.join(self.d.encode(), b"etc", b"bad\xff\xfe"), "w") as f:
            f.write("x")
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("added", out[0])

    def test_held_back_name_with_colon(self):
        self.put("f", "x")
        self.check()
        os.mkdir(self.path("n"))
        for i in range(55):
            self.put("n/%02d" % i, "x")
        os.mkdir(self.path("zz: "))
        self.put("zz: /evil", "x")
        seen = self.check()[:50] + self.check()
        self.assertTrue(any(o.endswith("/etc/zz: /evil") for o in seen), seen)

    def test_path_too_long_to_open(self):
        self.put("keep", "x")
        self.check()
        here = os.getcwd()
        os.mkdir(self.path("deep"))
        os.chdir(self.path("deep"))
        try:
            for _ in range(18):
                os.mkdir("d" * 250)
                os.chdir("d" * 250)
            with open("payload", "w") as f:
                f.write("x")
        finally:
            os.chdir(here)
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertTrue(out[0].endswith("/payload"), out)

    def test_new_changes_cannot_starve_a_held_one(self):
        self.put("zz-real", "old")
        os.mkdir(self.path("aa"))
        self.check()
        self.put("zz-real", "new")
        seen = []
        for k in range(3):
            for i in range(60):
                self.put("aa/%d-%02d" % (k, i), "x")
            seen += self.check()
        self.assertEqual(sum(o.endswith("/etc/zz-real") for o in seen), 1, seen)

    def test_mount_inside_folder(self):
        self.put("keep", "x")
        os.mkdir(self.path("cron.d"))
        self.check()
        if subprocess.run(["mount", "-t", "tmpfs", "none", self.path("cron.d")], capture_output=True).returncode != 0:
            self.skipTest("needs a mount (root)")
        self.addCleanup(subprocess.run, ["umount", self.path("cron.d")], capture_output=True)
        self.put("cron.d/job", "x")
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertTrue(out[0].endswith("/etc/cron.d (mount point)"), out)


if __name__ == "__main__":
    unittest.main()
