#!/usr/bin/env python3
"""install.sh and `vorwatch uninstall [--purge]` inside a throwaway container.

Confinement: each test runs as root in its own mount and process namespace, in an overlay whose lower layer is
this machine's root folder and whose upper layer is a new temporary folder, entered with chroot. Every write lands
in that temporary folder, which is deleted afterwards. Not run unless root, with unshare, overlayfs and chroot.
VORWATCH_NEED_BOX=1 (the CI job that runs this as root) makes "could not run" a failure, never a quiet skip.
"""
import fnmatch
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
ENV = "env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root " \
      "http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 no_proxy=localhost,127.0.0.1"
OUTER = r'''
B="$1"; S="$2"
mount -t overlay overlay -o lowerdir=/,upperdir=$B/u,workdir=$B/w $B/m || exit 97
mount -t proc proc $B/m/proc && mount --rbind /dev $B/m/dev || exit 97
chroot $B/m %s bash -c "$S"
''' % ENV
# what a fresh box must not hold, so the tests start from nothing
CLEANED = ("/etc/vorwatch /usr/local/share/vorwatch /etc/logrotate.d/vorwatch /root/.vorwatch /var/lib/vorwatch "
           "/usr/local/bin/vorwatch /usr/local/bin/vorwatch-* /usr/local/bin/vorwatch_state.py").split()
CLEAN = "rm -rf %s\n" % " ".join(CLEANED)


def _usable():
    if os.name != "posix" or os.geteuid() != 0:
        return "needs root (it runs only inside a throwaway container)"
    for tool in ("unshare", "chroot", "mount"):
        if not shutil.which(tool):
            return "%s is missing" % tool
    if "overlay" not in open("/proc/filesystems").read():
        return "overlayfs is missing"
    return ""


WHY = _usable()
NEEDED = os.environ.get("VORWATCH_NEED_BOX") == "1"
if WHY and NEEDED:
    sys.exit("the install tests could not run: " + WHY)


@unittest.skipIf(bool(WHY), WHY or "runs")
class InstallBox(unittest.TestCase):
    def box(self, script):
        base = self.base = tempfile.mkdtemp(prefix="vw-box-")
        self.addCleanup(shutil.rmtree, base, True)
        for d in "uwm":
            os.mkdir(os.path.join(base, d))
        r = subprocess.run(["unshare", "--mount", "--pid", "--fork", "--mount-proc", "--propagation", "private",
                            "bash", "-c", OUTER, "_", base, "set -u; cd /; " + CLEAN + script.replace("REPO", REPO)],
                           capture_output=True, text=True, timeout=600)
        if r.returncode == 97:
            self.assertFalse(NEEDED, "the overlay could not be mounted here: " + r.stderr)
            self.skipTest("the overlay could not be mounted here")
        return r.stderr + r.stdout

    def left_behind(self, *tops):
        """what the box added to or took from these folders, read from the overlay's own layer: a file that the machine
        itself writes there meanwhile (an update, a log) is not ours and does not count"""
        out, upper = [], os.path.join(self.base, "u")
        for top in tops:
            for d, dirs, names in os.walk(os.path.join(upper, top)):
                for n in dirs + names:
                    real = os.path.relpath(os.path.join(d, n), upper)
                    gone = stat.S_ISCHR(os.lstat(os.path.join(d, n)).st_mode)     # how overlayfs marks a removed file
                    cleaned = any(fnmatch.fnmatch("/" + real, c) for c in CLEANED)     # gone before the test began
                    if gone == (os.path.lexists("/" + real) and not cleaned):
                        out.append(("removed " if gone else "added ") + real)
        return sorted(out)

    def test_etc_owned_by_another_user_is_refused(self):
        out = self.box(r'''
mkdir /etc/vorwatch; chown 4242:4242 /etc/vorwatch
printf 'only root\n' > /etc/vw-target; chmod 600 /etc/vw-target
ln -s /etc/vw-target /etc/vorwatch/logrotate.sha256; ln -s /etc/vw-target /etc/vorwatch/cloud.conf
bash REPO/install.sh --defaults; echo "rc=$?"
echo "target: $(stat -c %a /etc/vw-target) $(cat /etc/vw-target)"; ls /usr/local/bin | grep -c '^vorwatch$'
''')
        self.assertIn("rc=1", out)
        self.assertIn("belongs to another user", out)
        self.assertIn("target: 600 only root", out)
        self.assertTrue(out.rstrip().endswith("0"), out)

    def test_install_uninstall_purge_leaves_nothing_and_keeps_others(self):
        out = self.box(r'''
SUDO_USER=nobody SUDO_UID=65534 bash REPO/install.sh --defaults >/dev/null; echo "rc=$?"
grep -c '^/root/.vorwatch/alerts.log$' /etc/logrotate.d/vorwatch | sed 's/^/rotates-root-home=/'
SUDO_USER=nobody SUDO_UID=65534 bash REPO/install.sh --defaults | grep -c FAIL | sed 's/^/second-install-fails=/'
mkdir -p /usr/local/share/vorwatch/rules; echo '{}' > /usr/local/share/vorwatch/rules/mine.json
vorwatch uninstall
echo "mine: $(cat /usr/local/share/vorwatch/rules/mine.json)"; rm /usr/local/share/vorwatch/rules/mine.json
rmdir /usr/local/share/vorwatch/rules /usr/local/share/vorwatch
bash REPO/bin/vorwatch uninstall --purge
''')
        self.assertIn("rc=0", out)
        self.assertIn("rotates-root-home=1", out)
        self.assertIn("second-install-fails=0", out)
        self.assertIn("mine: {}", out)
        self.assertIn("Kept /usr/local/share/vorwatch", out)
        self.assertIn("Deleted /etc/vorwatch", out)
        self.assertEqual(self.left_behind("etc", "usr/local", "root", "var/lib"), [], out)

    def test_left_behind_sees_both_kinds(self):
        self.box("echo x > /etc/vw-new; rm -f /etc/hostname; mkdir -p /etc/vw-dir; rmdir /etc/vw-dir")
        self.assertEqual(self.left_behind("etc"), ["added etc/vw-new"] + ["removed etc/hostname"] * os.path.exists("/etc/hostname"))

    def test_uninstall_with_nothing_installed_makes_nothing(self):
        out = self.box(r'''
bash REPO/bin/vorwatch uninstall; echo "rc=$?"
ls -d /root/.vorwatch /var/lib/vorwatch 2>/dev/null | wc -l | sed 's/^/made=/'
''')
        self.assertIn("rc=0", out)
        self.assertIn("made=0", out)
        self.assertNotIn("Kept your settings", out)

    def test_upgrade_makes_a_readable_config_private(self):
        out = self.box(r'''
mkdir -p /etc/vorwatch; cp REPO/vorwatch.conf.example /etc/vorwatch/vorwatch.conf; chmod 644 /etc/vorwatch/vorwatch.conf
bash REPO/install.sh --defaults >/dev/null; stat -c 'mode=%a' /etc/vorwatch/vorwatch.conf
''')
        self.assertIn("mode=600", out)

    def test_purge_keeps_etc_vorwatch_of_another_user(self):
        out = self.box(r'''
bash REPO/install.sh --defaults >/dev/null
echo notes > /etc/vorwatch/notes.txt; chown -R 4242 /etc/vorwatch
vorwatch uninstall --purge; cat /etc/vorwatch/notes.txt
''')
        self.assertIn("Kept /etc/vorwatch: it belongs to", out)
        self.assertIn("notes", out.splitlines()[-1])

    def test_purge_from_a_copy_keeps_what_vorwatch_did_not_make(self):
        out = self.box(r'''
mkdir -p /etc/vorwatch/keys; echo 'VORWATCH_EMAIL=' > /etc/vorwatch/vorwatch.conf
echo notes > /etc/vorwatch/notes.txt; echo k > /etc/vorwatch/keys/k
bash REPO/bin/vorwatch uninstall --purge; find /etc/vorwatch -type f | sort | tr '\n' ' '
''')
        self.assertIn("Kept /etc/vorwatch", out)
        self.assertEqual("/etc/vorwatch/keys/k /etc/vorwatch/notes.txt", out.splitlines()[-1].strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)
