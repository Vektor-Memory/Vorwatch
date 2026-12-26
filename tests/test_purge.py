#!/usr/bin/env python3
"""`vorwatch uninstall [--purge]` in a throwaway folder.

Confinement: it runs only as an ordinary user (so the system refuses writes to system files and other users'
crontabs), on a copy of the script (never the installed one), with an empty environment that points every
folder into the temporary one, and with stand-ins for crontab, sudo and getent first on PATH. As root, or
when the stand-ins are not the ones found, it is skipped.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
STUBS = {
    "crontab": '#!/bin/sh\ncase "$*" in\n  -l) cat "$FAKE_CRON" ;;\n  -) cat > "$FAKE_CRON.new" && mv "$FAKE_CRON.new" "$FAKE_CRON" ;;\n  *) exit 1 ;;\nesac\n',
    "sudo": "#!/bin/sh\nexit 1\n",
    "getent": "#!/bin/sh\nexit 2\n",
}
OTHER = "0 1 * * * /opt/backup.sh # not vorwatch\n"


@unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
@unittest.skipIf(os.name == "posix" and os.geteuid() == 0, "root could reach real system files, so not run")
class Purge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = os.path.realpath(self.tmp.name)
        self.t = t
        for d in ("bin", "stubs", "home"):
            os.mkdir(os.path.join(t, d))
        self.script = os.path.join(t, "bin", "vorwatch")
        shutil.copy(os.path.join(BIN, "vorwatch"), self.script)
        for name, text in STUBS.items():
            path = os.path.join(t, "stubs", name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.cron = os.path.join(t, "cron")
        line = '*/15 * * * * %s check >> "/x/cron.log" 2>&1\n'
        self.own = line % self.script
        # a second copy, a joined command and a switched-off line are not this program's
        self.other = OTHER + line % "/home/a/tools/vorwatch" + "0 2 * * * ./deploy.sh; " + self.own[13:] + "# " + self.own
        with open(self.cron, "w") as f:
            f.write(self.own + self.other)
        self.env = {"PATH": os.path.join(t, "stubs") + ":/usr/bin:/bin", "HOME": os.path.join(t, "home"),
                    "FAKE_CRON": self.cron, "VORWATCH_CONFIG": os.path.join(t, "none.conf"),
                    "VORWATCH_CLOUD_CONF": os.path.join(t, "cloud.conf")}
        for name in STUBS:
            found = subprocess.run(["bash", "-c", "command -v " + name], env=self.env,
                                   capture_output=True, text=True).stdout.strip()
            if found != os.path.join(t, "stubs", name):
                self.skipTest("the stand-in for %s is not the one found, so not run" % name)

    def data(self, name, marker="baseline.txt", marked=True):
        d = os.path.join(self.t, name)
        os.mkdir(d)
        for n in (marker,) + ((".vorwatch-data",) if marked else ()):
            with open(os.path.join(d, n), "w") as f:
                f.write("x\n")
        return d

    def uninstall(self, folder, *args):
        self.assertTrue(folder.startswith(self.t + os.sep))
        return subprocess.run(["bash", self.script, "uninstall"] + list(args), env=dict(self.env, VORWATCH_DIR=folder),
                              capture_output=True, text=True, timeout=60)

    def cron_text(self):
        with open(self.cron) as f:
            return f.read()

    def test_install_keeps_the_users_own_lines(self):
        d = self.data("vorwatch-data")
        mine = self.other + "0 3 * * * echo vorwatch check && ./mine.sh\n0 4 * * 1 my vorwatch report --range 7d --email\n"
        with open(self.cron, "w") as f:
            f.write(self.own + mine)
        r = subprocess.run(["bash", self.script, "install"], env=dict(self.env, VORWATCH_DIR=d),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        text = self.cron_text()
        self.assertTrue(text.startswith(mine), text)
        added = text[len(mine):].splitlines()
        self.assertEqual(len(added), 1, text)
        self.assertIn(self.script + " check >> ", added[0])

    def test_without_purge_data_stays(self):
        d = self.data("vorwatch-data")
        r = self.uninstall(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(d, "baseline.txt")))
        self.assertEqual(self.cron_text(), self.other)

    def test_purge_deletes_data_and_keeps_other_cron_lines(self):
        d, beside = self.data("vorwatch-data"), self.data("keep-me")
        r = self.uninstall(d, "--purge")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(d), r.stdout + r.stderr)
        self.assertTrue(os.path.isdir(beside))
        self.assertEqual(self.cron_text(), self.other)

    def test_purge_deletes_every_file_it_made(self):
        # files Vorwatch itself writes there used to keep the folder, with a note blaming the user for them
        d = self.data("vorwatch-data")
        for n in ("dropper-state.txt.list", "rootkit-last-scan.txt", "fim-held.txt", "once-hostlogs-unread.txt"):
            with open(os.path.join(d, n), "w") as f:
                f.write("x\n")
        r = self.uninstall(d, "--purge")
        self.assertFalse(os.path.exists(d), r.stdout + r.stderr)

    def test_purge_keeps_a_source_checkout(self):
        d = self.data("vorwatch-src")
        os.mkdir(os.path.join(d, ".git"))
        self.uninstall(d, "--purge")
        self.assertTrue(os.path.isfile(os.path.join(d, "baseline.txt")))

    def test_purge_keeps_a_link_and_its_target(self):
        target = self.data("vorwatch-target")
        link = os.path.join(self.t, "vorwatch-link")
        os.symlink(target, link)
        self.uninstall(link, "--purge")
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.path.isfile(os.path.join(target, "baseline.txt")))

    def test_purge_keeps_a_link_written_with_a_slash(self):
        target = self.data("vorwatch-target")
        link = os.path.join(self.t, "vorwatch-link")
        os.symlink(target, link)
        for tail in ("/", "/.", "//", "/./"):
            r = self.uninstall(link + tail, "--purge")
            self.assertTrue(os.path.isfile(os.path.join(target, "baseline.txt")), (tail, r.stdout))
            self.assertIn("it is a link", r.stdout, tail)

    def test_purge_keeps_a_folder_not_named_for_vorwatch(self):
        d = self.data("my-files")
        self.uninstall(d, "--purge")
        self.assertTrue(os.path.isfile(os.path.join(d, "baseline.txt")))

    def test_purge_keeps_an_unmarked_folder_holding_a_log(self):
        d = self.data("vorwatch", marker="alerts.log", marked=False)
        r = self.uninstall(d, "--purge")
        self.assertTrue(os.path.isfile(os.path.join(d, "alerts.log")), r.stdout)
        self.assertIn("no .vorwatch-data mark", r.stdout)

    def test_a_folder_vorwatch_makes_is_marked_and_purged(self):
        d = os.path.join(self.t, "vorwatch-new")
        subprocess.run(["bash", self.script, "status"], env=dict(self.env, VORWATCH_DIR=d), capture_output=True, timeout=60)
        self.assertTrue(os.path.isfile(os.path.join(d, ".vorwatch-data")))
        self.uninstall(d, "--purge")
        self.assertFalse(os.path.exists(d))

    def test_other_users_crontabs_are_only_reported(self):
        """the installed program cannot be run here, so its function for other users is run by itself"""
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            src = f.read()
        start = src.index("_warn_other_crons() {")
        func = src[start:src.index("\n}\n", start) + 3]
        fake = 'warn() { echo "$1"; }\ngetent() { echo "alice:x"; }\n' \
               'crontab() { echo "$*" >> "$CALLS"; echo "1 * * * * /x/vorwatch check"; }\n'
        calls = os.path.join(self.t, "calls")
        r = subprocess.run(["bash", "-c", fake + func + "_warn_other_crons"], env=dict(self.env, CALLS=calls),
                           capture_output=True, text=True, timeout=30)
        self.assertIn("Kept the cron lines of alice", r.stdout)
        with open(calls) as f:
            self.assertEqual(f.read(), "-u alice -l\n")

    def test_unknown_option_does_nothing(self):
        d = self.data("vorwatch-data")
        r = self.uninstall(d, "--purg")
        self.assertEqual(r.returncode, 2)
        self.assertTrue(os.path.isdir(d))
        self.assertEqual(self.cron_text(), self.own + self.other)


if __name__ == "__main__":
    unittest.main()
