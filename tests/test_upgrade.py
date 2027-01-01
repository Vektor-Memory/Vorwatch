#!/usr/bin/env python3
"""Upgrading from an earlier version: cron lines, data folder, log rules settings and doubled file-watch lines."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VW = os.path.join(ROOT, "bin", "vorwatch")


def bash(script, *args, env=None):
    r = subprocess.run(["bash", "-c", script, VW] + list(args), capture_output=True, text=True, timeout=120, env=env)
    return r


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class Upgrade(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_older_copy_cron_line_is_replaced(self):
        log = os.path.join(self.d, "cron.log")
        tab = "\n".join([
            "# mine",
            "0 3 * * * /usr/bin/backup.sh",
            '*/15 * * * * /opt/old-clone/bin/vorwatch check >> "%s" 2>&1' % log,
            '0 22 * * 0 /opt/old-clone/bin/vorwatch report --range 7d --email >> "%s" 2>&1' % log,
            '*/5 * * * * /opt/second/bin/vorwatch check >> "/other/cron.log" 2>&1',
            '*/15 * * * * /usr/local/bin/vorwatch check --now >> "%s" 2>&1' % log]) + "\n"
        r = bash('eval "$(sed -n "/^_cron_lines() {/,/^}/p" "$0")"; _cron_lines rest /usr/local/bin/vorwatch "$1" <<< "$2"', log, tab)
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = r.stdout.splitlines()
        self.assertIn("0 3 * * * /usr/bin/backup.sh", kept)
        self.assertIn("# mine", kept)
        self.assertFalse(any("/opt/old-clone/" in k for k in kept), kept)
        # another data folder, or a line written by hand, is the user's
        self.assertTrue(any("/other/cron.log" in k for k in kept), kept)
        self.assertTrue(any("check --now" in k for k in kept), kept)
        # without the log (uninstall) only this program's own lines go
        r = bash('eval "$(sed -n "/^_cron_lines() {/,/^}/p" "$0")"; _cron_lines rest /usr/local/bin/vorwatch <<< "$1"', tab)
        self.assertIn("/opt/old-clone/", r.stdout)

    def test_unquoted_line_of_an_older_version_is_replaced(self):
        log = "/home/u/vorwatch/cron.log"
        tab = "\n".join([
            "*/15 * * * * /usr/local/bin/vorwatch check >> %s 2>&1" % log,
            "*/15 * * * * /opt/old-clone/bin/vorwatch check >> %s 2>&1" % log,
            "0 7 * * * /home/u/expiry-check.sh >> %s 2>&1" % log,
            "*/15 * * * * /usr/local/bin/vorwatch check >> /home/u/mine.txt 2>&1"]) + "\n"
        r = bash('eval "$(sed -n "/^_cron_lines() {/,/^}/p" "$0")"; _cron_lines rest /usr/local/bin/vorwatch "$1" <<< "$2"', log, tab)
        kept = [k for k in r.stdout.splitlines() if k]
        self.assertEqual([k.split()[5] for k in kept], ["/home/u/expiry-check.sh", "/usr/local/bin/vorwatch"], r.stderr)
        self.assertIn("mine.txt", kept[1])

    def test_file_watch_not_doubled_for_a_user(self):
        os.makedirs(os.path.join(self.d, "etc"))
        os.makedirs(os.path.join(self.d, "state"))
        with open(os.path.join(self.d, "etc", "a"), "w") as f:
            f.write("old")
        run = r'''
for f in _save_state _drop_own _fim_hold_back _fim_list _fim_held_first _fim_ages check_file_tree; do eval "$(sed -n "/^$f() {/,/^}/p" "$0")"; done
eval "$(grep -m1 "^_FIM_PATH=" "$0")"
alert() { echo "$1"; }
sudo() { shift; "$@"; return 1; }   # a user: find printed what it could read, then failed on a closed folder
STATE_WRITE_FAILED=""; INSTALL_MANIFEST=/nonexistent; FIM_CHECKS=true; FIM_SKIP='^$'; DIR="$1"; SYS_ROOT="$2"; VORWATCH_FIM_DIRS=/etc
check_file_tree'''
        state = os.path.join(self.d, "state")
        self.assertEqual(bash(run, state, self.d).stdout, "")
        with open(os.path.join(self.d, "etc", "a"), "w") as f:
            f.write("new")
        out = bash(run, state, self.d).stdout.splitlines()
        self.assertEqual(len(out), 1, out)
        with open(os.path.join(state, "fim-state.txt")) as f:
            self.assertEqual(len([l for l in f.read().splitlines() if not l.startswith("#")]), 1)

    def test_log_rules_get_config_settings(self):
        conf = os.path.join(self.d, "vw.conf")
        auth = os.path.join(self.d, "auth.log")
        labels = os.path.join(self.d, "labels.txt")
        stamp = subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%S+00:00"], capture_output=True, text=True).stdout.strip()
        with open(auth, "w") as f:
            for i in range(7):
                f.write("%s box sshd[%d]: Failed password for root from 198.51.100.7 port 4%d ssh2\n" % (stamp, i, i))
        with open(labels, "w") as f:
            f.write("198.51.100.0/24 made-up-test-net\n")
        with open(conf, "w") as f:
            f.write('VORWATCH_DIR="%s/data"\nVORWATCH_AUTH_LOG="%s"\nVORWATCH_ADDRESS_LABELS="%s"\n' % (self.d, auth, labels))
        os.chmod(conf, 0o600)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.d, "VORWATCH_CONFIG": conf,
               "VORWATCH_CLOUD_CONF": os.path.join(self.d, "cloud.conf"),
               "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}
        r = subprocess.run(["bash", VW, "rules"], capture_output=True, text=True, timeout=120, env=env)
        self.assertIn("198.51.100.7", r.stdout, r.stdout + r.stderr)
        self.assertIn("made-up-test-net", r.stdout)
        run = r'''
for f in _trusted_file _with_conf check_rules; do eval "$(sed -n "/^$f() {/,/^}/p" "$0")"; done
alert() { echo "$1"; }; CONFIG_FILE=$VORWATCH_CONFIG; DIR=$HOME; CLOUD_CONF=x; RULE_CHECKS=true; NGINX_ACCESS_LOG=/nonexistent
set -- "$0"; check_rules'''
        r = subprocess.run(["bash", "-c", run, VW], capture_output=True, text=True, timeout=120, env=env)
        self.assertIn("RULE-WATCH: ssh-password-guessing from 198.51.100.7", r.stdout, r.stderr)
        self.assertIn("made-up-test-net", r.stdout)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "the sudo hand-over runs only as root")
    def test_sudo_uses_the_folder_an_earlier_version_made(self):
        home, root_home, fake = (os.path.join(self.d, n) for n in ("user", "roothome", "bin"))
        for p in (os.path.join(home, ".vorwatch"), root_home, fake):
            os.makedirs(p)
        open(os.path.join(home, ".vorwatch", "baseline.txt"), "w").close()
        os.chown(os.path.join(home, ".vorwatch"), 4242, 4242)
        with open(os.path.join(fake, "getent"), "w") as f:
            f.write('#!/bin/sh\n[ "$2" = 4242 ] && echo "vwtest:x:4242:4242::%s:/bin/sh"\n' % home)
        with open(os.path.join(fake, "sudo"), "w") as f:   # stands in for the hand-over: says who it would run as
            f.write('#!/bin/sh\necho "HANDOVER $*"\n')
        for n in ("getent", "sudo"):
            os.chmod(os.path.join(fake, n), 0o755)
        env = {"PATH": fake + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": root_home, "SUDO_UID": "4242",
               "SUDO_USER": "vwtest", "VORWATCH_CONFIG": os.path.join(self.d, "none.conf"),
               "VORWATCH_CLOUD_CONF": os.path.join(self.d, "cloud.conf")}
        r = subprocess.run(["bash", VW, "status"], capture_output=True, text=True, timeout=120, env=env)
        self.assertIn("HANDOVER -u #4242", r.stdout, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(root_home, ".vorwatch")))
        # root's own folder, when there is one, is still root's
        os.makedirs(os.path.join(root_home, ".vorwatch"))
        r = subprocess.run(["bash", VW, "version"], capture_output=True, text=True, timeout=120, env=env)
        r = subprocess.run(["bash", VW, "status"], capture_output=True, text=True, timeout=120, env=env)
        self.assertNotIn("HANDOVER", r.stdout)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("unshare"), "needs root and unshare")
    def test_install_keeps_the_data_folder_of_an_earlier_version(self):
        """An earlier install.sh --defaults: no VORWATCH_DIR, data in the sudo user's ~/.vorwatch. Run inside a
        private mount namespace over overlays, so nothing on this machine changes."""
        home, fake = os.path.join(self.d, "user"), os.path.join(self.d, "bin")
        os.makedirs(os.path.join(home, ".vorwatch"))
        os.makedirs(fake)
        open(os.path.join(home, ".vorwatch", "baseline.txt"), "w").close()
        os.chown(home, 4242, 4242)
        with open(os.path.join(fake, "getent"), "w") as f:
            f.write('#!/bin/sh\n[ "$2" = vwtest ] && echo "vwtest:x:4242:4242::%s:/bin/sh"\n' % home)
        os.chmod(os.path.join(fake, "getent"), 0o755)
        script = r'''
set -e
for p in etc:/etc usrlocal:/usr/local varlib:/var/lib; do n=${p%%:*}; mkdir -p "$D/$n/u" "$D/$n/w"
  mount -t overlay overlay -o "lowerdir=${p#*:},upperdir=$D/$n/u,workdir=$D/$n/w" "${p#*:}" || exit 77; done
rm -rf /etc/vorwatch /etc/logrotate.d/vorwatch; mkdir -p /etc/vorwatch /etc/logrotate.d
printf 'VORWATCH_CRON_SCHEDULE="*/15 * * * *"\n' > /etc/vorwatch/vorwatch.conf; chmod 644 /etc/vorwatch/vorwatch.conf
set +e
SUDO_USER=vwtest PATH="$F:$PATH" bash "$R/install.sh" --defaults > "$D/out.txt" 2>&1
echo "rc=$?"; cat "$D/out.txt"; echo "ROTATE:"; cat /etc/logrotate.d/vorwatch; grep -c '^VORWATCH_DIR=' /etc/vorwatch/vorwatch.conf
'''
        ov = os.path.join(self.d, "ov")
        env = dict(os.environ, D=ov, H=home, F=fake, R=ROOT)
        r = subprocess.run(["unshare", "--mount", "--propagation", "private", "bash", "-c", script],
                           capture_output=True, text=True, timeout=300, env=env)
        if r.returncode == 77 or "rc=" not in r.stdout:
            self.skipTest("overlay mounts are not available here: " + r.stderr[-200:])
        self.assertIn("Upgrade done. Keep your baseline", r.stdout, r.stdout)
        self.assertNotIn("sudo vorwatch baseline", r.stdout)
        self.assertIn("Every user on this server can read", r.stdout)
        rotate = r.stdout.split("ROTATE:", 1)[1]
        self.assertIn(home + "/.vorwatch/alerts.log", rotate)
        self.assertTrue(rotate.rstrip().endswith("0"), rotate)   # no VORWATCH_DIR added to the config

    def test_fleet_gets_config_settings(self):
        fake = os.path.join(self.d, "bin")
        os.makedirs(fake)
        calls = os.path.join(self.d, "ssh.txt")
        with open(os.path.join(fake, "ssh"), "w") as f:   # records how it was called; connects nowhere
            f.write('#!/bin/sh\necho "$*" >> "%s"\n' % calls)
        os.chmod(os.path.join(fake, "ssh"), 0o755)
        with open(os.path.join(self.d, "fleet.conf"), "w") as f:
            f.write("web1  ops@192.0.2.10\n")
        placeholder = os.path.join(self.d, "not-a-key-placeholder")
        open(placeholder, "w").close()
        conf = os.path.join(self.d, "vw.conf")
        with open(conf, "w") as f:
            f.write('VORWATCH_DIR="%s/data"\nVORWATCH_FLEET="%s/fleet.conf"\nVORWATCH_FLEET_KEY="%s"\n' % (self.d, self.d, placeholder))
        os.chmod(conf, 0o600)
        env = {"PATH": fake + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.d, "VORWATCH_CONFIG": conf,
               "VORWATCH_CLOUD_CONF": os.path.join(self.d, "cloud.conf"), "VORWATCH_FLEET_TIMEOUT": "5",
               "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}
        r = subprocess.run(["bash", VW, "fleet"], capture_output=True, text=True, timeout=120, env=env, cwd=self.d)
        self.assertTrue(os.path.exists(calls), r.stdout + r.stderr)
        with open(calls) as f:
            self.assertIn("-i " + placeholder, f.read())

    def test_library_and_software_scans_get_config_settings(self):
        conf = os.path.join(self.d, "vw.conf")
        with open(conf, "w") as f:
            f.write('VORWATCH_LIB_ROOTS="%s/proj"\nVORWATCH_EOL_SOON_DAYS=30\n' % self.d)
        os.chmod(conf, 0o600)
        show = os.path.join(self.d, "show.py")
        with open(show, "w") as f:
            f.write('import os\nprint("SEEN", os.environ.get("VORWATCH_LIB_ROOTS"), os.environ.get("VORWATCH_EOL_SOON_DAYS"))\n')
        run = r'''
for f in _trusted_file _with_conf scan_libraries scan_software; do eval "$(sed -n "/^$f() {/,/^}/p" "$0")"; done
SHOW=$1; _libscan_bin() { echo "$SHOW"; }; _eolscan_bin() { echo "$SHOW"; }
CONFIG_FILE=$VORWATCH_CONFIG; DIR=$HOME; CLOUD_CONF=x
scan_libraries; scan_software'''
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.d, "VORWATCH_CONFIG": conf}
        r = subprocess.run(["bash", "-c", run, VW, show], capture_output=True, text=True, timeout=120, env=env)
        seen = [l for l in r.stdout.splitlines() if l.startswith("SEEN")]
        self.assertEqual(seen, ["SEEN %s/proj 30" % self.d] * 2, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
