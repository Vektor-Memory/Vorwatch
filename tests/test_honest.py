#!/usr/bin/env python3
"""A check that did not run never reads as a clean result (Linux; nothing leaves this machine)."""
import os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
if not os.path.isdir(os.path.join(ROOT, "bin")):    # the layout with a package folder
    ROOT = os.path.join(ROOT, "package")
BIN = os.path.join(ROOT, "bin")


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux")
class Honest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data, self.tools = self.tmp + "/data", self.tmp + "/tools"
        os.makedirs(self.data)
        os.makedirs(self.tools)
        for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):     # the system without ss or a rootkit scanner
            for n in os.listdir(d):
                if n not in ("ss", "chkrootkit", "rkhunter", "sudo") and not os.path.lexists(self.tools + "/" + n):
                    os.symlink(d + "/" + n, self.tools + "/" + n)
        self.env = {"PATH": self.tools, "HOME": self.tmp, "VORWATCH_DIR": self.data, "VORWATCH_CONFIG": self.tmp + "/no.conf",
                    "VORWATCH_CLOUD_CONF": self.tmp + "/cloud.conf", "VORWATCH_OFFLINE": "true", "PYTHONDONTWRITEBYTECODE": "1"}

    def tool(self, name, body):
        path = self.tools + "/" + name
        if os.path.lexists(path):
            os.remove(path)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(path, 0o755)

    def sh(self, code):     # the script's functions, without running a command
        load = 'set -u; eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; set +u; '
        r = subprocess.run(["bash", "-c", load + code, BIN + "/vorwatch"], env=self.env, capture_output=True, text=True, timeout=300)
        self.assertNotIn("unbound variable", r.stderr)
        return r.stdout

    def read(self, name):
        try:
            with open(self.data + "/" + name) as f:
                return f.read()
        except OSError:
            return ""

    def test_functions_load_under_set_u(self):
        self.sh("_writes_system x || true")

    def test_no_ss(self):
        self.assertIn("WITHOUT listening ports", self.sh("cmd_baseline"))
        out = self.sh("cmd_report")
        for label in ("New listening ports:", "Blocklisted outbound:", "First-seen outbound IP:", "KEV (actively exploited):"):
            line = [l for l in out.splitlines() if label in l][0]
            self.assertIn("not checked", line)
        self.assertIn("none found, but NOT checked: outbound", out)
        listed = out.split("-- Not Checked")[1].split("\n\n")[0].strip().splitlines()[1:]
        self.assertIn("Checks that could not run: %d" % len(listed), out)
        # ss arrives later: the empty port list is not used until a new baseline
        self.tool("ss", "printf 'h\\nLISTEN 0 0 0.0.0.0:22 x\\n'")
        self.sh("check_listening_ports")
        self.assertNotIn("New listening port", self.read("alerts.log"))

    def rootkit(self, name, body):
        self.tool(name, body)
        self.sh("check_rootkit")
        return self.read("alerts.log"), self.read("rootkit-last-scan.txt").strip()

    def test_failed_scans_are_said_and_retried(self):
        for name, body in (("rkhunter", "exit 1"), ("rkhunter", "echo 'Invalid option'; exit 1"), ("chkrootkit", "exit 124")):
            log, stamp = self.rootkit(name, body)
            self.assertIn("ROOTKIT-SCAN-ERROR: " + name, log)
            self.assertEqual(stamp, "")
            out = self.sh("cmd_report")
            self.assertIn("NOT CHECKED - " + name, out)
            self.assertIn("NOT checked:", out)
        self.sh("check_rootkit")
        self.assertEqual(self.read("alerts.log").count("ROOTKIT-SCAN-ERROR: chkrootkit"), 1)

    def test_rkhunter_warnings_are_a_finished_scan(self):
        log, stamp = self.rootkit("rkhunter", "echo 'Warning: odd file'; exit 1")
        self.assertIn("Warning: odd file", log)
        self.assertNotIn("ROOTKIT-SCAN-ERROR", log)
        self.assertNotEqual(stamp, "")

    def test_clean_scan(self):
        log, stamp = self.rootkit("chkrootkit", "echo 'nothing found'")
        self.assertEqual(log, "")
        self.assertNotEqual(stamp, "")

    def test_status_groups_large_files(self):
        with open(self.data + "/extra-stats.txt", "w") as f:
            for i in range(30):
                f.write("a\terror\t/x/f%d is larger than 1 MB, so only its start was checked\n" % i)
        out = self.sh("cmd_status")
        self.assertIn("30 files are larger than 1 MB", out)
        self.assertLess(out.count("Not checked - "), 11)

    def test_installer_rotation_matches_data_folder(self):
        with open(ROOT + "/install.sh") as f:
            s = f.read()
        block = s[s.index("# A config with no VORWATCH_DIR"):s.index("# a rotation file changed by hand")]
        conf = self.tmp + "/vorwatch.conf"
        open(conf, "w").close()
        self.tool("stat", "echo 0")     # the home folder is root's
        r = subprocess.run(["bash", "-c", block.replace("/etc/vorwatch/vorwatch.conf", conf) + '\necho "$LOGROTATE_DIR"'],
                           env=dict({k: v for k, v in self.env.items() if k != "VORWATCH_DIR"}, RUN_HOME=self.tmp + "/root"),
                           capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "/var/lib/vorwatch", r.stderr)


if __name__ == "__main__":
    unittest.main()
