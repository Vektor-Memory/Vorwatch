#!/usr/bin/env python3
import os, re, shutil, subprocess, sys, tempfile, unittest
from importlib.machinery import SourceFileLoader
ROOT = os.environ.get("SRC") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
H = SourceFileLoader("ha", os.path.join(ROOT, "bin", "vorwatch-hostaudit")).load_module()
V = open(os.path.join(ROOT, "bin", "vorwatch"), encoding="utf-8").read()
BASH = shutil.which("bash") if os.name != "nt" else r"C:\Program Files\Git\bin\bash.exe"
P = "Dec 26 10:00:00 h sshd[1]: "
OK = P + "Accepted password for root from %s port 5 ssh2\n"


def func(name):
    return re.search(r"^%s\(\) \{.*?^\}\n" % name, V, re.M | re.S).group(0)


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(self.d + "/var/log")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def log(self, text, name="auth.log"):
        with open(self.d + "/var/log/" + name, "w", newline="") as f:
            f.write(text)

    def found(self):
        return " | ".join(H.logs(self.d))

    def test_rotated(self):
        self.log(OK % "203.0.113.1", "auth.log.1")
        self.log("")
        self.assertIn("root signed in", self.found())

    def test_flood(self):
        self.log(OK % "203.0.113.2" + (P + "x" * 100 + "\n") * 40000)
        self.assertIn("root signed in", self.found())

    def test_keyboard_interactive(self):
        self.log(P + "Accepted keyboard-interactive/pam for root from 203.0.113.3 port 5 ssh2\n")
        self.assertIn("root signed in", self.found())

    def test_zone_address(self):
        self.log(OK % "fe80::1%eth0")
        self.assertIn("root signed in", self.found())

    def bash(self, script):
        return subprocess.run([BASH, "-c", script], capture_output=True, text=True).stdout

    def test_clock_set_back(self):
        out = self.bash('cd "%s"; EMAIL_TO=x; EMAIL_URGENT_STATE=u; EMAIL_URGENT_COOLDOWN_HOURS=24; DATE=d; DIR=.; LOG=l\n'
                        'RUN_ALERTS="CERT-WATCH: x"; echo "cert 9999999999" > u\n'
                        'send_email() { echo SENT; }\n' % self.d.replace("\\", "/") + func("check_urgent_and_notify") + "check_urgent_and_notify")
        self.assertIn("SENT", out)

    def test_authorized_keys2(self):
        self.assertIn("/root/.ssh/authorized_keys2", re.search(r"^PERSIST_PATHS=.*$", V, re.M).group(0))


if __name__ == "__main__":
    unittest.main()
