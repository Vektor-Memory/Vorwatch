"""r35 pb: the hostaudit line prefilters keep every line a rule or sign-in parser matches, and the one-grep
crawler-identity check agrees with the old per-line loop. Synthetic lines only."""
import os
import random
import re
import subprocess
import unittest
from importlib.machinery import SourceFileLoader

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
H = SourceFileLoader("ha_r35pb", os.path.join(ROOT, "bin", "vorwatch-hostaudit")).load_module()

HEADS = ["Dec 30 01:02:03 host %s[12]: ", "2026-12-30T01:02:03+00:00 host %s[12]: ", "<38>Dec 30 01:02:03 host %s: ",
         "1 2026-12-30T01:02:03Z host %s 12 - - ", "Dec  3 01:02:03 host auth.info %s[1]: "]
MSGS = [("useradd", "new user: name=%W, UID=1001"), ("usermod", "add '%W' to group 'sudo'"),
        ("gpasswd", "user %W added by root to group wheel"), ("sudo", "%S%W : user NOT in sudoers ; TTY=x"),
        ("sudo", "%S%W : 3 incorrect password attempts ; TTY=x"), ("su", "FAILED SU (to root) %W on pts/0"),
        ("kernel", "Out of memory: Killed process 12 (%W) total"), ("kernel", "%W[33]: segfault at 0 ip"),
        ("kernel", "EXT4-fs error (device sda1)"), ("kernel", "blk_update_request: I/O error, dev sda, sector 1"),
        ("kernel", "XFS (sda): Metadata corruption detected"), ("auditd", "The audit daemon is exiting."),
        ("sshd", "Failed password for %W from %IP port 22 ssh2"), ("sshd", "Accepted password for root from %IP port 22 ssh2"),
        ("sshd", "Accepted publickey for root from %IP port 22 ssh2: RSA SHA256:abc"),
        ("su", "pam_unix(su:session): session opened for user root(uid=0) by %W(uid=1000)"),
        ("su", "(to root) %W on pts/1"), ("su", "+ pts/0 %W:root"), ("su", "+ pts/0 %W:root\t "),
        ("login", "ROOT LOGIN ON tty1 FROM x"), ("login", "root login on 'tty1'"),
        ("sudo", "%S%W : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/ls"),
        ("pkexec", "%W: Executing command [USER=root] [TTY=x]"), ("doas", "%W ran command ls as root from /")]


def lines(seed, n=4000):
    rnd, out = random.Random(seed), []
    for _ in range(n):
        prog, msg = rnd.choice(MSGS)
        msg = (msg.replace("%W", rnd.choice(["bob", "a\u00e9", "x\ty", "root", "\u3000"]))
               .replace("%IP", rnd.choice(["10.0.0.1", "2001:db8::1", "fe80::1%eth0"])).replace("%S", rnd.choice(["", "  ", "\t"])))
        if rnd.random() < .3:
            i = rnd.randrange(len(msg))
            msg = msg[:i] + rnd.choice(["\t", "  ", "\u00a0", "\x0b"]) + msg[i + 1:]
        out.append(rnd.choice(HEADS) % prog + msg + rnd.choice(["\n", "\r\n", "", "  \n"]))
    return out


def both(ls):
    found = H.rules([iter(ls)])
    seen = {}
    for line in ls:
        p = H.SIGNIN_KEYS.search(line) and H.parse(line)
        hit = p and H.signin(p[1], p[2])
        if hit:
            seen["%s\t%s" % hit] = None
    return found, list(seen)


class Prefilters(unittest.TestCase):
    def test_no_matched_line_is_skipped(self):
        """line by line (the finding list is cut at 50, so a whole-log compare can hide a miss); BRUTE=1 makes
        a single failed password a finding"""
        keep, brute = (H.RULE_KEYS, H.SIGNIN_KEYS), H.BRUTE
        H.BRUTE, every = 1, re.compile("")
        try:
            checked = 0
            for seed in range(3):
                for line in lines(seed, 1500):
                    H.RULE_KEYS, H.SIGNIN_KEYS = every, every
                    H.signin.cache_clear()
                    want = both([line])
                    H.RULE_KEYS, H.SIGNIN_KEYS = keep
                    H.signin.cache_clear()
                    self.assertEqual(both([line]), want, repr(line))
                    checked += bool(want[0] or want[1])
            self.assertGreater(checked, 2000)
        finally:
            H.RULE_KEYS, H.SIGNIN_KEYS = keep
            H.BRUTE = brute
            H.signin.cache_clear()


OLD = r"""
recent=$(cat)
hits=$(echo "$recent" | awk -F'"' '{print $1, $6}' | while read -r ip ua; do
  bot=$(echo "$ua" | grep -oE "$KNOWN_BOT_UA_REGEX" | head -1); [ -n "$bot" ] && echo "$ip|$bot"
done | sort -u | awk -F'|' '{count[$1]++} END{for (ip in count) if (count[ip] >= 2) print ip}')
for ip in $hits; do alert "$ip"; done
"""


class Rotation(unittest.TestCase):
    def run_new(self, log):
        with open(os.path.join(ROOT, "bin", "vorwatch"), encoding="utf-8") as f:
            fn = re.search(r"(?ms)^check_ua_rotation\(\) \{.*?^\}$", f.read()).group(0)
        script = fn + """
_tail_log() { cat; }
ip_in_trusted() { return 1; }
alert() { printf '%s\\n' "$1"; }
UA_ROTATION_SCAN=true NGINX_ACCESS_LOG_FOR_CHECK=/dev/null NGINX_WINDOW_LINES=10
KNOWN_BOT_UA_REGEX='Googlebot|bingbot|GPTBot'
check_ua_rotation
"""
        out = subprocess.run(["bash", "-c", script], input=log, capture_output=True, timeout=60).stdout.decode()
        return set(re.findall(r"(\S+) ", out.split("one window (real crawlers keep one UA): ", 1)[-1])) if out else set()

    def run_old(self, log):
        script = "alert() { printf '%s\\n' \"$1\"; }\nKNOWN_BOT_UA_REGEX='Googlebot|bingbot|GPTBot'\n" + OLD
        return set(subprocess.run(["bash", "-c", script], input=log, capture_output=True, timeout=120).stdout.decode().split())

    def test_same_as_old_loop(self):
        rnd = random.Random(7)
        names = ["Googlebot", "bingbot", "GPTBot", "googlebot", "x", "a:b", "|", "\\\"q", "(compatible;"]
        for _ in range(25):
            out = []
            for _ in range(rnd.randint(1, 30)):
                ua = " ".join(rnd.choice(names) for _ in range(rnd.randint(0, 3)))
                out.append('%s - %s [30/Dec/2026:00:00:00 +0000] "GET /%s HTTP/1.1" 200 1 "-" "%s"' % (
                    rnd.choice(["10.0.0.1", "10.0.0.2", "2001:db8::1"]), rnd.choice(["-", "Googlebot", "a:b"]),
                    rnd.choice(["", ":", "\xff"]), ua))
            log = ("\n".join(out) + "\n").encode("utf-8", "surrogateescape")
            self.assertEqual(self.run_new(log), self.run_old(log), log)


class FloodKeepsFindings(unittest.TestCase):
    def test_sudo_and_oom_survive_50_sign_ins(self):
        ls = ["Dec 30 01:02:%02d host sshd[1]: Accepted password for root from 10.0.%d.1 port 22 ssh2\n" % (i, i)
              for i in range(60)]
        ls += ["Dec 30 01:03:00 host sudo[2]:     eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh\n",
               "Dec 30 01:03:01 host kernel: Out of memory: Killed process 9 (mysqld) total\n"]
        out = H.rules([iter(ls)])
        self.assertIn("Log: sudo tried by an account with no sudo rights: eve", out)
        self.assertIn("Log: program killed for lack of memory: mysqld", out)
        self.assertEqual(60, len([x for x in out if "root signed in" in x]))

    def test_rest_is_counted(self):
        ls = ["Dec 30 01:02:%02d host sshd[1]: Accepted password for root from 10.0.%d.1 port 22 ssh2\n" % (i % 60, i)
              for i in range(60)]
        ls += ["Dec 30 01:03:00 host sudo[2]: u%d : user NOT in sudoers ; TTY=x\n" % i for i in range(15)]
        out = H.rules([iter(ls)])
        self.assertEqual(10, len([x for x in out if "no sudo rights" in x]))
        self.assertIn("Log: 5 more log findings not listed", out)


if __name__ == "__main__":
    unittest.main()
