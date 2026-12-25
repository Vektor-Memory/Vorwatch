#!/usr/bin/env python3
"""outside-test fuzz findings: go.mod, huge blob, deep JSON, control codes, exit codes, repeats, firewall, sshd, lock"""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as f:
        f.write(text)
    return path


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="vwfuzz-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.env = dict(os.environ, HOME=self.t, VORWATCH_DIR=self.t + "/d", VORWATCH_CONFIG=self.t + "/none",
                        VORWATCH_SYS_ROOT=self.t + "/root", PYTHONDONTWRITEBYTECODE="1")
        os.makedirs(self.t + "/d")

    def py(self, tool, *args):
        r = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, env=self.env,
                           timeout=300)
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")

    def sh(self, script):
        """the functions of vorwatch, with alert() printing"""
        load = 'set -u; eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; set +u; '
        stubs = 'alert() { echo "ALERT: $*"; }; sudo() { [ "$1" = -n ] && shift; "$@"; }\n'
        r = subprocess.run(["bash", "-c", load + stubs + script, BIN + "/vorwatch"], capture_output=True, text=True,
                           env=self.env, timeout=60)
        return r.stdout


class Python(Base):
    def test_go_mod_require_forms(self):
        p = write(self.t + "/go.mod", "module x\nrequire(\n\ta.example/a v1.0.0\n)\nrequire\tb.example/b v1.2.0\n")
        self.assertEqual(sorted(k[1] for k in load("vorwatch-libscan").go_mod(p)), ["a.example/a", "b.example/b"])

    def test_huge_early_change_does_not_hide_later_commits(self):
        d = self.t + "/g"
        os.makedirs(d)

        def git(*a):
            subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@x"] + list(a), check=True,
                           capture_output=True)
        git("init", "-q")
        write(d + "/big.txt", ("y" * 99 + "\n") * 120000)        # 12 MB of change, over a 10 MB budget
        write(d + "/one.txt", "z" * (12 * 1024 * 1024) + "\n")   # and one very long line
        git("add", ".")
        git("commit", "-qm", "1")
        write(d + "/.env", "API_TOKEN=notreal1234abcd5678\n")
        git("add", ".")
        git("commit", "-qm", "2")
        self.env["VORWATCH_DEEP_MB"] = "20"
        rc, out = self.py("vorwatch-deepsecrets", "history", d)
        self.assertEqual(rc, 1, out)
        self.assertIn(".env:1", out)
        self.assertIn("very large file changes", out)

    def test_deep_json(self):
        deep = write(self.t + "/deep.json", "[" * 100000 + "]" * 100000)
        for tool, args in (("vorwatch-triage", ["import-vex", deep]), ("vorwatch-openvex", [deep]),
                           ("vorwatch-review", ["import-strix", deep])):
            rc, out = self.py(tool, *args)
            self.assertNotIn("Traceback", out, tool)
            self.assertNotEqual(rc, 0, tool)
        write(self.t + "/repo/vorwatch-policy.json", "[" * 100000)
        rc, out = self.py("vorwatch-ci", self.t + "/repo", "--out", self.t + "/out")
        self.assertNotIn("Traceback", out)
        self.assertIn("nested too deeply", out)
        self.assertNotEqual(rc, 0)

    @unittest.skipIf(os.name == "nt", "Windows file names cannot hold control codes")
    def test_control_codes_in_file_names(self):
        write(self.t + "/repo/a\x1b[2K\rb.py",
              "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n")
        rc, out = self.py("vorwatch-ci", self.t + "/repo", "--out", self.t + "/out")
        self.assertIn("os.system", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\r", out)

    def test_failed_image_scan_is_not_exit_0(self):
        junk = write(self.t + "/junk.tar", "not a tar")
        for tool in ("vorwatch-imagescan", "vorwatch-ociscan"):
            for path in (junk, self.t + "/missing.tar"):
                self.assertEqual(self.py(tool, path)[0], 2, tool)


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class Server(Base):
    def test_port_and_integrity_alert_once(self):
        write(self.t + "/d/baseline.txt", "## listening_ports\n## docker_containers\n## file_hashes\naaa  /etc/x\n")
        script = ('ss() { printf "h\\nLISTEN 0 1 0.0.0.0:%s x\\n" "$P"; }; hash_critical_files() { echo "$H  /etc/x"; }\n'
                  'go() { check_listening_ports; check_file_integrity; echo "-$1"; }\n'
                  'P=4444 H=bbb; go 1; go 2; P=5555 H=ccc; go 3')
        one, rest = self.sh(script).split("-1\n")
        two, three = rest.split("-2\n")
        self.assertEqual(one.count("ALERT"), 2)
        self.assertNotIn("ALERT", two)
        self.assertEqual(three.count("ALERT"), 2)

    def test_account_alert_once(self):
        write(self.t + "/d/snapshot_passwd", "root:x:0:0::/root:/bin/bash\n")
        write(self.t + "/d/snapshot_shadow", "root:aaa:1::::::\n")
        out = self.sh('cat() { case "$1" in /etc/passwd) echo "root:x:0:0::/root:/bin/sh";; /etc/shadow) echo "root:aaa:1::::::";; '
                      '*) command cat "$@";; esac; }\ncheck_account_files; echo -; check_account_files')
        first, second = out.split("-\n")
        self.assertEqual(first.count("ALERT"), 1, out)
        self.assertNotIn("ALERT", second)

    def test_firewall_off_with_other_tools_rules(self):
        docker = "-P INPUT ACCEPT\n-A FORWARD -j DOCKER-USER\n-A INPUT -p tcp -j f2b-sshd\n-A f2b-sshd -j REJECT\n"
        empty = "table inet filter {\n chain input {\n  type filter hook input priority filter; policy accept;\n }\n}\n"
        stub = ('ufw() { echo "Status: inactive"; }; nft() { printf "%s" "$NFT"; }; iptables() { printf "%s" "$IPT"; }\n'
                'true() { :; }; id() { echo 0; }\n')

        def run(ipt, nft):
            self.env.update(IPT=ipt, NFT=nft)
            return self.sh(stub + "_firewall_findings")
        self.assertIn("No firewall", run(docker, empty))
        self.assertEqual(run("-P INPUT DROP\n", ""), "")
        self.assertEqual(run("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 3306 -j DROP\n", ""), "")
        self.assertEqual(run("", empty.replace("accept", "drop")), "")
        self.assertEqual(run("", empty.replace("accept;\n", "accept;\n  tcp dport 23 reject\n")), "")

    def test_sshd_first_value_wins(self):
        write(self.t + "/root/etc/ssh/sshd_config.d/50.conf", "PasswordAuthentication yes\n")
        write(self.t + "/root/etc/ssh/sshd_config",
              "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin=yes\nPermitRootLogin no\n"
              "PasswordAuthentication no\nMatch User x\n  PermitRootLogin no\n")
        out = self.sh("check_cis_benchmarks")
        self.assertIn("PermitRootLogin is 'yes'", out)
        self.assertIn("PasswordAuthentication is 'yes'", out)
        write(self.t + "/root/etc/ssh/sshd_config", "PermitRootLogin no\nPermitRootLogin yes\nMatch all\n")
        os.remove(self.t + "/d/cis-state.txt")
        self.assertNotIn("PermitRootLogin", self.sh("check_cis_benchmarks"))

    def test_second_run_waits_or_says_so(self):
        if not shutil.which("flock"):
            self.skipTest("no flock")
        holder = subprocess.Popen(["flock", self.t + "/d/check.lock", "sleep", "20"])
        self.addCleanup(holder.kill)
        time.sleep(0.5)
        self.env["VORWATCH_LOCK_WAIT"] = "1"
        self.assertEqual(self.sh("_one_at_a_time; echo $?").strip(), "1")


if __name__ == "__main__":
    unittest.main()
