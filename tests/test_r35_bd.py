#!/usr/bin/env python3
"""Item 5: checks skipped for lack of root are named, never shown as clean; DNSSEC that cannot be read is said.
Shell functions run as nobody (setpriv) on made-up files; DNS answers are mocked or come from a loopback server."""
import importlib.machinery
import importlib.util
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
V = os.path.join(BIN, "vorwatch")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r35", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


dq, dom = load("vorwatch-dnsq"), load("vorwatch-domain")
CAN_DROP = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("setpriv")

# --------------------------------------------------------------- no outside network: only loopback may be reached
_connect, _sendto, _create = socket.socket.connect, socket.socket.sendto, socket.create_connection
TRIED = []


def _loopback(address):
    host = address[0] if isinstance(address, tuple) else address
    if host not in ("127.0.0.1", "::1", "localhost"):
        TRIED.append(host)
        raise OSError("test guard: no outside network (%s)" % host)


def _guard_connect(self, address):
    _loopback(address)
    return _connect(self, address)


def _guard_sendto(self, data, *rest):
    _loopback(rest[-1])
    return _sendto(self, data, *rest)


def _guard_create(address, *a, **k):
    _loopback(address)
    return _create(address, *a, **k)


socket.socket.connect, socket.socket.sendto, socket.create_connection = _guard_connect, _guard_sendto, _guard_create

SHELL = r'''V=$1; T=$2
fn() { sed -n "/^$1() *{/,/^}/p" "$V"; }
for f in _no_root _root_skips_save _root_skipped _nft_blocks_input _ipt_blocks_input _firewall_findings _account_findings \
         check_restart_needed compare_state _ssh_findings; do eval "$(fn $f)"; done
sudo() { [ "${1:-}" = "-n" ] && shift; "$@"; }     # the fallback vorwatch uses when sudo needs a password
SUDO_OK=""; DIR=$T; ROOT_SKIP_NEW=$T/root-skipped.txt.new; : > "$ROOT_SKIP_NEW"
alert() { echo "ALERT $1"; }; _save_state() { printf '%s\n' "$2" > "$1"; }
PATH=$T/stub:$PATH; SYS_ROOT=$T/sys; PROC_WATCH=true
'''


class NoRoot(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        os.chmod(self.t, 0o777)
        stub = os.path.join(self.t, "stub")
        os.mkdir(stub)
        # firewall tools that show nothing, as they do for an account that may not read the rules
        for name, text in (("nft", ""), ("iptables", ""), ("ufw", "ERROR: You need to be root to run this script"),
                           ("sshd", "")):
            path = os.path.join(stub, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n%s\n" % ("echo '%s'; " % text if text else "") + ("exit 1\n" if name in ("ufw", "sshd") else "exit 0\n"))
            os.chmod(path, 0o755)
        os.makedirs(os.path.join(self.t, "sys", "etc"))
        with open(os.path.join(self.t, "sys", "etc", "passwd"), "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\n")
        shadow = os.path.join(self.t, "sys", "etc", "shadow")
        with open(shadow, "w") as f:
            f.write("root:*:1::::::\n")
        os.chmod(shadow, 0o600)
        os.makedirs(os.path.join(self.t, "sys", "proc", "10"))
        with open(os.path.join(self.t, "sys", "proc", "10", "maps"), "w") as f:
            f.write("7f00-7f10 r-xp 0 08:01 42 /usr/lib/libssl.so.3 (deleted)\n")
        os.chmod(os.path.join(self.t, "sys", "proc", "10", "maps"), 0o600)

    def sh(self, code, drop=True):
        prefix = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"] if drop else []
        r = subprocess.run(prefix + ["bash", "-c", SHELL + code, "t", V, self.t], capture_output=True, text=True,
                           timeout=60, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"})
        self.assertNotIn("command not found", r.stderr)
        return r.stdout

    def skipped(self):
        try:
            with open(os.path.join(self.t, "root-skipped.txt.new")) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    @unittest.skipUnless(CAN_DROP, "needs root and setpriv to act as an account without root")
    def test_firewall_not_called_missing(self):
        # before: the sudo fallback made "sudo -n true" succeed, so an account without root was told there is no firewall
        self.assertEqual(self.sh("_firewall_findings"), "")
        self.assertIn("firewall rules", self.skipped())

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root")
    def test_firewall_as_root_unchanged(self):
        out = self.sh("_firewall_findings", drop=False)
        self.assertIn("No firewall rules found", out)
        self.assertEqual(self.skipped(), "")

    @unittest.skipUnless(CAN_DROP, "needs root and setpriv to act as an account without root")
    def test_restart_shadow_ssh_named(self):
        out = self.sh("check_restart_needed; _account_findings; _ssh_findings")
        self.assertIn("ALERT PROCESS-WATCH: not checked: libraries still in use", out)     # the old line stays
        got = self.skipped()
        for what in ("libraries still in use after updates", "accounts with an empty password (/etc/shadow)",
                     "SSH server settings (sshd -T)"):
            self.assertIn(what, got)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root")
    def test_as_root_nothing_named(self):
        self.sh("check_restart_needed; _account_findings; _ssh_findings; _root_skips_save", drop=False)
        self.assertFalse(os.path.exists(os.path.join(self.t, "root-skipped.txt")))

    @unittest.skipUnless(CAN_DROP, "needs root and setpriv to act as an account without root")
    def test_one_summary_line(self):
        out = self.sh("_firewall_findings; _ssh_findings; _firewall_findings; _root_skips_save; _root_skipped")
        self.assertEqual(out.strip(), "skipped without root: SSH server settings (sshd -T); firewall rules (nft, iptables, ufw) "
                                      "(run: sudo vorwatch check)")
        # a later check as root removes the list
        self.sh("ROOT_SKIP_NEW=$T/root-skipped.txt.new; : > \"$ROOT_SKIP_NEW\"; _firewall_findings >/dev/null; _root_skips_save",
                drop=False)
        self.assertFalse(os.path.exists(os.path.join(self.t, "root-skipped.txt")))

    def test_status_and_report_say_it(self):
        d = os.path.join(self.t, "data")
        os.mkdir(d)
        with open(os.path.join(d, "root-skipped.txt"), "w") as f:
            f.write("firewall rules (nft, iptables, ufw)\n")
        open(os.path.join(d, "hardening-state.txt"), "w").close()
        env = {"PATH": os.environ.get("PATH", ""), "HOME": d, "VORWATCH_DIR": d, "VORWATCH_CONFIG": os.path.join(d, "none"),
               "VORWATCH_OFFLINE": "true", "LC_ALL": "C"}
        status = subprocess.run(["bash", V, "status"], capture_output=True, text=True, timeout=120, env=env).stdout
        self.assertIn("Not checked - skipped without root: firewall rules (nft, iptables, ufw) (run: sudo vorwatch check)", status)
        report = subprocess.run(["bash", V, "report"], capture_output=True, text=True, timeout=120, env=env).stdout
        self.assertIn("  skipped without root: firewall rules", report)
        self.assertIn("Hardening: nothing found in what could be read without root (see Not Checked)", report)
        self.assertNotIn("Hardening: nothing found\n", report)
        self.assertIn("checks that need root (see Not Checked)", report)
        os.remove(os.path.join(d, "root-skipped.txt"))
        report = subprocess.run(["bash", V, "report"], capture_output=True, text=True, timeout=120, env=env).stdout
        self.assertNotIn("without root", report)
        self.assertIn("Hardening: nothing found", report)


# --------------------------------------------------------------- DNSSEC
class Run:
    def __init__(self):
        self.finds, self.errs = [], []

    def find(self, *a, **k):
        self.finds.append(a)

    def err(self, group, text):
        self.errs.append(text)


def answer(records=(), zone="mine.example", do=True, missing=False):
    return dq.Answer(missing, [], list(records), zone, do)


class Dnssec(unittest.TestCase):
    def dnssec(self, dnskey, ds):
        was = dom.ask

        def fake(service, name, kind):
            got = {"DNSKEY": dnskey, "DS": ds}[kind]
            if isinstance(got, Exception):
                raise got
            return got
        dom.ask = fake
        try:
            run = Run()
            return dom.check_dnssec(run, "mine.example"), run
        finally:
            dom.ask = was

    def test_readings_kept(self):
        self.assertEqual(self.dnssec(answer([1]), answer([1]))[0], "present")
        said, run = self.dnssec(answer(), answer())
        self.assertEqual((said, [f[3] for f in run.finds], run.errs), ("none", ["no DNSSEC"], []))
        said, run = self.dnssec(answer(), answer([1]))
        self.assertEqual(said, "broken")

    def test_unread_is_said_not_read_as_none(self):
        cases = {
            "timeout": (OSError("the DNS server did not answer in time"), answer(), "did not answer in time"),
            "servfail": (answer([1]), dq.Refused("the DNS server answered with error 2"), "SERVFAIL"),
            "cut off": (OSError("the DNS answer is too long and the server takes no TCP connection"), answer(), "too long"),
            "no edns": (answer(do=None), answer(), "no EDNS record"),
            "do stripped": (answer([1], do=False), answer(do=False), "DO bit"),
            "no answer": (answer(zone=""), answer(), "no records and no proof"),
            "nxdomain": (answer(missing=True), answer(), "does not exist"),
        }
        for label, (dnskey, ds, why) in cases.items():
            said, run = self.dnssec(dnskey, ds)
            self.assertEqual(said, "could not be read", label)
            self.assertEqual(run.finds, [], label)       # no "no DNSSEC", no "broken" from a half answer
            self.assertEqual(len(run.errs), 1, label)
            self.assertTrue(run.errs[0].startswith("DNSSEC could not be read for mine.example: "), run.errs[0])
            self.assertIn(why, run.errs[0], label)


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


class Server:
    """loopback UDP: mode "echo" gives the DO bit back, "strip" clears it, "none" sends no EDNS record, "servfail" """
    def __init__(self, mode):
        self.mode, self.questions = mode, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.at = self.sock.getsockname()
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                q, who = self.sock.recvfrom(1500)
            except OSError:
                return
            self.questions.append(q)
            end = 12
            while q[end]:
                end += q[end] + 1
            question = q[12:end + 5]
            do = struct.unpack(">I", q[end + 10:end + 14])[0] & 0x8000
            key = wire("mine.example") + struct.pack(">HHIH", 48, 1, 60, 4) + b"\1\1\3\x08"
            soa = wire("mine.example") + struct.pack(">HHIH", 6, 1, 60, 22) + b"\0\0" + b"\0" * 20
            rows, auth = ([key], []) if q[end + 1:end + 3] == b"\0\x30" else ([], [soa])
            opt = [] if self.mode == "none" else [b"\0" + struct.pack(">HHIH", 41, 1232, 0 if self.mode == "strip" else do, 0)]
            rcode = 2 if self.mode == "servfail" else 0
            head = q[:2] + struct.pack(">HHHHH", 0x8180 | rcode, 1, len(rows), len(auth), len(opt))
            self.sock.sendto(head + question + b"".join(rows + auth + opt), who)

    def close(self):
        self.sock.close()


class Wire(unittest.TestCase):
    def check(self, mode):
        s = Server(mode)
        self.addCleanup(s.close)
        was = dom.ask
        dom.ask = lambda service, name, kind: dq.ask(s.at, name, kind)
        try:
            run = Run()
            return dom.check_dnssec(run, "mine.example"), run, s
        finally:
            dom.ask = was

    def test_do_bit_asked_and_echo_read(self):
        said, run, s = self.check("echo")
        self.assertEqual((said, run.errs), ("half set up", []))
        self.assertTrue(all(struct.unpack(">I", q[-6:-2])[0] & 0x8000 for q in s.questions))
        self.assertEqual(dq.ask(s.at, "mine.example", "A").do, False)     # A questions do not ask for DNSSEC data
        self.assertFalse(struct.unpack(">I", s.questions[-1][-6:-2])[0] & 0x8000)

    def test_resolver_failures(self):
        for mode, why in (("strip", "DO bit"), ("none", "no EDNS record"), ("servfail", "SERVFAIL")):
            said, run, _ = self.check(mode)
            self.assertEqual(said, "could not be read", mode)
            self.assertEqual(run.finds, [], mode)
            self.assertIn("DNSSEC could not be read for mine.example: ", run.errs[0])
            self.assertIn(why, run.errs[0], mode)

    def test_silent_server(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.addCleanup(s.close)
        was, limit = dom.ask, dq.LIMIT
        dq.LIMIT, dom.ask = 0.6, lambda service, name, kind: dq.ask(s.getsockname(), name, kind)
        try:
            run = Run()
            self.assertEqual(dom.check_dnssec(run, "mine.example"), "could not be read")
            self.assertIn("did not answer in time", run.errs[0])
        finally:
            dom.ask, dq.LIMIT = was, limit

    @classmethod
    def tearDownClass(cls):
        assert not TRIED, TRIED      # nothing outside loopback was tried


if __name__ == "__main__":
    unittest.main()
