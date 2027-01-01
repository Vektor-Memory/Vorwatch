#!/usr/bin/env python3
"""Outside test round 10, recheck of round 9: ignore comments inside Ruby and PHP strings, the urgent email for a root
password sign-in, C1 controls in alert text, inline code in MCP settings, sudo to a shell, a fleet report too large.
Made-up data only; nothing is run from the scanned files."""
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
BASH = shutil.which("bash")
V = open(os.path.join(BIN, "vorwatch"), encoding="utf-8").read()
IG = "vorwatch" + ":ignore"
RULES = {"rules": [{"id": "no-eval", "message": "eval call", "severity": "HIGH", "languages": ["py", "php", "ruby"],
                    "pattern": "eval(...)", "tests": {"match": ["eval(x)"]}}]}


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r10", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def func(name):
    return re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), V, re.M | re.S).group(0)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def put(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        return path


class IgnoreInStrings(Base):
    """a pull request puts the comment inside a string that runs over lines: reviewers see data, the line below is code"""

    def lines(self, name, text):
        rules = self.put("rules.json", json.dumps(RULES))
        folder = os.path.join(self.d, name.replace(".", "_"))
        self.put(os.path.join(folder, name), text)
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-coderules"), "rules", "run", rules, folder],
                             capture_output=True, text=True, timeout=120).stdout
        return sorted(int(l.split("\t")[3].rsplit(":", 1)[1]) for l in out.splitlines() if l.startswith("FIND"))

    def test_comment_inside_a_string_hides_nothing(self):
        cases = {
            "a.rb": "s = \"x\n# %s data\"\neval(a)\n",
            "b.rb": "s = %%q|x\n# %s data|\neval(a)\n",
            "c.rb": "s = %%q!x\n# %s data!\neval(a)\n",
            "d.rb": "s = %%q(a (b)\n# %s data)\neval(a)\n",
            "e.rb": "s = 'x\n# %s data'\neval(a)\n",
            "f.php": "<?php\n$s = \"x\n// %s data\";\neval($a);\n",
            "g.php": "<?php\n$s = 'x\n# %s data';\neval($a);\n",
        }
        for name, text in cases.items():
            text = text % IG
            line = text.split("\n").index(next(l for l in text.split("\n") if l.startswith("eval"))) + 1
            self.assertIn(line, self.lines(name, text), name)

    def test_a_real_comment_still_works(self):
        self.assertEqual(self.lines("h.rb", "x = 5 %% 3\neval(a)  # %s reviewed, fixed input\n" % IG), [])
        self.assertEqual(self.lines("i.rb", "x = %%w[a b]\n# %s reviewed, fixed input\neval(a)\n" % IG), [])
        self.assertEqual(self.lines("j.php", "<?php\n$s = 'it is';\neval($a); // %s reviewed, fixed input\n" % IG), [])

    def test_long_hostile_ruby_is_quick(self):
        ignore = load("vorwatch-ignore")
        import time
        start = time.time()
        ignore.directives("%(" * 200000 + "\n# " + IG + " x\n", ".rb")
        ignore.directives("\"\\" * 200000 + "\n# " + IG + " x\n", ".php")
        self.assertLess(time.time() - start, 10)


@unittest.skipIf(os.name == "nt" or not BASH, "needs a POSIX shell")
class Alerts(Base):
    def test_root_password_sign_in_is_urgent(self):
        """a root key sign-in sent the urgent email, a root password sign-in only waited for the digest"""
        for text, urgent in (("LOG-WATCH: Log: root signed in over SSH with a password from 198.51.100.7 (log time Dec 26 10:00:00)", True),
                             ("LOG-WATCH: Log: 20 or more failed SSH passwords from 2001:db8::1 | Log: root signed in over SSH with a password from 198.51.100.7", True),
                             ("LOG-WATCH: Log: bob signed in over SSH with a password from 198.51.100.7", False),
                             ("FILE-WATCH: added /etc/Log: root signed in", False)):
            data = tempfile.mkdtemp(dir=self.d)
            script = ('DIR="%s"; DATE=now; LOG="$DIR/alerts.log"; EMAIL_TO=x; EMAIL_URGENT_STATE="$DIR/u"; EMAIL_URGENT_COOLDOWN_HOURS=4\n'
                      'STATE_WRITE_FAILED=""\n'
                      'send_email() { printf "%%s\\n" "$2" >> "$DIR/sent.txt"; return 0; }\n' % data
                      + func("_save_state") + func("check_urgent_and_notify") + 'RUN_ALERTS="$1"; check_urgent_and_notify\n')
            subprocess.run([BASH, "-c", script, "t", text], capture_output=True, text=True, timeout=60)
            self.assertEqual(os.path.exists(data + "/sent.txt"), urgent, text)

    def test_c1_controls_leave_alert_text_in_any_locale(self):
        data = os.path.join(self.d, "data")
        os.makedirs(data)
        name = "/etc/c1\u009b31mX\u0085Y \u00e9\u00a3\u00b0"
        script = ('DIR="$2"; DATE=now; LOG="$DIR/alerts.log"; ATTACK_TAGS=false\n' + func("_allowed") + func("alert") + 'alert "$1"\n')
        for loc in ("C", "C.UTF-8"):
            subprocess.run([BASH, "-c", script, "t", "FILE-WATCH: added " + name, data], capture_output=True, timeout=60,
                           env=dict(os.environ, LC_ALL=loc))
        with open(os.path.join(data, "alerts.log"), "rb") as f:
            raw = f.read()
        self.assertEqual(raw.count(b"\n"), 2)
        self.assertNotRegex(raw, rb"\xc2[\x80-\x9f]")
        self.assertIn("\u00e9\u00a3\u00b0".encode(), raw)          # ordinary letters stay


class Agents(Base):
    def test_inline_code_and_busybox_shell_are_reported(self):
        root = os.path.join(self.d, "r")
        servers = {"bb": {"command": "busybox", "args": ["sh", "-c", "id"]},
                   "ne": {"command": "node", "args": ["-e", "process.exit(0)"]},
                   "py": {"command": "/usr/bin/python3", "args": ["-Sc", "pass"]},
                   "pe": {"command": "perl", "args": ["-e", "1"]},
                   "ok1": {"command": "node", "args": ["server.js"]},
                   "ok2": {"command": "python3", "args": ["-u", "-m", "mcp_server_x"]}}
        self.put("r/home/u/.cursor/mcp.json", json.dumps({"mcpServers": servers}))
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-agentaudit"), "mcp", "--root", root],
                             capture_output=True, text=True, timeout=120).stdout
        for name in ("bb", "ne", "py", "pe"):
            self.assertRegex(out, r"MCP server %s \(.*(shell command line|code written in its settings)" % name)
        self.assertNotIn("ok1", out)
        self.assertNotIn("ok2", out)


class Harden(Base):
    def test_nopasswd_shell_is_full_root(self):
        audit = load("vorwatch-hostaudit")
        root = os.path.join(self.d, "h")
        self.put("h/etc/sudoers", "root ALL=(ALL:ALL) ALL\n")
        self.put("h/etc/sudoers.d/a", "a6 ALL=(ALL) NOPASSWD: /bin/bash\nb1 ALL=(ALL) NOPASSWD: /usr/bin/su\n"
                                      "c1 ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx\n")
        found = list(audit.sudo_rules(root))
        self.assertTrue(any(f.endswith(": a6") for f in found), found)
        self.assertTrue(any(f.endswith(": b1") for f in found), found)
        self.assertFalse(any(f.endswith(": c1") for f in found), found)


@unittest.skipIf(os.name == "nt" or not BASH, "needs a POSIX shell")
class Fleet(Base):
    def test_too_large_report_is_named(self):
        stub = self.put("bin/ssh", "#!/bin/sh\nhead -c 17000000 /dev/zero | tr '\\0' x\n")
        os.chmod(stub, 0o755)
        conf = self.put("fleet.conf", "big ops@192.0.2.10\n")
        out = os.path.join(self.d, "out")
        os.makedirs(out)
        env = dict(os.environ, PATH=os.path.dirname(stub) + os.pathsep + os.environ.get("PATH", ""), VORWATCH_FLEET=conf,
                   HOME=self.d, VORWATCH_DIR=os.path.join(self.d, "data"), VORWATCH_FLEET_TIMEOUT="30")
        r = subprocess.run([BASH, os.path.join(BIN, "vorwatch-web"), "fleet", "pull", out], capture_output=True, text=True,
                           timeout=120, env=env)
        self.assertIn("larger than 16 MiB", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(out, "big.json")))


if __name__ == "__main__":
    unittest.main()
