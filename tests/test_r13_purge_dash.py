#!/usr/bin/env python3
"""Round 13: uninstall --purge and install.sh --with-dashboard.

Nothing on this machine is deleted: the purge part of cmd_uninstall runs with _purge_dir replaced by a stand-in that
only prints the folder, and with stand-ins for id and getent. Other users' folders are made in a temporary folder.
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BIN = os.path.join(ROOT, "bin")


def purge_block():
    with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'^  if \[ "\$purge" = true \]; then\n.*?(?=^  else\n    local kept="")', text, re.M | re.S)
    return m.group(0) + "  fi\n"


@unittest.skipIf(os.name != "posix" or not shutil.which("bash"), "the vorwatch command is a shell script for Linux")
class PurgeBlock(unittest.TestCase):
    def run_purge(self, homes, data_dir, uid="0", installed="true", env_dir=""):
        passwd = "\n".join("u%d:x:%d:%d::%s:/bin/sh" % (i, 4000 + i, 4000 + i, h) for i, h in enumerate(homes))
        script = ('id() { case "$1" in -u) echo "$UID_STUB";; *) echo tester;; esac; }\n'
                  'getent() { printf "%s\\n" "$PASSWD"; }\nok() { echo "OK $*"; }\nwarn() { echo "WARN $*"; }\n'
                  'rm() { echo "UNEXPECTED rm $*"; }\n_purge_dir() { echo "PURGE $1"; }\n'
                  'run() {\n  local purge=true installed="$INSTALLED" f\n' + purge_block() + '}\n'
                  'unset SUDO_USER; _env_dir="$ENV_DIR"; CONFIG_FILE=/etc/vorwatch/vorwatch.conf; DIR="$DATA"; HOME=/nonexistent/h\n'
                  'run\n')
        env = dict(os.environ, UID_STUB=uid, PASSWD=passwd, DATA=data_dir, INSTALLED=installed, ENV_DIR=env_dir)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("UNEXPECTED", r.stdout)
        return r.stdout.splitlines()

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() != 0, "needs root to give a folder to another user")
    def test_root_keeps_another_users_own_data_folder(self):
        with tempfile.TemporaryDirectory() as t:
            alice, rooted = os.path.join(t, "alice"), os.path.join(t, "sudoed")
            for h in (alice, rooted):
                os.makedirs(os.path.join(h, ".vorwatch"))
            os.chown(os.path.join(alice, ".vorwatch"), 4242, 4242)
            out = self.run_purge([alice, rooted], "/var/lib/vorwatch")
            self.assertNotIn("PURGE %s/.vorwatch" % alice, out)
            self.assertTrue(any(l.startswith("WARN Kept %s/.vorwatch: it belongs to" % alice) for l in out), out)
            # a root-owned folder in a home (left by sudo with HOME kept) is still Vorwatch's to delete
            self.assertIn("PURGE %s/.vorwatch" % rooted, out)

    def test_each_folder_is_looked_at_once(self):
        out = self.run_purge([], "/var/lib/vorwatch")
        self.assertEqual(out.count("PURGE /var/lib/vorwatch"), 1, out)
        self.assertEqual(out.count("PURGE /etc/vorwatch"), 1, out)

    def test_data_folder_set_to_settings_folder_is_left_to_the_settings_step(self):
        # a copy told VORWATCH_DIR=/etc/vorwatch deleted vorwatch.conf, then said it kept /etc/vorwatch
        out = self.run_purge([], "/etc/vorwatch", installed="false", env_dir="/etc/vorwatch")
        self.assertNotIn("PURGE /etc/vorwatch", out)


def engines():
    loader = importlib.machinery.SourceFileLoader("vwe13", os.path.join(BIN, "vorwatch-engines"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwe13", loader))
    loader.exec_module(mod)
    return mod


class Slow:
    """a response that hands out a few bytes now and then, as a stalling server would"""
    def __init__(self, delay, total):
        self.delay, self.left = delay, total

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        time.sleep(self.delay)
        if self.left <= 0:
            return b""
        self.left -= 10
        return b"x" * 10


class FetchDeadline(unittest.TestCase):
    def fake_opener(self, response):
        class Opener:
            def open(self, url, timeout=None):
                return response
        return lambda *a, **k: Opener()

    def test_a_trickling_download_is_stopped(self):
        mod = engines()
        with tempfile.TemporaryDirectory() as t, unittest.mock.patch.object(
                mod.urllib.request, "build_opener", self.fake_opener(Slow(0.2, 10 ** 6))):
            started = time.monotonic()
            with self.assertRaises(OSError) as e:
                mod.fetch("https://example.invalid/x", os.path.join(t, "f"), 10 ** 6, limit=1)
            self.assertLess(time.monotonic() - started, 5)
            self.assertIn("took longer", str(e.exception))

    def test_a_normal_download_finishes(self):
        mod = engines()
        with tempfile.TemporaryDirectory() as t, unittest.mock.patch.object(
                mod.urllib.request, "build_opener", self.fake_opener(Slow(0, 100))):
            mod.fetch("https://example.invalid/x", os.path.join(t, "f"), 100, limit=5)
            self.assertEqual(os.path.getsize(os.path.join(t, "f")), 100)

    def test_default_limit_grows_with_size(self):
        src = open(os.path.join(BIN, "vorwatch-engines"), encoding="utf-8").read()
        self.assertIn("max(600, size // 50000)", src)

    def test_dashboard_reports_a_stalled_download_and_writes_nothing(self):
        mod = engines()
        with tempfile.TemporaryDirectory() as t, \
                unittest.mock.patch.object(mod, "machine", lambda: "amd64"), \
                unittest.mock.patch.dict(os.environ, {"VORWATCH_CLOUD_CONF": os.path.join(t, "cloud.conf"),
                                                      "VORWATCH_CLOUD_LEDGER": os.path.join(t, "calls")}), \
                unittest.mock.patch.object(mod, "fetch", lambda *a, **k: (_ for _ in ()).throw(
                    OSError("the download took longer than 600 seconds, so it was stopped"))):
            out = os.path.join(t, "out")
            os.mkdir(out)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(mod.dashboard(out), 3)
            self.assertIn("took longer", err.getvalue())
            self.assertEqual(os.listdir(out), [])


@unittest.skipIf(os.name != "posix" or not shutil.which("bash"), "install.sh is a shell script for Linux")
class SideloadedDashboard(unittest.TestCase):
    def pick(self, with_ui):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        m = re.search(r'^UI_SRC=""; UI_NOTICES=""\n.*?(?=^if \[ -n "\$WITH_UI" \]; then)', text, re.M | re.S)
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "vorwatch-ui"), "w").close()
            script = m.group(0) + 'echo "UI_SRC=$UI_SRC"\n'
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                               env=dict(os.environ, SCRIPT_DIR=t, WITH_UI=with_ui))
            return r.stdout.replace(t, "DIR")

    def test_a_program_next_to_the_installer_is_named_as_unchecked(self):
        out = self.pick("")
        self.assertIn("UI_SRC=DIR/vorwatch-ui", out)
        self.assertIn("[WARN] Installing DIR/vorwatch-ui", out)
        self.assertIn("not checked", out)

    def test_with_dashboard_ignores_it(self):
        out = self.pick("1")
        self.assertNotIn("[WARN]", out)
        self.assertIn("UI_SRC=\n", out)


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
