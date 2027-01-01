#!/usr/bin/env python3
"""High Priority never reads as all clear while HIGH findings are open. Synthetic, offline."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r48", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def shell(folder, command):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    env.update(HOME=folder, VORWATCH_DIR=folder, VORWATCH_CONFIG=folder + "/none", http_proxy="http://127.0.0.1:9",
               https_proxy="http://127.0.0.1:9")
    fns = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; '
    return subprocess.run([shutil.which("bash") or "bash", "-c", fns + command, BIN.replace("\\", "/") + "/vorwatch"], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=600, encoding="utf-8").stdout


def temp(case):
    d = tempfile.mkdtemp(prefix="vwr48-").replace("\\", "/")
    case.addCleanup(shutil.rmtree, d, True)
    return d


class T(unittest.TestCase):
    def test_open_high_is_said(self):
        d = temp(self)
        with open(d + "/app-state.txt", "w") as f:
            f.write("")
        shell(d, ':')
        with open(d + "/findings", "w") as f:
            f.write("HIGH APP-WATCH: code - /srv/a/app.py:6: x\n      why it matters: y\n      how to fix: z\n      tried: -\n")
        out = shell(d, 'APP_FINDINGS="$VORWATCH_DIR/findings"; cmd_report')
        top = out.split("High Priority", 1)[1].split("Open Now", 1)[0]
        self.assertIn("1 HIGH application finding(s)", top)
        self.assertNotIn("none", top)


if __name__ == "__main__":
    unittest.main()
