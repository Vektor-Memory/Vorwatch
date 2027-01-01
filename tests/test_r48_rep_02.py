#!/usr/bin/env python3
"""One reason that held back several checks is one NOT CHECKED line. Synthetic, offline."""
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
    def test_folded(self):
        d = temp(self)
        with open(d + "/e", "w") as f:
            f.write("code: time limit\nsecrets: time limit\nfiles: time limit\ncode: other\n")
        out = shell(d, '_same_reason < "$VORWATCH_DIR/e"')
        self.assertEqual(out.splitlines(), ["code, secrets, files: time limit", "code: other"])


if __name__ == "__main__":
    unittest.main()
