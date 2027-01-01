#!/usr/bin/env python3
"""A live-looking key in a .env under a web folder that no site serves is not LOW. Synthetic, offline."""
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
    return subprocess.run(["bash", "-c", fns + command, BIN.replace("\\", "/") + "/vorwatch"], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=600).stdout


def temp(case):
    d = tempfile.mkdtemp(prefix="vwr48-").replace("\\", "/")
    case.addCleanup(shutil.rmtree, d, True)
    return d


class T(unittest.TestCase):
    def test_unserved_key(self):
        d = temp(self)
        os.makedirs(d + "/var/www/old")
        with open(d + "/var/www/old/.env", "w") as f:
            f.write("STRIPE_SECRET_KEY=sk_live_" + "51Hq8ZkLm2Xr9Kd4Mn8Pb3Vt6Yc1Hs5Jf0Ga2QeWu7Rt4Ns6Bv9Xz\n")
        os.makedirs(d + "/etc/nginx")
        with open(d + "/etc/nginx/nginx.conf", "w") as f:
            f.write("http { server { listen 80; root /var/www/html; } }\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(HOME=d, VORWATCH_SYS_ROOT=d, VORWATCH_APP_DIRS=d + "/var/www", VORWATCH_WEB_ROOTS=d + "/var/www",
                   VORWATCH_ADMIN_URLS="none", VORWATCH_APP_EXTERNAL="false", VORWATCH_DOCKER="false")
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-appscan"), "--text"], env=env,
                             capture_output=True, text=True, errors="replace", timeout=300).stdout
        rows = [l for l in out.splitlines() if "secrets - " in l]
        self.assertTrue(rows, out)
        self.assertTrue(rows[0].split()[0] in ("MEDIUM", "HIGH"), out)


if __name__ == "__main__":
    unittest.main()
