#!/usr/bin/env python3
"""The suite run with Vorwatch from this checkout: python3 tools/vorwatch.py [--addons] [--distro NAME ...]"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
addons = "--addons" in sys.argv
rest = [a for a in sys.argv[1:] if a != "--addons"]
setup = r"""set -e
find /opt/tool -type f -exec sed -i 's/\r$//' {} +
bash /opt/tool/install.sh --defaults >/dev/null
printf '%s\n' 'VORWATCH_DIR="/var/lib/vorwatch"' 'VORWATCH_OFFLINE="true"' >> /etc/vorwatch/vorwatch.conf
chown root:root /etc/vorwatch/vorwatch.conf
"""
if addons:
    setup += "vorwatch checks add /opt/tool/checks-examples/*.json >/dev/null\n"
results = os.path.join(HERE, "..", "results", "vorwatch-addons" if addons else "vorwatch")
sys.exit(subprocess.call([sys.executable, os.path.join(HERE, "..", "run.py"),
    "--tool", os.path.join(HERE, "..", "..", "package"), "--setup", setup, "--out", results,
    "--baseline", "vorwatch baseline 2>&1; vorwatch check --now 2>&1",
    "--scan", "vorwatch check --now 2>&1; vorwatch report 2>&1; vorwatch posture 2>&1"] + rest))
