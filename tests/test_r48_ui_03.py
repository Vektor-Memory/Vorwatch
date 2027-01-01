#!/usr/bin/env python3
"""Round 48: the dashboard's Servers page does not show a server without results, its own included, as "0 open"."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request

sys.dont_write_bytecode = True
UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ui")
TOKEN = "t" * 32


@unittest.skipIf(not shutil.which("cargo"), "the dashboard is built with cargo")
class Servers(unittest.TestCase):
    def test_no_results_is_not_zero_open(self):
        built = subprocess.run(["cargo", "build", "--offline", "-q"], cwd=UI, capture_output=True, text=True)
        if built.returncode and "--offline" in built.stderr:
            self.skipTest("the dashboard's packages are not downloaded")
        self.assertEqual(built.returncode, 0, built.stderr)
        target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(UI, "target")
        exe = os.path.join(target, "debug", "vorwatch-ui" + (".exe" if os.name == "nt" else ""))
        with tempfile.TemporaryDirectory() as d:
            data, fleet = os.path.join(d, "data"), os.path.join(d, "fleet")
            os.mkdir(data)
            os.mkdir(fleet)
            with open(os.path.join(fleet, "new1.json"), "w", encoding="utf-8") as f:
                f.write('{"body": {"format": 1, "server": "new1", "time": 100, "sources": {}}}')
            env = dict(os.environ, VORWATCH_UI_TOKEN=TOKEN)
            env.pop("VORWATCH_FLEET_KEY_FILE", None)
            p = subprocess.Popen([exe, "--data", data, "--fleet", fleet, "--port", "0"], env=env,
                                 stdout=subprocess.PIPE, text=True)
            try:
                url = None
                for line in p.stdout:
                    m = re.search(r"Open (http://127\.0\.0\.1:\d+/)", line)
                    if m:
                        url = m.group(1)
                        break
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                req = urllib.request.Request(url + "servers", headers={"Authorization": "Bearer " + TOKEN})
                page = opener.open(req, timeout=30).read().decode()
            finally:
                p.kill()
                p.wait()
                p.stdout.close()
            self.assertNotIn("0 open", page)
            self.assertEqual(page.count("nothing was checked"), 2)


if __name__ == "__main__":
    unittest.main()
