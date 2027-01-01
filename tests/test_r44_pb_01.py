#!/usr/bin/env python3
"""r44 pb-01: a lock file, bundle or fixture over 1 MB is normal in a repository. vorwatch ci must not call every such
run incomplete (exit 3), and a key past the first MB must still be found."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
KEY = "AKIA" + "Q" * 16


def ci(files):
    d, out = tempfile.mkdtemp(prefix="pb01-"), tempfile.mkdtemp(prefix="pb01o-")
    try:
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        env = dict(os.environ, VORWATCH_CONFIG="/nonexistent", HOME=out)
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            env[k] = "http://127.0.0.1:9"
        res = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), d, "--out", out],
                             capture_output=True, text=True, timeout=600, env=env)
        with open(os.path.join(out, "vorwatch-triage.json")) as f:
            got = json.load(f)
        return res.returncode, res.stdout, got
    finally:
        shutil.rmtree(d)
        shutil.rmtree(out)


def yarn(n):
    return "# yarn lockfile v1\n\n\n" + "\n".join(
        '"p%d@^1.0.0":\n  version "1.0.%d"\n  resolved "https://registry.yarnpkg.com/p%d/-/p%d-1.0.%d.tgz"\n  integrity sha512-%s==\n'
        % (i, i, i, i, i, "B" * 86) for i in range(n))


class LargeNormalFiles(unittest.TestCase):
    def test_large_lock_and_bundle_are_not_incomplete(self):
        code, out, got = ci({"yarn.lock": yarn(9000), "src/app.py": "def f(x):\n    return x\n",
                             "dist/app.min.js": "var a=1;" * 200000})
        self.assertNotIn("INCOMPLETE", out)
        self.assertFalse([n for n in got["not_checked"] if "larger than 1 MB" in n], got["not_checked"])
        self.assertEqual(code, 0, out)

    def test_key_past_the_first_mb_is_found(self):
        code, out, got = ci({"dist/app.min.js": "var a=1;" * 200000 + '\nvar k="%s";\n' % KEY})
        self.assertTrue([e for e in got["findings"] if e["path"].endswith("app.min.js") and e.get("line") == 2],
                        got["findings"])


if __name__ == "__main__":
    unittest.main()
