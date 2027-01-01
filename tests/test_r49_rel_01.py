#!/usr/bin/env python3
"""tests/run_all.sh must parse, and name every test file exactly once."""
import os
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)


def out(args, **env):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, env=dict(os.environ, **env), timeout=60)


@unittest.skipIf(os.name != "posix", "Windows may answer bash with WSL, which drops LIST_ONLY")
class RunAll(unittest.TestCase):
    def test_every_file_once(self):
        res = out(["bash", "tests/run_all.sh"], LIST_ONLY="1")
        self.assertEqual(res.returncode, 0, res.stderr[:300])
        listed = res.stdout.split()
        self.assertNotIn("PASS", listed)      # listing runs nothing
        with open(os.path.join(ROOT, "tests", "run_all.sh"), encoding="utf-8") as f:
            script = f.read()
        # the two node files are run by name after the listing stops
        listed += ["tests/test_vscode.js", "tests/test_vscode_run.js"]
        self.assertIn(" ".join(listed[-2:]), script)
        self.assertEqual(sorted({t for t in listed if listed.count(t) > 1}), [])
        files = [f for f in out(["git", "ls-files", "--cached", "--others", "--exclude-standard"]).stdout.split()
                 if os.path.basename(f).startswith("test_") and f.endswith((".py", ".js"))]
        if files:       # a copy without git has nothing to compare with
            self.assertEqual(sorted(set(files) ^ set(listed)), [])

    def test_private_files_are_ignored(self):
        with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as f:
            self.assertTrue({".claude/", "*.tgz"} <= set(f.read().split()))

    def test_deb_asks_for_the_stated_python(self):
        with open(os.path.join(ROOT, "integrations", "packaging", "build-deb.sh"), encoding="utf-8") as f:
            self.assertIn("python3 (>= 3.9)", f.read())


if __name__ == "__main__":
    unittest.main()
