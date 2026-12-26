#!/usr/bin/env python3
"""vorwatch fleet pull with a stand-in ssh: nothing is contacted."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "bin", "vorwatch-web")

SSH = r'''#!/usr/bin/env bash
cmd="${@: -1}"; target="${@: -2:1}"; name="${cmd##* }"
case "$target" in
  *@down) exit 255 ;;
  *@liar) name=other ;;
esac
printf '{"body": {"server": "%s"}}' "$name"
'''


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class Pull(unittest.TestCase):
    def test_pull(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write(SSH)
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf, out = os.path.join(d, "fleet.conf"), os.path.join(d, "out")
        with open(conf, "w", newline="\n") as f:
            f.write("# servers\nweb1 u@up\ngone u@down\nliar u@liar\n../bad u@up\nopt -oProxyCommand=x@up\nlast u@up 2222")
        os.mkdir(out)
        with open(os.path.join(out, "gone.json"), "w") as f:
            f.write("earlier")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf)
        r = subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(sorted(os.listdir(out)), ["gone.json", "last.json", "web1.json"])
        with open(os.path.join(out, "gone.json")) as f:
            self.assertEqual(f.read(), "earlier")
        with open(os.path.join(out, "web1.json")) as f:
            self.assertEqual(json.load(f)["body"]["server"], "web1")
        self.assertIn("skipped bad line: ../bad", r.stderr)
        self.assertIn("skipped bad line: opt", r.stderr)
        os.symlink(out, os.path.join(d, "link"))
        r = subprocess.run(["bash", WEB, "fleet", "pull", os.path.join(d, "link") + "/"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)


if __name__ == "__main__":
    unittest.main()
