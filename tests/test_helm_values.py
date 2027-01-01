#!/usr/bin/env python3
"""a chart whose values.yaml cannot be read is reported as not fully checked, never as clean"""
import os, shutil, subprocess, sys, tempfile, unittest
sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Values(unittest.TestCase):
    def test_anchor_bomb_values(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        c = os.path.join(d, "chart"); os.makedirs(os.path.join(c, "templates"))
        with open(os.path.join(c, "Chart.yaml"), "w") as f:
            f.write("apiVersion: v2\nname: c\nversion: 0.1.0\n")
        s = "securityContext:\n  privileged: true\nb0: &b0 [1,1,1,1,1,1,1,1,1,1]\n"
        for i in range(1, 9):
            s += "b%d: &b%d [%s]\n" % (i, i, ",".join(["*b%d" % (i - 1)] * 10))
        with open(os.path.join(c, "values.yaml"), "w") as f:
            f.write(s)
        with open(os.path.join(c, "templates", "pod.yaml"), "w") as f:
            f.write("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: a\n    image: x\n"
                    "    securityContext:\n{{ toYaml .Values.securityContext | indent 6 }}\n")
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-ci"), d, "--out", os.path.join(d, "o"),
                            "--fail-on", "NONE"], capture_output=True, text=True, timeout=600, env=dict(os.environ, HOME=d))
        self.assertIn("values.yaml could not be read", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
