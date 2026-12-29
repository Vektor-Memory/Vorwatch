#!/usr/bin/env python3
"""Many servers: posture findings and attack paths travel in the fleet report, and the live `fleet` page says what a
key locked to the export command really did. A stand-in ssh: nothing is contacted."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEW = os.path.join(ROOT, "bin", "vorwatch-fleetview")
WEB = os.path.join(ROOT, "bin", "vorwatch-web")

FINDINGS = ("cloud\tchain\tHIGH\t/srv/app\tlikely way in: reachable from outside\tw\tf\n"
            "infra\tdocker\tMEDIUM\t/etc/x\tports are open\tw\tf\n"
            "secrets\tguess\tMEDIUM\t/srv/b\tmaybe a password\tw\tf\textra tier: guess\n")
STATS = "cloud\tran\t2 files\ninfra\terror\tdocker could not be asked\nsite\toff\tnot run: switched off\n"


class Export(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.data, self.out = os.path.join(self.d, "data"), os.path.join(self.d, "out")
        os.makedirs(self.data)
        os.makedirs(self.out)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_FLEET")}
        self.env["VORWATCH_DIR"] = self.data

    def put(self, name, text):
        with open(os.path.join(self.data, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def rows(self):
        report = os.path.join(self.out, "web1.json")
        subprocess.run([sys.executable, "-I", VIEW, "export", report, "--name", "web1"], env=self.env, check=True,
                       capture_output=True, timeout=60)
        r = subprocess.run([sys.executable, "-I", VIEW, "view", self.out, "--json"], env=self.env,
                           capture_output=True, text=True, timeout=60)
        return report, json.loads(r.stdout)[0]

    def test_posture_and_paths(self):
        self.put("extra-findings.txt", FINDINGS)
        self.put("extra-stats.txt", STATS)
        _, row = self.rows()
        self.assertEqual([f[:4] for f in row["findings"]],
                         [["extra-findings.txt", "chain", "HIGH", "/srv/app"], ["extra-findings.txt", "docker", "MEDIUM", "/etc/x"]])
        notes = "\n".join(row["notes"])
        self.assertIn("could not check: infra docker could not be asked", notes)
        self.assertNotIn("switched off", notes)

    def test_never_checked_and_older_server(self):
        report, row = self.rows()
        self.assertIn("extra-findings.txt: never written", row["notes"])
        with open(report, encoding="utf-8") as f:
            doc = json.load(f)
        del doc["body"]["sources"]["extra-findings.txt"]
        with open(report, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        r = subprocess.run([sys.executable, "-I", VIEW, "view", self.out, "--json"], env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertIn("extra-findings.txt: not sent (that server runs an older version)", json.loads(r.stdout)[0]["notes"])

    @unittest.skipIf(os.name == "nt", "needs a POSIX shell")
    def test_live_page_with_a_locked_key(self):
        # the server's forced command answers with the export whatever was asked; a big one arrives cut
        ssh = os.path.join(self.d, "ssh")
        with open(ssh, "w", newline="\n") as f:
            f.write('#!/usr/bin/env bash\ncase "${@: -2:1}" in\n'
                    '  *@locked) printf \'{"body": {"format": 1, "server": "a", "time": 1, "sources": {}}}\' ;;\n'
                    '  *@big) printf \'{"body": {"format": 1, "server": "b", "sources": {"x": "\'; head -c 2000000 /dev/zero | tr "\\0" a ;;\n'
                    '  *) exit 255 ;;\nesac\n')
        os.chmod(ssh, 0o755)
        conf, page = os.path.join(self.d, "fleet.conf"), os.path.join(self.d, "page.html")
        with open(conf, "w", newline="\n") as f:
            f.write("one u@locked\ntwo u@big\nthree u@down\n")
        env = dict(self.env, PATH=self.d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf)
        r = subprocess.run(["bash", WEB, "fleet", page], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in ("one", "two"):
            self.assertIn(name + ": answered with its findings report only", r.stderr)
        self.assertIn("three: did not answer", r.stderr)
        with open(page, encoding="utf-8") as f:
            self.assertIn("use vorwatch fleet pull", f.read())


if __name__ == "__main__":
    unittest.main()
