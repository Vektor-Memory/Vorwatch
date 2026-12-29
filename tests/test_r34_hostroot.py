#!/usr/bin/env python3
"""Attack paths: root inside a container counts when that container can take the server over and runs the flawed
file. A made-up server folder with a stand-in docker: no network, no docker needed."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCKER = """import json, sys
apps = json.load(open(%r))
print("\\n".join(a["Id"] for a in apps) if sys.argv[1] == "ps" else json.dumps(apps))
"""


@unittest.skipIf(os.name == "nt", "the server folder uses Linux paths")
class HostRoot(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.put("/proc/1/cmdline", "init")
        self.put("/etc/systemd/system/multi-user.target.wants/x", "")
        self.put("/srv/app/package.json", "{}")
        self.put("/srv/app/conf/x", "")
        self.app = self.d + "/srv/app"
        self.put("/finds.txt", "FIND\tcode\tHIGH\t%s/server.js:2\trequest input reaches exec\tw\tf\n" % self.app)
        self.put("/docker.py", DOCKER % (self.d + "/apps.json"))

    def put(self, path, text):
        os.makedirs(os.path.dirname(self.d + path), exist_ok=True)
        with open(self.d + path, "w") as f:
            f.write(text)

    def box(self, name, source, user="", privileged=False, extra=(), compose=None, port=9000):
        mounts = [{"Type": "bind", "Source": s} for s in ([source] if source else []) + list(extra)]
        labels = {"com.docker.compose.project.working_dir": compose} if compose else {}
        return {"Id": name, "Config": {"User": user, "Labels": labels}, "HostConfig": {"Privileged": privileged},
                "Mounts": mounts, "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(port)}]}}}

    def chains(self, *containers):
        self.put("/apps.json", json.dumps(list(containers)))
        env = dict(os.environ, VORWATCH_SYS_ROOT=self.d, VORWATCH_DOCKER="%s %s/docker.py" % (sys.executable, self.d))
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-attackpath"), self.d + "/finds.txt"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("OK", r.stdout)
        return [l for l in r.stdout.splitlines() if l.startswith("FIND\tchain")]

    def test_counted(self):
        for container in (self.box("a", self.app, privileged=True),
                          self.box("b", self.app, extra=["/var/run/docker.sock"]),
                          self.box("c", self.app, user="0:0", extra=["/"]),
                          self.box("d", None, privileged=True, compose=self.app)):   # built into the image by compose
            found = self.chains(container)
            self.assertEqual(len(found), 1, container)
            self.assertIn("runs as root in a container that controls this server", found[0])

    def test_not_counted(self):
        self.assertEqual(self.chains(self.box("plain", self.app)), [])              # ordinary root in a container
        self.assertEqual(self.chains(self.box("user", self.app, user="1000", privileged=True)), [])
        # a privileged neighbour that does not run the flawed file
        self.assertEqual(self.chains(self.box("app", self.app, compose=self.app),
                                     self.box("proxy", self.app + "/conf", extra=["/var/run/docker.sock"], compose=self.app, port=9001)), [])


if __name__ == "__main__":
    unittest.main()
