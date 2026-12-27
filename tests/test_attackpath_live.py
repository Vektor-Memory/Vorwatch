#!/usr/bin/env python3
"""Attack paths through containers and root services, on a made-up server folder with a stand-in docker.
The same cases were run on 2026-12-27 as root with systemd, nginx and Docker, on a local WSL2 sandbox and not an internet server. No network, no docker needed."""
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
class Live(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.finds, self.containers = [], []
        self.put("/etc/nginx/conf.d/a.conf", "".join("server { listen 80; location / { proxy_pass http://127.0.0.1:%d; } }\n" % p for p in (9101, 9104)))
        self.put("/proc/1/cmdline", "init")
        self.put("/etc/systemd/system/multi-user.target.wants/x", "")

    def put(self, path, text):
        os.makedirs(os.path.dirname(self.d + path), exist_ok=True)
        with open(self.d + path, "w") as f:
            f.write(text)

    def app(self, name, secret=False, port=None):
        self.put("/srv/%s/package.json" % name, "{}")
        folder = self.d + "/srv/" + name
        self.finds.append("FIND\tcode\tHIGH\t%s/server.js:2\trequest input reaches exec\tw\tf" % folder)
        if secret:
            self.finds.append("FIND\tsecrets\tMEDIUM\t%s/.env\tenvironment file with secrets is readable by every account\tw\tf" % folder)
        if port:
            self.containers.append({"Id": name, "Config": {"User": "1000"}, "Mounts": [{"Type": "bind", "Source": folder}],
                                    "NetworkSettings": {"Ports": {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}}})

    def chains(self):
        self.put("/finds.txt", "\n".join(self.finds) + "\n")
        self.put("/apps.json", json.dumps(self.containers))
        self.put("/docker.py", DOCKER % (self.d + "/apps.json"))
        env = dict(os.environ, VORWATCH_SYS_ROOT=self.d, VORWATCH_DOCKER="%s %s/docker.py" % (sys.executable, self.d))
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-attackpath"), self.d + "/finds.txt"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertNotIn("could not be listed", r.stdout + r.stderr)
        return {l.split("\t")[3].rsplit("/", 1)[1]: l for l in r.stdout.splitlines() if l.startswith("FIND\tchain")}

    def test_containers(self):
        self.app("web", secret=True, port=9101)        # the web server forwards to it
        self.app("private", secret=True, port=9102)    # nothing forwards to it
        self.app("nosecret", port=9104)                # reachable, but no secret and not root
        self.assertEqual(sorted(self.chains()), ["web"])
        self.containers.clear()                        # stopped: docker lists nothing, so nothing is reachable
        self.assertEqual(self.chains(), {})

    def test_root_service(self):
        for name, user in (("rootunit", "root"), ("useronly", "nobody")):
            self.app(name)
            port, inode = (9101, 11) if user == "root" else (9104, 12)
            self.put("/etc/systemd/system/%s.service" % name, "[Service]\nWorkingDirectory=/srv/%s\nExecStart=/usr/bin/node server.js\nUser=%s\n" % (name, user))
            self.put("/proc/%d/cmdline" % inode, "node\0server.js")
            os.symlink(self.d + "/srv/" + name, self.d + "/proc/%d/cwd" % inode)
            os.makedirs(self.d + "/proc/%d/fd" % inode)
            os.symlink("socket:[%d]" % inode, self.d + "/proc/%d/fd/3" % inode)
        self.put("/proc/net/tcp", "header\n" + "".join("0: 0100007F:%04X 00000000:0000 0A 0 0 0 0 0 %d 1\n" % x for x in ((9101, 11), (9104, 12))))
        got = self.chains()
        self.assertEqual(sorted(got), ["rootunit"])
        self.assertIn("runs as root", got["rootunit"])


if __name__ == "__main__":
    unittest.main()
