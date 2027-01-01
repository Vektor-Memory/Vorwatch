#!/usr/bin/env python3
"""Which containers belong to which folder: compose labels, image names and mounts, each with a quiet twin.
Made-up folders and a stand-in docker: no network, no docker needed."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("vwctx_r37", os.path.join(ROOT, "bin", "vorwatch-context"))
ctx = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwctx_r37", _l))
_l.exec_module(ctx)

DOCKER = """import json, sys
apps = json.load(open(sys.argv[1]))
print("\\n".join(a["Id"] for a in apps) if sys.argv[2] == "ps" else json.dumps(apps))
"""


class Matching(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp()).replace(os.sep, "/")
        self.addCleanup(shutil.rmtree, self.d, True)
        if " " in self.d + sys.executable:
            self.skipTest("the stand-in docker command is split on spaces")
        self.put("root/proc/1/cmdline", "init")
        self.put("docker.py", DOCKER)

    def put(self, path, text=""):
        full = os.path.join(self.d, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        return full.replace(os.sep, "/")

    def app(self, name):
        self.put(name + "/package.json", "{}")
        return self.d + "/" + name

    def box(self, image="node:20", mounts=(), labels=None, published=True):
        return {"Id": "c%d" % id(mounts) + image, "Config": {"Image": image, "Labels": labels or {}}, "HostConfig": {},
                "Mounts": [{"Type": "bind", "Source": s, "Destination": t} for s, t in mounts],
                "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0" if published else "127.0.0.1", "HostPort": "9000"}]}}}

    def level(self, folder, *boxes):
        self.put("apps.json", json.dumps(list(boxes)))
        old = os.environ.get("VORWATCH_DOCKER")
        os.environ["VORWATCH_DOCKER"] = "%s %s/docker.py %s/apps.json" % (sys.executable.replace(os.sep, "/"), self.d, self.d)
        try:
            live = ctx.Live(self.d + "/root", ctx.Web(self.d + "/root"))
        finally:
            if old is None:
                del os.environ["VORWATCH_DOCKER"]
            else:
                os.environ["VORWATCH_DOCKER"] = old
        return live.level(folder)[0]

    def labels(self, service, compose, folder="deploy"):
        path = self.put(folder + "/compose.yaml", compose)
        return {"com.docker.compose.project.working_dir": os.path.dirname(path), "com.docker.compose.service": service,
                "com.docker.compose.project.config_files": path}

    def test_build_context(self):
        api, other = self.app("api"), self.app("other")
        for text in ("services:\n  web:\n    build: ../api\n  b:\n    build: ../other\n",
                     "services:\n  web:\n    build:\n      context: '../api'  # code\n      dockerfile: D\n"):
            labels = self.labels("web", text)
            self.assertEqual(self.level(api, self.box("deploy-web", labels=labels)), "public")
            self.assertNotEqual(self.level(other, self.box("deploy-web", labels=labels)), "public")
        labels = self.labels("web", "services:\n  web:\n    image: x\n    environment:\n      context: ../api\n")
        self.assertNotEqual(self.level(api, self.box("x", labels=labels)), "public")

    def test_published_database_beside_the_app(self):
        app = self.app("shop")
        labels = self.labels("db", "services:\n  db:\n    image: postgres\n", "shop")
        for image in ("postgres:16", "docker.io/library/postgres"):
            self.assertEqual(self.level(app, self.box(image, labels=labels)), "local", image)
        self.assertEqual(self.level(app, self.box("nginx", labels=labels)), "public")
        self.assertEqual(self.level(app, self.box("shop-web", labels=labels)), "public")

    def test_data_and_log_mounts(self):
        app = self.app("shop")
        self.put("shop/logs/x")
        for target in ("/var/log/nginx", "/var/lib/postgresql/data"):
            self.assertEqual(self.level(app, self.box("nginx", [(app + "/logs", target)])), "dormant", target)
        self.assertEqual(self.level(app, self.box("nginx", [(app + "/logs", "/var/logic")])), "public")

    def test_single_file_mounts(self):
        app = self.app("shop")
        program, settings = self.put("shop/server.js"), self.put("shop/.env")
        self.assertEqual(self.level(app, self.box(mounts=[(program, "/srv/server.js")])), "public")
        self.assertEqual(self.level(app, self.box(mounts=[(settings, "/srv/.env")])), "dormant")

    def test_image_named_like_the_folder(self):
        app = self.app("shop")
        self.assertEqual(self.level(app, self.box("shop:v2")), "dormant")             # no Dockerfile
        self.put("shop/Dockerfile", "FROM node:20\n")
        self.assertEqual(self.level(app, self.box("shop:v2")), "public")
        self.assertEqual(self.level(app, self.box("shop", published=False)), "local")
        for image in ("shopper", "acme/shop", "registry.test:5000/shop", "sha256:abc"):
            self.assertEqual(self.level(app, self.box(image)), "dormant", image)
        self.put("shop/Dockerfile", "FROM --platform=linux/amd64 shop:1\n")
        self.assertEqual(self.level(app, self.box("shop")), "dormant")


if __name__ == "__main__":
    unittest.main()
