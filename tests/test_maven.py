"""Maven versions from parents, properties, dependencyManagement, BOMs and local caches: python -I test_maven.py"""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("mvn_libscan", os.path.join(BIN, "vorwatch-libscan"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def dep(g, a, v="", scope=""):
    return "<dependency><groupId>%s</groupId><artifactId>%s</artifactId>%s%s</dependency>" % (
        g, a, "<version>%s</version>" % v if v else "", "<scope>%s</scope><type>pom</type>" % scope if scope else "")


def pom(a, deps=(), managed=(), props=None, parent=None, v="1.0"):
    up = ""
    if parent:
        up = "<parent><groupId>x</groupId><artifactId>%s</artifactId><version>%s</version></parent>" % parent
    return ('<project xmlns="http://maven.apache.org/POM/4.0.0">%s<groupId>x</groupId><artifactId>%s</artifactId>'
            "<version>%s</version><properties>%s</properties><dependencyManagement><dependencies>%s</dependencies>"
            "</dependencyManagement><dependencies>%s</dependencies></project>") % (
        up, a, v, "".join("<%s>%s</%s>" % (k, val, k) for k, val in (props or {}).items()), "".join(managed), "".join(deps))


class Maven(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {
            "VORWATCH_MAVEN_REPOS": os.path.join(self.tmp, "repo"), "VORWATCH_CLOUD_CONF": os.path.join(self.tmp, "cloud.conf"),
            "VORWATCH_CLOUD_LEDGER": os.path.join(self.tmp, "ledger.jsonl"),
            "VORWATCH_CONFIG": os.path.join(self.tmp, "none.conf"), "VORWATCH_OFFLINE": ""})
        env.start()
        self.addCleanup(env.stop)

    def put(self, name, text):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def scan(self, path):
        lib = load()
        lib.CACHE = os.path.join(self.tmp, "cache", "osv.json")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            found = lib.parse_file(path)
        return {(n.split(":")[1], v) for _, n, v in found}, out.getvalue()

    def test_project_parents_properties_and_bom_module(self):
        self.put("p/pom.xml", pom("root", props={"a.v": "1.1", "b.v": "9"},
                                  managed=[dep("g", "a", "${a.v}"), dep("x", "bom", "${project.version}", "import")]))
        self.put("p/the-bom/pom.xml", pom("bom", props={"b.v": "2.0"},
                                          managed=[dep("g", "b", "${b.v}"), dep("g", "a", "7.7")]))
        app = self.put("p/deep/er/app/pom.xml", pom("app", parent=("root", "1.0"), props={"a.v": "1.2"},
                                                     deps=[dep("g", "a"), dep("g", "b")]))
        found, out = self.scan(app)
        # the child's property wins in the parent's entry; a written version beats the BOM; the BOM uses its own property
        self.assertEqual(found, {("a", "1.2"), ("b", "2.0")}, out)

    def test_maven_and_gradle_caches(self):
        self.put("repo/x/corp/3/corp-3.pom", pom("corp", v="3", managed=[dep("g", "a", "1.0"), dep("y", "bom", "4", "import")]))
        self.put("repo/y/bom/4/abc123/bom-4.pom", pom("bom", v="4", managed=[dep("g", "b", "2.0")]))
        found, out = self.scan(self.put("p/pom.xml", pom("app", parent=("corp", "3"), deps=[dep("g", "a"), dep("g", "b")])))
        self.assertEqual(found, {("a", "1.0"), ("b", "2.0")}, out)

    def test_missing_files_leave_entries_not_checked(self):
        self.put("repo/x/late/1/late-1.pom", pom("late", v="1", managed=[dep("g", "a", "5.0")]))
        path = self.put("p/pom.xml", pom("app", managed=[dep("x", "gone", "1", "import"), dep("x", "late", "1", "import"),
                                                          dep("g", "c", "3.0")],
                                          deps=[dep("g", "a"), dep("g", "c"), dep("g", "d", "${nope}")]))
        found, out = self.scan(path)
        self.assertEqual(found, {("c", "3.0")})      # "gone" may have said something else about g:a
        self.assertIn("2 dependencies not checked", out)
        self.assertIn("x:gone:1", out)

    def test_coordinates_cannot_leave_the_cache(self):
        self.put("secret/1/secret-1.pom", pom("secret", managed=[dep("g", "a", "5.0")]))
        os.makedirs(os.path.join(self.tmp, "repo"))
        found, _ = self.scan(self.put("p/pom.xml", pom("app", managed=[dep("..", "secret", "1", "import")], deps=[dep("g", "a")])))
        self.assertEqual(found, set())

    def serve(self, files):
        asked = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                body = files.get(self.path)
                self.send_response(200 if body else 404)
                self.end_headers()
                self.wfile.write((body or "").encode())

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        os.environ["VORWATCH_MAVEN_URL"] = "http://127.0.0.1:%d/m2" % server.server_port
        return asked

    def test_online_only_when_switched_on_and_recorded(self):
        asked = self.serve({"/m2/x/bom/4/bom-4.pom": pom("bom", v="4", managed=[dep("g", "a", "2.0")])})
        path = self.put("p/pom.xml", pom("app", managed=[dep("x", "bom", "4", "import")], deps=[dep("g", "a")]))
        self.assertEqual(self.scan(path)[0], set())
        self.assertEqual(asked, [])                      # off by default
        self.put("cloud.conf", "VORWATCH_CLOUD_MAVEN_CENTRAL=on\n")
        self.assertEqual(self.scan(path)[0], {("a", "2.0")})
        with open(os.path.join(self.tmp, "ledger.jsonl"), encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        self.assertEqual([(r["service"], r["sent"]) for r in rows], [("maven-central", "POM file of x:bom:4")])
        self.assertEqual(self.scan(path)[0], {("a", "2.0")})
        self.assertEqual(len(asked), 1)                  # kept on disk
        self.put("cloud.conf", "VORWATCH_CLOUD_MAVEN_CENTRAL=on\nVORWATCH_OFFLINE=true\n")
        self.assertEqual(self.scan(path)[0], set())      # offline: neither a request nor the fetched copy
        self.assertEqual(len(asked), 1)

    def test_not_found_and_snapshots(self):
        asked = self.serve({})
        self.put("cloud.conf", "VORWATCH_CLOUD_MAVEN_CENTRAL=on\n")
        path = self.put("p/pom.xml", pom("app", deps=[dep("g", "a")], managed=[
            dep("x", "gone", "1", "import"), dep("x", "dev", "1-SNAPSHOT", "import")]))
        found, out = self.scan(path)
        self.assertEqual(found, set())
        self.assertEqual(asked, ["/m2/x/gone/1/gone-1.pom"])
        self.assertNotIn("ERR\t", out)


if __name__ == "__main__":
    unittest.main()
