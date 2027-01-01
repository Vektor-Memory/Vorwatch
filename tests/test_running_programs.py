#!/usr/bin/env python3
"""Programs another account runs: which of them leave open whether a folder is in use, and what that does to the ranking."""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(HERE, "..", "bin", name))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


ctx = load("vorwatch-context")
GAP = "some running programs could not be inspected (run as root)"
DOCKER = "0::/system.slice/docker-" + "ab12" * 16 + ".scope\n"


class Uninspected(unittest.TestCase):
    def live(self, argv, cgroup="0::/system.slice/x.service\n", listed=False):
        with tempfile.TemporaryDirectory() as d:
            proc = os.path.join(d, "proc", "7")
            os.makedirs(proc)
            os.makedirs(os.path.join(d, "srv", "app"))
            open(os.path.join(d, "srv", "app", "run.py"), "w").close()
            for name, text in (("cmdline", "\0".join(argv) + "\0"), ("cgroup", cgroup)):
                with open(os.path.join(proc, name), "w", encoding="utf-8") as f:
                    f.write(text)

            def containers(self):
                self.listed = listed
            with mock.patch.object(ctx, "link", side_effect=PermissionError), mock.patch.object(ctx.Live, "containers", containers):
                live = ctx.Live(d)
                return live.problems, live.level(os.path.join(d, "srv", "app"))[0]

    def test_a_script_named_in_full_is_known(self):
        self.assertEqual(self.live(["/usr/bin/python3", "/usr/bin/fail2ban-server", "-xf", "start"]), ([], "dormant"))
        self.assertEqual(self.live(["/usr/bin/python3", "/srv/app/run.py"]), ([], "local"))

    def test_what_loads_an_app_from_its_folder_stays_open(self):
        for argv in (["python3", "run.py"], ["python3", "-m", "http.server"], ["node"], ["python3", "/usr/bin/gunicorn", "app:app"],
                     ["python3", "/opt/v/serve", "shop:app"], ["node", "/usr/bin/npm", "start"], ["python3", "-c", "import x", "/a"]):
            self.assertEqual(self.live(argv), ([GAP], "unknown"), argv)

    def test_container_is_known_once_containers_are_listed(self):
        self.assertEqual(self.live(["node", "server.js"], DOCKER, True), ([], "dormant"))
        self.assertEqual(self.live(["node", "server.js"], DOCKER, False), ([GAP], "unknown"))

    def test_rank(self):
        self.assertEqual([ctx.rank(s, e) for s, e in (("HIGH", "dormant"), ("MEDIUM", "dormant"), ("MEDIUM", "unknown"), ("HIGH", "local"), ("MEDIUM", "public"))],
                         ["LOW", "LOW", "MEDIUM", "MEDIUM", "MEDIUM"])


class Tiers(unittest.TestCase):
    """what nobody can fetch, and what is published on purpose, is not listed as a thing to fix"""
    def tier(self, finding, state, publishes=False, level="unknown"):
        app = load("vorwatch-appscan")
        scan = app.Scan(20, 100)
        scan.finds = [finding]
        scan.places = {finding: (None, finding[2], None) if finding[0] == "files" else ("/srv/x", None, None)}
        web = mock.Mock(servers=[1])
        web.publishes.return_value = publishes
        web.urls.return_value = []
        live = mock.Mock()
        live.level.return_value = (level, "nothing runs or serves this folder")
        with mock.patch.object(app.context, "prove", return_value=(state, "blocked: x answers 404" if state == "blocked" else "PROVEN: x")):
            app.apply_context(scan, live, web, True, False)
        return app.tier_of(scan, scan.finds[0], {})

    def test_web_files(self):
        zipped = ("files", "LOW", "/srv/w/a-1.2.zip", "archive in a web folder")
        env = ("files", "HIGH", "/srv/w/.env", "environment file in a web folder")
        self.assertEqual(self.tier(zipped, "blocked"), "extra")
        self.assertEqual(self.tier(zipped, "served", True), "extra")
        self.assertEqual(self.tier(zipped, "served"), "default")
        self.assertEqual(self.tier(zipped, "untested"), "default")
        self.assertEqual(self.tier(env, "blocked"), "default")
        self.assertEqual(self.tier(env, "served"), "default")

    def test_backup_copies(self):
        for where, level, want in (("/home/a/backups/x/i.js:5", "unknown", "extra"), ("/home/a/my-backup-app/i.js:5", "unknown", "default"),
                                   ("/home/a/my-backup-app/i.js:5", "dormant", "extra"), ("/home/a/backups/x/i.js:5", "public", "default")):
            self.assertEqual(self.tier(("code", "HIGH", where, "x"), "untested", level=level), want, where)


class TreeKey(unittest.TestCase):
    """the key that says "nothing changed since the last scan" must not read gigabytes of backups"""
    def test_big_files_are_not_read(self):
        app = load("vorwatch-appscan")
        with tempfile.TemporaryDirectory() as d:
            big, small = os.path.join(d, "home.tar.gz"), os.path.join(d, "a.js")
            with open(big, "wb") as f:
                f.truncate(app.KEY_BIG + 1)
            with open(small, "w") as f:
                f.write("1")
            opened, real = [], open

            def watch(path, *a, **k):
                opened.append(path)
                return real(path, *a, **k)
            scan = app.Scan(20, 100)
            with mock.patch.object(app, "open", watch, create=True):
                first = app.tree_key(scan, [d])
            self.assertTrue(first)
            self.assertIn(small, opened)
            self.assertNotIn(big, opened)
            self.assertEqual(app.tree_key(scan, [d]), first)
            with open(big, "ab") as f:
                f.write(b"x")
            second = app.tree_key(scan, [d])
            self.assertNotEqual(second, first)
            with open(small, "w") as f:
                f.write("2")
            self.assertNotEqual(app.tree_key(scan, [d]), second)

    def test_gives_up_in_time(self):
        app = load("vorwatch-appscan")
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a"), "w").close()
            with mock.patch.object(app, "KEY_SECONDS", -1):
                self.assertIsNone(app.tree_key(app.Scan(20, 100), [d]))


if __name__ == "__main__":
    unittest.main()
