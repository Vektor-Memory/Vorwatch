"""a package's own copy of another one is fixed by updating the package that carries it; gaps are one line per cause"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def row(where, fixed="7.5.24"):
    return "FIND\tnpm\ttar\t7.5.22\tGHSA-aaaa-bbbb-cccc\tHIGH\t%s\t%s\tCVE-2026-1" % (fixed, where)


class Carried(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def put(self, path, name, version):
        os.makedirs(os.path.join(self.dir, path))
        with open(os.path.join(self.dir, path, "package.json"), "w") as f:
            json.dump({"name": name, "version": version}, f)

    def test_the_carrier_is_named(self):
        ls = load("vorwatch-libscan")
        self.dir = os.path.join(self.dir, "node_modules")
        self.put("npm", "npm", "11.0.0")
        self.put("npm/node_modules/tar", "tar", "7.5.22")
        self.put("npm/node_modules/a/node_modules/ws", "ws", "8.0.0")
        self.put("@x/tool", "@x/tool", "1.0.0")
        self.put("@x/tool/node_modules/glob", "glob", "13.0.6")
        self.put("npm/dist/node_modules/abbrev", "abbrev", "1.0.0")
        self.put("ws", "ws", "8.0.0")                       # also installed on its own: that one is named
        ls.GLOBAL_NPM = [self.dir]
        got = {k[1]: v[len(self.dir):] for k, v in ls.npm_global().items()}
        self.assertEqual(got, {"npm": " (global)", "tar": "/npm (global)", "abbrev": "/npm (global)", "ws": " (global)", "@x/tool": " (global)", "glob": "/@x/tool (global)"})

    def test_advice_and_one_action(self):
        g, review = load("vorwatch-gcommon"), load("vorwatch-review")
        place = "/usr/lib/node_modules/npm (global)"
        finds, _, _ = g.parse_lines("\n".join([row(place), row(place).replace("tar", "glob"), row("/usr/lib/node_modules (global)")]))
        self.assertTrue(finds[0]["fix"].startswith("update npm, which carries this copy of tar (fixed in: 7.5.24)"))
        self.assertEqual(finds[2]["fix"], "upgrade tar (fixed in: 7.5.24)")
        said = review.top_actions(finds)
        self.assertEqual(len(said), 2)
        self.assertIn("Update npm, which carries its own copies of glob, tar: 2 advisories", said[0])

    def test_one_secret_seen_by_two_checks_is_one_action(self):
        review = load("vorwatch-review")
        f = {"path": "/a/eco.config.js", "line": 10, "sev": "MEDIUM", "fix": "move it"}
        both = [dict(f, check="pm2", what="a secret is written into the PM2 file"), dict(f, check="secrets", what="may contain a token")]
        self.assertEqual(len(review.top_actions(both)), 1)

    def test_command_and_kept_dates(self):
        h = load("vorwatch-cvehistory")
        place = "/usr/lib/node_modules/npm (global)"
        h.record(self.dir, "libs", [row("/usr/lib/node_modules (global)")], "2026-01-01")
        h.record(self.dir, "libs", [row(place)], "2026-02-01")
        got = h.load(self.dir)["entries"]
        self.assertEqual([(e["place"], e["first_seen"], e["status"]) for e in got], [(place, "2026-01-01", "open")])
        h.record(self.dir, "libs", [row("/usr/local/lib/node_modules/other (global)")], "2026-03-01")       # another root and carrier
        self.assertEqual([(e["first_seen"], e["status"]) for e in h.load(self.dir)["entries"]], [("2026-01-01", "open")])
        self.assertEqual(h.command_for(got[0]), "npm install -g npm@latest")
        self.assertEqual(h.fix_command("npm", "tar", "latest"), "")

    def test_the_oldest_date_is_kept(self):
        h = load("vorwatch-cvehistory")
        h.record(self.dir, "libs", [row("/usr/lib/node_modules/a (global)")], "2026-01-01")
        h.record(self.dir, "libs", [row("/usr/lib/node_modules/a (global)"), row("/usr/lib/node_modules/b (global)")], "2026-02-01")
        h.load(self.dir)
        h.record(self.dir, "libs", [row("/usr/lib/node_modules/c (global)")], "2026-03-01")
        self.assertEqual([e["first_seen"] for e in h.load(self.dir)["entries"] if e["status"] == "open"], ["2026-01-01"])

    def test_gaps_are_one_line_for_each_cause_and_name_every_place(self):
        got = load("vorwatch-gcommon").group_gaps([
            "secrets: /a/x.tgz is an archive over 20 MB, so it was not searched",
            "config: some folders under /srv/my app could not be read (first: /r)",
            "secrets: /b/y.zip is an archive over 20 MB, so it was not searched",
            "supply: some folders could not be read (first: /s)",
            "secrets: /c/z.zip could not be read as an archive (PermissionError)",
            "repo: some folders could not be read (first: /srv/lost+found)",
            "repo: some folders could not be read (first: /lost+found)",
            "chain: an input scan was incomplete: config: some folders could not be read (first: /mnt/my disk/lost+found)",
            "secrets: /srv/this is a test.zip could not be read as an archive (PermissionError)"])
        self.assertEqual(got, [
            "secrets: 2 files are archives over 20 MB, so they were not searched: /a/x.tgz, /b/y.zip",
            "config, supply: some folders could not be read (first: /r, /s)",
            "secrets: 2 files could not be read as archives (PermissionError): /c/z.zip, /srv/this is a test.zip"])

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and hasattr(os, "mkfifo"), "needs sockets and pipes in a folder")
    def test_what_holds_no_content_is_no_gap(self):
        c = load("vorwatch-appscan")
        sock, off, pipe = (os.path.join(self.dir, n) for n in ("s", "off.service", "p"))
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        s.bind(sock)
        os.symlink("/dev/null", off)
        os.mkfifo(pipe)
        run = c.Scan(20, 1000, self.dir)
        for p in (sock, off, pipe):
            self.assertIsNone(run.read(p, "x"))
        self.assertEqual(len(run.errors), 1)
        self.assertIn("/p is a pipe", str(run.errors[0]))


if __name__ == "__main__":
    unittest.main()
