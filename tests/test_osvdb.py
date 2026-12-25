"""offline OSV database: invented advisories only, no network"""
import contextlib, importlib.machinery, importlib.util, io, json, os, sys, tempfile, time, unittest, zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


db, lib = load("vorwatch-osvdb"), load("vorwatch-libscan")
NOW = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def record(vid, eco, name, events=None, modified=NOW, **more):
    a = {"package": {"ecosystem": eco, "name": name}}
    if events:
        a["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    return dict(id=vid, modified=modified, affected=[a], **more)


class Offline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "db")
        self.old_env = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self.old_env)))

    def zip(self, records):
        path = os.path.join(self.tmp.name, "a.zip")
        with zipfile.ZipFile(path, "w") as z:
            for i, r in enumerate(records):
                z.writestr("../../evil%d.json" % i, json.dumps(r))
        return path

    def sync(self, records, eco="npm"):
        return db.sync(self.dir, eco, self.zip(records))

    def scan(self, *purls):
        sbom = os.path.join(self.tmp.name, "s.json")
        with open(sbom, "w") as f:
            json.dump({"bomFormat": "CycloneDX", "components": [{"purl": p} for p in purls]}, f)
        os.environ["VORWATCH_OSV_DB"] = self.dir
        out, argv = io.StringIO(), sys.argv
        real = lib.urllib.request.urlopen

        def no_network(*a, **k):
            raise AssertionError("network used")
        lib.urllib.request.urlopen, sys.argv = no_network, ["x", "--sbom", sbom]
        try:
            with contextlib.redirect_stdout(out):
                lib.main()
        finally:
            lib.urllib.request.urlopen, sys.argv = real, argv
        return out.getvalue()

    def test_finds_and_clears(self):
        self.sync([record("T-1", "npm", "leftpadx", [{"introduced": "0"}, {"fixed": "2.0.0"}])])
        out = self.scan("pkg:npm/leftpadx@2.0.0-rc.1")
        self.assertIn("FIND\tnpm\tleftpadx\t2.0.0-rc.1\tT-1", out)
        out = self.scan("pkg:npm/leftpadx@2.0.0")
        self.assertNotIn("FIND", out)
        self.assertNotIn("ERR", out)
        self.assertIn("OK\tcomplete", out)
        self.assertFalse([n for n in os.listdir(self.tmp.name) if n.startswith("evil")])

    def test_missing_is_not_clean(self):
        out = self.scan("pkg:npm/a@1.0.0")
        self.assertIn("NOT checked: offline database not synced", out)
        self.assertNotIn("OK\t", out)
        self.sync([record("T-1", "npm", "b", [{"introduced": "0"}])])
        out = self.scan("pkg:npm/a@1.0.0", "pkg:gem/a@1.0.0")
        self.assertIn("1 RubyGems package(s) NOT checked", out)

    def test_stale_is_said(self):
        self.sync([record("T-1", "npm", "a", [{"introduced": "0"}], modified="2020-01-01T00:00:00Z")])
        out = self.scan("pkg:npm/a@1.0.0")
        self.assertIn("days old", out)
        self.assertIn("FIND", out)

    def test_damaged_is_not_used(self):
        self.sync([record("T-1", "npm", "a", [{"introduced": "0"}])])
        with open(os.path.join(self.dir, "npm.sqlite"), "ab") as f:
            f.write(b"x")
        out = self.scan("pkg:npm/a@1.0.0")
        self.assertIn("checksum does not match", out)
        self.assertNotIn("OK\t", out)

    def test_bad_input_keeps_old_data(self):
        good = [record("T-1", "npm", "a", [{"introduced": "0"}])]
        self.sync(good)
        for bad in ([{"affected": []}], [], good + good):
            self.assertRaises(Exception, self.sync, bad)
        self.assertRaises(db.Unusable, db.sync, self.dir, "npm", self.zip(good), "0" * 64)
        self.assertRaises(db.Unusable, db.sync, self.dir, "../x", self.zip(good))
        self.assertIn("FIND", self.scan("pkg:npm/a@1.0.0"))

    def test_unreadable_version_is_said(self):
        self.sync([record("T-1", "npm", "a", [{"introduced": "1.0.0"}])])
        out = self.scan("pkg:npm/a@banana")
        self.assertIn("version could not be compared", out)

    def test_pypi_order_names_withdrawn(self):
        self.sync([record("T-1", "PyPI", "Big_Thing", [{"introduced": "1.0"}, {"last_affected": "1.4"}]),
                   record("T-2", "PyPI", "Big_Thing", [{"introduced": "0"}], withdrawn=NOW)], "PyPI")
        for v, hit in (("1.0rc1", False), ("1.0", True), ("1.4.0", True), ("1.4.post1", False)):
            out = self.scan("pkg:pypi/big-thing@" + v)
            self.assertEqual("T-1" in out, hit, v)
            self.assertNotIn("T-2", out)


if __name__ == "__main__":
    unittest.main()
