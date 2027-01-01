"""r49: more checks that failed or never ran and showed as clean (report counts, "Not Checked", system advisories,
world-writable walk, Docker, fleet page and fleet export), and the new state files are removed by a purge."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest

from r48_st_shell import BASH, run

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def put(folder, name, text):
    with open(os.path.join(folder, name), "w", newline="\n") as f:
        f.write(text)


class Folder(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def has(self, name):
        return os.path.exists(os.path.join(self.d, name))

    def sh(self, code):
        return run(self.d, code).stdout


@unittest.skipUnless(BASH, "needs a POSIX shell")
class Shell(Folder):
    def test_never_run_is_said(self):
        out = self.sh("_gaps")
        for words in ("no 'vorwatch check' has finished", "no baseline", "blocklist was never downloaded"):
            self.assertIn(words, out)

    def test_report_counts_are_not_zero(self):
        out = self.sh("DNS_LOG=; cmd_report")
        for label in ("Critical file changed:", "New listening ports:", "Blocklisted outbound:",
                      "Blocklisted SSH source:", "First-seen DNS queries:"):
            self.assertIn("not checked", [l for l in out.splitlines() if label in l][0], label)
        self.assertNotIn("\n  none\n", out)

    def test_failed_edge_query_stays_said(self):
        put(self.d, "cf-edge-error", "not checked\n")
        self.assertIn("Cloudflare edge probes", self.sh("VORWATCH_CF_API_TOKEN=x; _gaps"))
        self.assertNotIn("Cloudflare edge probes", self.sh("VORWATCH_CF_API_TOKEN=; _gaps"))

    def test_failed_system_advisories_are_incomplete(self):
        put(self.d, "system-advisories.txt", "ERR\tfailed\n")
        put(self.d, "system-advisories-error-state.txt", "failed\n")
        self.assertIn("incomplete", self.sh("_dpkg_scanned() { return 1; }; report_open_text | grep 'System adv'"))
        put(self.d, "system-advisories-error-state.txt", "\n")     # what a good scan leaves
        self.assertNotIn("incomplete", self.sh("_dpkg_scanned() { return 1; }; report_open_text | grep 'System adv'"))

    def test_walk_that_timed_out_keeps_the_record(self):
        put(self.d, "perms-state.txt", "/srv/open\n")
        self.sh("sudo() { return 124; }; check_perms")
        with open(os.path.join(self.d, "perms-state.txt")) as f:
            self.assertEqual(f.read(), "/srv/open\n")
        self.assertIn("did not finish within", self.sh("_gaps"))

    def test_docker_that_does_not_answer_keeps_the_record(self):
        put(self.d, "docker-state.txt", "Docker container a runs privileged\n")
        self.sh("docker() { return 1; }; check_docker")
        with open(os.path.join(self.d, "docker-state.txt")) as f:
            self.assertIn("privileged", f.read())

    def test_purge_removes_the_new_files(self):
        for n in ("cf-edge-error", "perms-error", "pkgverify-error"):
            put(self.d, n, "x\n")
        os.mkdir(os.path.join(self.d, "data"))
        for n in ("cf-edge-error", "perms-error", "pkgverify-error"):
            os.replace(os.path.join(self.d, n), os.path.join(self.d, "data", n))
        self.sh("_purge_data ./data")
        self.assertFalse(self.has("data"))


class Fleet(Folder):
    def test_export_carries_gaps(self):
        put(self.d, "libs-findings.txt", "")
        put(self.d, "libs-gaps.txt", "not checked: /srv/a/package.json has no lock file\n")
        put(self.d, "extra-findings.txt", "")
        put(self.d, "extra-stats.txt", "config\terror\tcould not read /etc/x\nsite\toff\tnot set\n")
        os.environ["VORWATCH_DIR"] = self.d
        self.addCleanup(os.environ.pop, "VORWATCH_DIR", None)
        os.environ.pop("VORWATCH_FLEET_KEY_FILE", None)
        out = os.path.join(self.d, "web1.json")
        load("vorwatch-fleetview").export(out, "web1")
        with open(out, encoding="utf-8") as f:
            sources = json.load(f)["body"]["sources"]
        self.assertIn("no lock file", " ".join(sources["libs-findings.txt"]["lines"]))
        said = " ".join(sources["extra-findings.txt"]["lines"])
        self.assertIn("could not read /etc/x", said)
        self.assertNotIn("not set", said)

    def test_fleet_page_counts_checks_not_run(self):
        with open(os.path.join(BIN, "vorwatch-web"), encoding="utf-8") as f:
            self.assertIn('s["checks not run"] = len(data["not_checked"])', f.read())


if __name__ == "__main__":
    unittest.main()
