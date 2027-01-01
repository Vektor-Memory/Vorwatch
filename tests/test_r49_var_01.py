"""var-01: variants of the r48 faults. The trusted ranges, CrowdSec list and KEV list took an error page or a part of a
download for the whole; run_all.sh had a ";" inside its list of tests, so it did not parse and ran none."""
import os
import shutil
import subprocess
import tempfile
import unittest

from r48_st_shell import BASH, run

RUN_ALL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_all.sh")
# curl as it answers: -f turns an error status into exit 22 with nothing written
CURL = ('curl() { local o= f= a=; while [ $# -gt 0 ]; do case "$1" in -o) o=$2; shift;; -f*) f=1;; */blocklists/two/*) '
        'a=two;; esac; shift; done; if [ "$a" = two ]; then echo 10.0.0.2 > "$o"; printf 200; return 18; fi; '
        'if [ -n "$o" ]; then echo 10.0.0.1 > "$o"; printf 200; else echo \'{"vulnerabilities":[{"cveID":"CVE-2000-1"}]}\'; fi; }; ')
ERROR_PAGE = ('curl() { local o= f=; while [ $# -gt 0 ]; do case "$1" in -o) o=$2; shift;; -f*) f=1;; esac; shift; done; '
              '[ -z "$f" ] || return 22; echo "<html>502</html>" > "$o"; }; ')
GATE = "_gate() { :; }; "


@unittest.skipUnless(BASH, "needs a POSIX shell")
class Downloads(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def put(self, name, text):
        with open(os.path.join(self.d, name), "w", newline="\n") as f:
            f.write(text)

    def read(self, name):
        with open(os.path.join(self.d, name)) as f:
            return f.read()

    def test_run_all_parses(self):
        r = subprocess.run([BASH, "-n", RUN_ALL.replace("\\", "/")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[:300])

    def test_error_page_keeps_the_trusted_ranges(self):
        self.put("t.fetched", "192.0.2.0/24\n")
        r = run(self.d, GATE + ERROR_PAGE + "TRUSTED_CIDRS=./t; TRUSTED_CIDRS_URL=x; TRUSTED_CIDRS_AGE_MAX=-1; refresh_trusted_cidrs")
        self.assertEqual(self.read("t.fetched"), "192.0.2.0/24\n", r.stderr)

    def crowdsec(self, ids):
        return run(self.d, GATE + CURL + "CROWDSEC_API_KEY=k; CROWDSEC_BLOCKLIST_ID=%s; CROWDSEC_BLOCKLIST=./c; "
                   "CROWDSEC_BLOCKLIST_AGE_MAX=-1; refresh_crowdsec_blocklist" % ids)

    def test_cut_crowdsec_download_keeps_the_old_list(self):
        self.put("c", "192.0.2.9\n")
        r = self.crowdsec("one,two")
        self.assertEqual(self.read("c"), "192.0.2.9\n", r.stderr)
        self.crowdsec("one")
        self.assertEqual(self.read("c"), "10.0.0.1\n")

    def test_failed_kev_write_keeps_the_old_list(self):
        self.put("k", "# cached at 1\nCVE-1999-1\n")
        os.makedirs(os.path.join(self.d, "k.new", "k"))     # the write and the rename both fail
        r = run(self.d, GATE + CURL + "KEV_CACHE=./k; KEV_SCAN=true; KEV_URL=x; fetch_kev")
        self.assertEqual(self.read("k"), "# cached at 1\nCVE-1999-1\n", r.stderr)


if __name__ == "__main__":
    unittest.main()
