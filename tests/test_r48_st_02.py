"""st-02: an error page (429, 404), a cut download or a left-over part replaced the IP blocklist with a file that
matches nothing, for a day and in silence. Only a fetched list with addresses in it replaces the old one."""
import os
import shutil
import tempfile
import unittest

from r48_st_shell import BASH, run

OLD = "192.0.2.0/24\n"


@unittest.skipUnless(BASH, "needs a POSIX shell")
class Blocklist(unittest.TestCase):
    def refresh(self, curl):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "blocklist-cache.txt"), "w", newline="\n") as f:
            f.write(OLD)
        run(d, 'BLOCKLIST_AGE_MAX=-1; _gate() { :; }; curl() { local o="${@: -1}"; %s; }; refresh_blocklist' % curl)
        with open(os.path.join(d, "blocklist-cache.txt")) as f:
            return f.read()

    def test_bad_downloads_keep_the_old_list(self):
        self.assertEqual(self.refresh('echo "429: Too Many Requests" > "$o"'), OLD)
        self.assertEqual(self.refresh('echo "198.51.100.1" > "$o"; return 28'), OLD)

    def test_a_good_download_replaces_it(self):
        self.assertEqual(self.refresh('printf "# x\\n198.51.100.0/24\\n" > "$o"'), "198.51.100.0/24\n")


if __name__ == "__main__":
    unittest.main()
