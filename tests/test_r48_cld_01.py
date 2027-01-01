"""cld-01: the Cloudflare edge-probe query took a refused or failed answer (bad token, wrong zone, no network) as
"no probes": no alert and no log line, for as long as it lasted. It now says once that it was not checked."""
import os
import shutil
import subprocess
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin").replace(os.sep, "/")
# curl is a stand-in: nothing is contacted
LOAD = ('eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="%s"; curl() { cat >/dev/null; printf "%%s" "$ANSWER"; }; '
        'check_cloudflare_edge_probes; printf "%%s" "$RUN_ALERTS"') % BIN
GOOD = '{"data":{"viewer":{"zones":[{"httpRequestsAdaptiveGroups":[]}]}},"errors":null}'
SAID = "edge probes were not checked"


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class RefusedIsNotClean(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_check(self, answer):
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        d = self.d.replace(os.sep, "/")
        env.update(HOME=d, VORWATCH_DIR=d, VORWATCH_CONFIG=d + "/none.conf", VORWATCH_CLOUD_CONF=d + "/cloud.conf",
                   VORWATCH_CF_API_TOKEN="stand-in-token", VORWATCH_CF_ZONE_ID="standinzone", ANSWER=answer)
        r = subprocess.run(["bash", "-c", LOAD, BIN + "/vorwatch"], env=env, capture_output=True, text=True, timeout=120)
        return r.stdout

    def test_refused_failed_and_unknown_zone_are_said(self):
        for answer in ('{"data":null,"errors":[{"message":"not authorized"}]}', "", "<html>502</html>",
                       '{"data":{"viewer":{"zones":[]}},"errors":null}'):
            flag = os.path.join(self.d, "cf-edge-error")
            if os.path.exists(flag):
                os.remove(flag)
            self.assertIn(SAID, self.run_check(answer), answer)

    def test_said_once_until_it_works_again(self):
        self.assertIn(SAID, self.run_check(""))
        self.assertNotIn(SAID, self.run_check(""))
        self.assertNotIn(SAID, self.run_check(GOOD))
        self.assertIn(SAID, self.run_check(""))


if __name__ == "__main__":
    unittest.main()
