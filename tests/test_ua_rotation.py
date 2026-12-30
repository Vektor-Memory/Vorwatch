"""the crawler-identity check finds an address that shows two crawler names"""
import os
import re
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class Rotation(unittest.TestCase):
    def test_two_names_one_address(self):
        with open(os.path.join(ROOT, "bin", "vorwatch"), encoding="utf-8") as f:
            src = f.read()
        fn = re.search(r"(?ms)^check_ua_rotation\(\) \{.*?^\}$", src).group(0)
        line = '%s - - [30/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0 (compatible; %s/1.0)"\n'
        log = "".join(line % p for p in (("10.0.0.1", "Googlebot"), ("10.0.0.1", "bingbot"),
                                          ("10.0.0.2", "Googlebot"), ("10.0.0.2", "Googlebot"), ("10.0.0.3", "curl")))
        script = fn + """
_tail_log() { cat; }
ip_in_trusted() { return 1; }
alert() { printf '%s\\n' "$1"; }
UA_ROTATION_SCAN=true NGINX_ACCESS_LOG_FOR_CHECK=/dev/null NGINX_WINDOW_LINES=10
KNOWN_BOT_UA_REGEX='Googlebot|bingbot'
check_ua_rotation
"""
        out = subprocess.run(["bash", "-c", script], input=log, capture_output=True, text=True, timeout=60).stdout
        self.assertIn("10.0.0.1", out)
        self.assertNotIn("10.0.0.2", out)


if __name__ == "__main__":
    unittest.main()
