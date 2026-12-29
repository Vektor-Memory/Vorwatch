#!/usr/bin/env python3
"""round 32, part b: SET PASSWORD FOR ... = '...' and PASSWORD('...') stayed in clear; password arguments of curl, wget,
mysql, mosquitto and sqlplus now come from one per-tool table (vorwatch-cloud TOOL_PASSWORDS).
Made-up text only: nothing is run or sent."""
import itertools
import os
import sys
import time
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
C = SourceFileLoader("vwc_r32b", os.path.join(BIN, "vorwatch-cloud")).load_module()
PW = "Fak3Zq9"


class Masking(unittest.TestCase):
    def check(self, line):
        for f in (C.redact_secrets, C.redact):
            self.assertNotIn("Zq9", f(line), (f.__name__, line, f(line)))

    def test_sql(self):
        for line in ("SET PASSWORD = '%s'", "SET PASSWORD FOR 'bob'@'localhost' = '%s'", "set password for u@h='%s';",
                     "SET PASSWORD = PASSWORD('%s')", "mysql -e \"SET PASSWORD FOR bob = PASSWORD('%s')\"",
                     "SELECT PASSWORD('%s')", "SELECT OLD_PASSWORD( \"%s\" )", "SET PASSWORD FOR u = 'a''b %s'",
                     "CREATE USER x IDENTIFIED BY 'a\"%s'"):
            self.check(line % PW)

    def test_curl_bundles(self):
        letters = "skSvLfO#"
        bundles = [""] + list(letters) + ["".join(p) for p in itertools.permutations(letters, 2)]
        for tool, bundle, flag, gap in itertools.product(("curl", "curl.exe", "/usr/bin/curl"), bundles, "uU", ("", " ")):
            self.check("%s -%s%s%sbob:%s http://h/" % (tool, bundle, flag, gap, PW))
        for bundle in bundles:
            self.check("curl -%sE client.pem:%s https://h/" % (bundle, PW))

    def test_mysql_bundles(self):
        letters = "BNEsrf"
        bundles = [""] + list(letters) + ["".join(p) for p in itertools.permutations(letters, 2)]
        tools = ("mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mysqlsh", "mycli")
        values = (PW, "'a %s'" % PW, '"a %s"' % PW, "a;%s" % PW, "a&%s" % PW, "Zq9")
        for tool, bundle, value in itertools.product(tools, bundles, values):
            self.check("%s -uroot -%sp%s db" % (tool, bundle, value))

    def test_mosquitto_and_sqlplus(self):
        for tool in ("mosquitto_pub", "mosquitto_sub", "mosquitto_rr", "mosquitto_ctrl"):
            for gap in ("", " "):
                self.check("%s -u a -P%s%s -t t" % (tool, gap, PW))
        for extra in ("", "-H sha512 ", "-I 100 "):
            self.check("mosquitto_passwd %s-b /etc/p sensor %s" % (extra, PW))
            self.check("mosquitto_passwd -b %s/etc/p sensor %s" % (extra, PW))
        for flags, value in itertools.product(("", "-s ", "-L -S "), (PW, '"a %s"' % PW, '\\"a %s\\"' % PW)):
            self.check("sqlplus %sscott/%s@db" % (flags, value))

    def test_more_shapes(self):
        for line in ("curl -u a:%s1 -U b:%s2 http://h", "curl -u \"bob:a %s\" http://h", "curl --user 'bob:a %s' http://h",
                     "curl 'http://h/?a=1;b=2' -u a:%s", "curl --oauth2-bearer %s http://h", "curl --cert=c.pem:%s https://h",
                     "mysqladmin -uroot password '%s'", "mariadb-admin password %s", "sh -c \"mysql -p%s db\""):
            self.check(line.replace("%s", PW))

    def test_not_over_masked(self):
        for line in ("docker run -u 1000:1000 img", "curl -o out.txt http://127.0.0.1/a:b", "curl -E client.pem https://h/a:b",
                     "curl -u bob http://h:8080/", "mysql -h db -P 3306 -u root -p shop", "docker run --name mysql -p3306:3306 img",
                     "mosquitto_pub -h h -p 1883 -t a -m b", "sqlplus / as sysdba", "sqlplus -s @/opt/x/run.sql",
                     "mysqladmin password change failed", "how to set password for a user", "curl -u 1000 x; docker run -u 1000:1000 i"):
            self.assertEqual(C.redact_secrets(line), line)

    def test_hostile_lines_are_linear(self):
        for unit in ("curl ", "curl -u ", "curl -u-u", "curl \"", "curl ' -u a:", "mysql -p;", "mysqladmin password ",
                     "mosquitto_passwd -b ", "sqlplus a/", "set password for ", "password(", "password('''", "identified by '\\"):
            line = (unit * (100000 // len(unit) + 1))[:100000]
            start = time.monotonic()
            C._tool_passwords(line)
            C.redact_secrets(line)
            self.assertLess(time.monotonic() - start, 10, unit)


if __name__ == "__main__":
    unittest.main()
