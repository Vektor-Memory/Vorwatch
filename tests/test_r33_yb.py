#!/usr/bin/env python3
"""round 33, part yb: account-SQL and password-argument masking (vorwatch-cloud CMD_SECRETS, TOOL_ARGS) left values in
clear: a quoted value cut off before its closing quote (notify-chat masks only the first 4000 characters), Oracle's
unquoted IDENTIFIED BY, IDENTIFIED WITH 'plugin' BY, PostgreSQL's $$..$$, E'..' and U&'..', a backslash-escaped quote,
a shell's '\\'' inside mysql -e '...', lftp -u user,password, curl -u $'user:password', a flag on a continued line,
and sshpass/redis-cli quoted values with a space. Made-up text only: nothing is run or sent."""
import os
import sys
import time
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
C = SourceFileLoader("vwc_r33yb", os.path.join(BIN, "vorwatch-cloud")).load_module()
NC = SourceFileLoader("vnc_r33yb", os.path.join(BIN, "vorwatch-notify-chat")).load_module()


class Masking(unittest.TestCase):
    def check(self, line, secret="Zq9"):
        for f in (C.redact_secrets, C.redact, C.redact_more):
            self.assertNotIn(secret, f(line), (f.__name__, line, f(line)))

    def test_cut_values(self):
        for line in ("CREATE USER a IDENTIFIED BY 'FakZq9", "SELECT PASSWORD('FakZq9", "ALTER USER b PASSWORD 'FakZq9",
                     "CREATE USER a IDENTIFIED BY 'FakZq9\nnext line"):
            self.check(line)

    def test_cut_by_notify_chat(self):
        for stmt in ("CREATE USER bob IDENTIFIED BY 'Fak1Zq9 Fake2PWxx'", "SELECT PASSWORD('Fak1Zq9 Fake2PWxx')"):
            pre = "q" * 3000 + " "
            pad = 4000 - len(pre) - stmt.index("Fake2") - 3
            self.assertNotIn("Zq9", NC.clean(pre + "y" * (pad - 1) + " " + stmt))

    def test_sql_shapes(self):
        for line in ("CREATE USER bob IDENTIFIED BY FakZq9;", "ALTER USER bob IDENTIFIED BY FakZq9 ACCOUNT UNLOCK;",
                     "GRANT CONNECT TO bob IDENTIFIED BY FakZq9;",
                     "CREATE USER bob IDENTIFIED WITH 'mysql_native_password' BY 'FakZq9';",
                     "CREATE USER bob IDENTIFIED WITH \"caching_sha2_password\" BY 'FakZq9';",
                     "psql -c 'ALTER ROLE r PASSWORD $$FakZq9$$'", "ALTER ROLE r WITH PASSWORD $pw$FakZq9$pw$;",
                     "ALTER ROLE r WITH PASSWORD E'FakZq9';", "ALTER USER bob PASSWORD U&'FakZq9';",
                     "CREATE USER bob IDENTIFIED BY 'Fake\\'Zq9';",
                     "mysql -e 'CREATE USER a IDENTIFIED BY '\\''FakZq9'\\'''",
                     "mysql -e \"CREATE USER a IDENTIFIED BY \\\"FakZq9\\\"\""):
            self.check(line)

    def test_tools(self):
        for line in ("lftp -u bob,FakZq9 sftp://h", "lftp -u 'bob,FakZq9' h", "lftp -e 'open -u bob,FakZq9 h; ls'",
                     "curl -u $'bob:FakZq9' http://h/", "curl --proxy-user $'bob:FakZq9' h", "curl -E $'c.pem:FakZq9' h",
                     "curl \\\n  -U bob:FakZq9 h", "mysql \\\n  -uroot -pFakZq9 db", "mosquitto_pub -h h \\\n -P FakZq9 -t t",
                     "sshpass -p 'Fake Zq9' ssh h", "redis-cli -a 'Fake Zq9' ping", "redis-cli -a \"Fake Zq9\" ping"):
            self.check(line)

    def test_kept(self):
        for line in ("the host identified by its name", "Grant access when the user is identified by their badge",
                     "grant x to y identified by values 'h'", "lftp -u bob h", "user = check_password('abc')"):
            self.assertEqual(C.redact_secrets(line), line)

    def test_time(self):
        for text in ("grant x to y " * 4000, "alter role a password $a$ " * 2000, "curl" + " \\\n" * 17000,
                     "password(e'" * 5000, "identified by '\\'" * 3000, "lftp" + " -u a," * 8000):
            t = time.time()
            C.redact_secrets(text)
            self.assertLess(time.time() - t, 5, text[:30])


if __name__ == "__main__":
    unittest.main()
