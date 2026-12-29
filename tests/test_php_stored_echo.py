"""PHP: a value read from the database and written to the page as it is (stored XSS, extra tier)."""
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def scan(body):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "c.php")
        with open(path, "w", encoding="utf-8") as f:
            f.write("<?php\n" + body + "\n")
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-phpflow"), path],
                             capture_output=True, text=True, timeout=60)
        return [line.split("\t")[1] for line in out.stdout.splitlines() if "\t" in line]


class PhpStoredEcho(unittest.TestCase):
    def test_vulnerable_record_field(self):
        self.assertEqual(scan('$r = User::find($id);\necho "<li>" . $r->name . "</li>";'), ["xss-maybe"])

    def test_vulnerable_rows_in_a_loop(self):
        self.assertEqual(scan('$rows = $db->query("select 1");\nforeach ($rows as $r) {\n  echo "<li>$r[title]</li>";\n}'), ["xss-maybe"])

    def test_vulnerable_template(self):
        self.assertEqual(scan('while ($r = mysql_fetch_assoc($q)) {\n?><td><?= $r["name"] ?></td><?php\n}'), ["xss-maybe"])

    def test_safe_escaped(self):
        self.assertEqual(scan('$r = User::find($id);\necho "<li>" . e($r->name) . "</li>";'), [])

    def test_safe_number_keys_and_casts(self):
        self.assertEqual(scan('$r = User::find($id);\necho $r->id, (int)$r->age, $r["user_id"];'), [])

    def test_safe_not_from_the_database(self):
        self.assertEqual(scan('$r = config("x");\necho "<li>" . $r["name"] . "</li>";'), [])

    def test_safe_reassigned(self):
        self.assertEqual(scan('$r = User::find($id);\n$r = defaults();\necho $r->name;'), [])

    def test_long_line_stays_quick(self):
        start = time.time()
        scan("$r = User::find(1); " + "print " * 20000 + "$x = " * 20000 + "1;")
        self.assertLess(time.time() - start, 30)


if __name__ == "__main__":
    unittest.main(verbosity=1)
