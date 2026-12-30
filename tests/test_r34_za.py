"""vorwatch-phpflow: request input reached through a wrapper (the raw body, parse_str, a request object's getter),
a call through a variable, a closure handed to array_map or array_walk, an SQL escape that is safe only between quotes,
and a cleaner around a call of the program's own. Each shape has its fixed twin, which stays clean in the default tier.
Synthetic cases written for this change. python tests/test_r34_za.py"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
_l = importlib.machinery.SourceFileLoader("vwphp_r34za", os.path.join(BIN, "vorwatch-phpflow"))
php = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwphp_r34za", _l))
_l.exec_module(php)
H = "<?php\n"


def scan(files):
    with tempfile.TemporaryDirectory() as root:
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        flow = php.Flow(php.Project(root))
        out = set()
        for rel in sorted(files):
            out |= {r for r, *_ in flow.scan_file(os.path.join(root, rel), files[rel])}
        return out


# name: (rule, vulnerable files, fixed files)
PAIRS = {
    "raw body as JSON": ("xss",
        {"a.php": H + "$data = json_decode(file_get_contents('php://input'), true);\necho '<h1>' . $data['title'] . '</h1>';\n"},
        {"a.php": H + "$data = json_decode(file_get_contents('php://input'), true);\necho '<h1>' . htmlspecialchars($data['title']) . '</h1>';\n"}),
    "raw body through a helper": ("ssrf",
        {"a.php": H + "function body() { return json_decode(file_get_contents('php://input'), true); }\n$in = body();\n$ch = curl_init($in['url']);\ncurl_exec($ch);\n"},
        {"a.php": H + "function body() { return json_decode(file_get_contents('php://input'), true); }\n$in = body();\n$ch = curl_init('https://api.example.com/items/' . intval($in['id']));\ncurl_exec($ch);\n"}),
    "parse_str of the query": ("xss",
        {"a.php": H + "parse_str($_SERVER['QUERY_STRING'], $q);\necho '<p>' . $q['msg'] . '</p>';\n"},
        {"a.php": H + "parse_str($_SERVER['QUERY_STRING'], $q);\necho '<p>' . htmlspecialchars($q['msg']) . '</p>';\n"}),
    "mb_parse_str in a function": ("file",
        {"a.php": H + "function load($raw) { mb_parse_str($raw, $o); return file_get_contents('/srv/' . $o['f']); }\necho htmlspecialchars(load($_SERVER['QUERY_STRING']));\n"},
        {"a.php": H + "function load($raw) { mb_parse_str($raw, $o); return file_get_contents('/srv/' . basename($o['f'])); }\necho htmlspecialchars(load($_SERVER['QUERY_STRING']));\n"}),
    "PSR-7 query params": ("file",
        {"a.php": H + "function handle($request) {\n  $params = $request->getQueryParams();\n  return file_get_contents('/srv/files/' . $params['f']);\n}\n"},
        {"a.php": H + "function handle($request) {\n  $params = $request->getQueryParams();\n  return file_get_contents('/srv/files/' . basename($params['f']));\n}\n"}),
    "request getter behind a private method": ("redirect",
        {"a.php": H + "class Ctl {\n  private function next() { return $this->request->getQuery('next'); }\n  public function done() { header('Location: ' . $this->next()); }\n}\n"},
        {"a.php": H + "class Ctl {\n  private function next() { return $this->request->getQuery('next'); }\n  public function done() { $n = $this->next(); header('Location: ' . (in_array($n, ['/a', '/b'], true) ? $n : '/')); }\n}\n"}),
    "call through a variable": ("code",
        {"a.php": H + "$fn = $_GET['action'];\n$fn($_GET['arg']);\n"},
        {"a.php": H + "$fn = $_GET['action'];\n$map = ['list' => 'do_list', 'show' => 'do_show'];\nif (isset($map[$fn])) { $map[$fn]($_GET['arg']); }\n"}),
    "array_map closure": ("sql",
        {"a.php": H + "$ids = $_POST['ids'];\narray_map(function ($id) use ($db) { $db->query('DELETE FROM t WHERE id = ' . $id); }, $ids);\n"},
        {"a.php": H + "$ids = $_POST['ids'];\narray_map(function ($id) use ($db) { $db->query('DELETE FROM t WHERE id = ' . (int) $id); }, $ids);\n"}),
    "array_walk closure over lines": ("command",
        {"a.php": H + "$hosts = explode(',', $_POST['hosts']);\narray_walk($hosts, function ($h) {\n    system('nslookup ' . $h);\n});\n"},
        {"a.php": H + "$hosts = explode(',', $_POST['hosts']);\narray_walk($hosts, function ($h) {\n    system('nslookup ' . escapeshellarg($h));\n});\n"}),
    "escaped value outside quotes": ("sql",
        {"a.php": H + "$id = mysqli_real_escape_string($conn, $_GET['id']);\n$r = mysqli_query($conn, 'SELECT * FROM posts WHERE id = ' . $id);\n"},
        {"a.php": H + "$id = mysqli_real_escape_string($conn, $_GET['id']);\n$r = mysqli_query($conn, \"SELECT * FROM posts WHERE id = '\" . $id . \"'\");\n"}),
    "real_escape_string interpolated bare": ("sql",
        {"a.php": H + "$id = $mysqli->real_escape_string($_GET['id']);\n$mysqli->query(\"DELETE FROM items WHERE id = $id\");\n"},
        {"a.php": H + "$id = $mysqli->real_escape_string($_GET['id']);\n$mysqli->query(\"DELETE FROM items WHERE id = '$id'\");\n"}),
    "addslashes in ORDER BY": ("sql",
        {"a.php": H + "$o = addslashes($_GET['sort']);\n$pdo->query('SELECT * FROM t ORDER BY ' . $o);\n"},
        {"a.php": H + "$o = addslashes($_GET['sort']);\n$pdo->query(\"SELECT * FROM t WHERE name = '\" . $o . \"'\");\n"}),
    "escaped value built into a later query": ("sql",
        {"a.php": H + "$c = addslashes($_GET['c']);\n$where = ' WHERE cat = ' . $c;\n$pdo->query('SELECT * FROM t' . $where);\n"},
        {"a.php": H + "$c = addslashes($_GET['c']);\n$where = \" WHERE cat = '\" . $c . \"'\";\n$pdo->query('SELECT * FROM t' . $where);\n"}),
}


class R34Za(unittest.TestCase):
    def test_pairs(self):
        for name, (rule, bad, good) in PAIRS.items():
            with self.subTest(name):
                self.assertIn(rule, scan(bad), "missed")
                self.assertNotIn(rule, scan(good), "fixed twin flagged in the default tier")

    def test_cleaner_around_own_function(self):
        text = H + "function f() { return shell_exec('ls ' . escapeshellarg($_GET['a'])); }\necho htmlspecialchars(f());\n"
        self.assertNotIn("xss", {r for r, _ in php.scan_text(text)})
        self.assertIn("xss", {r for r, _ in php.scan_text(text.replace("htmlspecialchars(f())", "f()"))})

    def test_closure_not_a_callable_name(self):
        """the closure written in array_map's first place is not a function name a visitor picked"""
        text = H + "$ids = $_POST['ids'];\narray_map(function ($id) { return (int) $id; }, $ids);\n"
        self.assertNotIn("code", {r for r, _ in php.scan_text(text)})

    def test_sql_pieces(self):
        self.assertEqual(php._sql_pieces("\"SELECT a WHERE id = $id\""), [("$id", False)])
        self.assertEqual(php._sql_pieces("\"x = '$id'\""), [("$id", True)])
        self.assertEqual(php._sql_pieces("'a = ' . f($x) . ' and \\'' . $y . \"'\""), [("f($x)", False), ("$y", True)])
        self.assertIsNone(php._sql_pieces("$a . $b"))
        self.assertIsNone(php._sql_pieces("'unclosed"))

    def test_long_line_stays_quick(self):
        import time
        text = H + "$x = addslashes($_GET['a']);\n$q = " + " . ".join(["'k = \\'' . $x . '\\''"] * 300) + ";\n$db->query($q);\n"
        start = time.time()
        php.scan_text(text)
        self.assertLess(time.time() - start, 20)


if __name__ == "__main__":
    unittest.main()
