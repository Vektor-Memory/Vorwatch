#!/usr/bin/env python3
"""PHP allows a space before the "(" of a call: json_encode ($x). Every such call is read like the usual spelling,
the safe ones and the risky ones alike. The first cases have the shape of a JSON API: a controller keeps its reply in
$response['body'] and prints it at the end."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("phpflow", os.path.join(BIN, "vorwatch-phpflow"))
php = importlib.util.module_from_spec(importlib.util.spec_from_loader("phpflow", _l))
_l.exec_module(php)
failed = []


def rules(text):
    return {r for r, _ in php.scan_text(text)}


def case(name, text, rule, wanted):
    got = rules(text)
    ok = (rule in got) == wanted
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % sorted(got)))
    if not ok:
        failed.append(name)


API = """<?php
class ItemController {
    private function add() {
        $input = (array) json_decode(file_get_contents('php://input'), TRUE);
        $input['name'] = $_POST['name'];
        $response['status'] = 'HTTP/1.1 201 Created';
        $response['body'] = %s;
        return $response;
    }
    public function run() {
        $response = $this->add();
        header($response['status']);
        if ($response['body']) {
            echo $response['body'];
        }
    }
}
"""
for spelling in ("json_encode($input)", "json_encode ($input)", "json_encode\t($input)", 'json_encode (array ("name" => $input[\'name\']))'):
    case("JSON reply, safe: " + spelling.replace("\t", "<tab>"), API % spelling, "xss", False)
for spelling in ("$input['name']", "trim ($input['name'])", "'json_encode (' . $input['name'] . ')'", "json_encode ($a) . $input['name']"):
    case("reply printed as it came: " + spelling, API % spelling, "xss", True)

# other calls, with the space in the safe half and in the risky half
for name, safe, risky, rule in (
        ("page", "echo htmlspecialchars ($_GET['n']);", "echo ucfirst ($_GET['n']);", "xss"),
        ("command", "system ('ping ' . escapeshellarg ($_GET['h']));", "system ('ping ' . trim ($_GET['h']));", "command"),
        ("number", "mysqli_query ($c, 'select * from t where id = ' . intval ($_GET['id']));",
         "mysqli_query ($c, 'select * from t where id = ' . trim ($_GET['id']));", "sql"),
        ("check", "$p = $_GET['p'];\nif (!in_array ($p, ['a', 'b'])) {\n    exit;\n}\ninclude $p . '.php';",
         "$p = $_GET['p'];\nif (in_array ($p, ['a', 'b'])) {\n    exit;\n}\ninclude $p . '.php';", "include"),
        ("asked with a space", "echo intval (filter_input (INPUT_GET, 'n'));", "echo filter_input (INPUT_GET, 'n');", "xss"),
        ("words that are not calls", "if ($a) {\n    echo ('hello');\n}", "if ($a) {\n    echo ($_GET['n']);\n}", "xss")):
    case(name + ", safe", "<?php\n" + safe + "\n", rule, False)
    case(name + ", risky", "<?php\n" + risky + "\n", rule, True)

# line numbers stay
got = php.scan_text("<?php\n$a = trim (\n  $_GET['n']\n);\necho   ($a);\n")
case("line kept", "<?php\n$a = trim (\n  $_GET['n']\n);\necho   ($a);\n", "xss", True)
if ("xss", 5) not in got:
    failed.append("line")
    print("FAIL  line: %s" % got)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
