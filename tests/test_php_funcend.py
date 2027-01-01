import os
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

p = SourceFileLoader("phpflow_end", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-phpflow")).load_module()


def rules(code):
    return {r for r, _ in p.scan_text("<?php\n" + code)}


class AfterFunction(unittest.TestCase):
    def test_helper_returns_input(self):
        self.assertIn("command", rules("function get_name()\n{\n    return $_GET['x'];\n}\nsystem(get_name());\n"))

    def test_method_returns_input(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "a.php")
            text = "<?php\nclass A {\n    function get_name() {\n        return $_GET['x'];\n    }\n}\n$o = new A();\necho $o->get_name();\n"
            with open(path, "w") as f:
                f.write(text)
            found = p.Flow(p.Project(root)).scan_file(path, text)
        self.assertIn("xss", str(found))

    def test_helper_returns_cleaned(self):
        self.assertEqual(set(), rules("function get_name() {\n    return escapeshellarg($_GET['x']);\n}\nsystem('ls ' . get_name());\n"))

    def test_local_does_not_leak_out(self):
        self.assertNotIn("command", rules("function f() {\n    $a = $_GET['x'];\n}\n$a = 'ls';\nsystem($a);\n"))


if __name__ == "__main__":
    unittest.main()
