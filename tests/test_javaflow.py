"""vorwatch-javaflow reads plain files inside the folder only: no pipes, devices or links out of the tree.
python tests/test_javaflow.py"""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-javaflow")
loader = importlib.machinery.SourceFileLoader("vwjavaflow", TOOL)
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwjavaflow", loader))
loader.exec_module(jf)


class PlainFilesOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vorwatch-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "tree")
        os.mkdir(self.root)
        self.write(os.path.join(self.root, "A.java"))

    def write(self, path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(jf.PLANTED)

    def run_tool(self):
        return subprocess.run([sys.executable, "-I", "-B", TOOL, self.root], capture_output=True, text=True, timeout=30).stdout

    def test_self_test(self):
        self.assertIsNone(jf.self_test())

    def test_device_is_not_read(self):
        self.assertIsNone(jf.read_text(os.devnull))

    def test_folder_named_like_a_file(self):
        os.mkdir(os.path.join(self.root, "B.java"))
        self.assertIsNone(jf.read_text(os.path.join(self.root, "B.java")))
        self.assertIn("in 1 Java file(s)", self.run_tool())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this system")
    def test_named_pipe_does_not_hang(self):
        pipe = os.path.join(self.root, "P.java")
        os.mkfifo(pipe)
        self.assertIsNone(jf.read_text(pipe))
        self.assertIsNone(jf.Flow(jf.Project(self.root)).scan_file(pipe))
        self.assertIn("in 1 Java file(s)", self.run_tool())

    def test_link_out_of_the_tree(self):
        outside = os.path.join(self.tmp.name, "Secret.java")
        self.write(outside)
        link = os.path.join(self.root, "L.java")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("links cannot be made here")
        self.assertIsNone(jf.Project(self.root).read(link))
        self.assertIn("in 1 Java file(s)", self.run_tool())


class MapPutAll(unittest.TestCase):
    def scan(self, body):
        src = ("import javax.servlet.http.*;\nimport java.util.*;\nclass A extends HttpServlet {\n"
               "  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
               "    String a = request.getParameter(\"a\");\n    java.sql.Statement st = db().createStatement();\n"
               + body + "\n  }\n}\n")
        with tempfile.TemporaryDirectory(prefix="vorwatch-putall-") as tmp:
            path = os.path.join(tmp, "A.java")
            with open(path, "w", encoding="utf-8") as f:
                f.write(src)
            got = jf.scan_file(path, tmp) or ()
        return sorted(line for rule, _, line in got if rule == "sql")

    def test_tainted_map_put_all_reaches_get(self):
        self.assertEqual(self.scan('    Map<String, String> m = new HashMap<>();\n'
                                   '    m.putAll(Map.of("k", a));\n'
                                   '    st.executeQuery("select " + m.get("k"));'), [9])

    def test_clean_map_put_all_stays_clean(self):
        self.assertEqual(self.scan('    Map<String, String> m = new HashMap<>();\n'
                                   '    m.putAll(Map.of("k", "safe"));\n'
                                   '    st.executeQuery("select " + m.get("k"));'), [])


class Tiers(unittest.TestCase):
    def setUp(self):
        path = os.path.join(os.path.dirname(TOOL), "vorwatch-coderules")
        ld = importlib.machinery.SourceFileLoader("vwrules", path)
        self.rules = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwrules", ld))
        ld.exec_module(self.rules)

    def test_null_dereference_is_extra(self):
        # a hand check of 20 alerts on maintained projects found none true (_dev/bench-owasp/LABELS.md)
        for what in ("x [java-nullderef]", "x [csharp-null]", "x [c-null]"):
            self.assertEqual(self.rules.tier("A.java", 1, what, ["x"]), "extra", what)

    def test_other_java_rules_stay_default(self):
        self.assertEqual(self.rules.tier("A.java", 1, "x [java-sql]", ["x"]), "default")


if __name__ == "__main__":
    unittest.main()
