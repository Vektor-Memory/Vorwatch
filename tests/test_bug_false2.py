"""Safe code that was reported: query marks made for a list, a value turned into an enum constant, a PHP host check,
a strlen test before strcpy, and a fixed program started without a shell. Each has a twin that must still be reported."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


js, jf, php = load("vorwatch-jsflow"), load("vorwatch-javaflow"), load("vorwatch-phpflow")
cflow, more = load("vorwatch-cflow"), load("vorwatch-coderules-more")


def node(body):
    return "const db = require('./db');\napp.get('/x', (req, res) => {\n%s\n});\n" % body


IN = "const q = %s;\ndb.query('select * from t where id in (' + q + ')', req.body.ids);"
MARKS = [IN % "req.body.ids.map(_ => '?').join()", IN % "req.body.ids.map((x, i) => `$${i + 1}`).join()",
         IN % "new Array(req.body.ids.length).fill('?').join()", IN % "Array.from({length: 3}, () => '?').join()"]
NOT_MARKS = [IN % "req.body.ids.map(x => x).join()", IN % "req.body.ids.map((x, i) => `${x}`).join()",
             IN % "req.body.ids.map(x => req.body.v).join()"]

JAVA = """import javax.servlet.http.*;
class A extends HttpServlet {
  enum Sort { NAME("name"); final String column; Sort(String c) { column = c; } }
  static class Other { String column; static Other valueOf(String s) { Other o = new Other(); o.column = s; return o; } }
  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    java.sql.Statement st = db().createStatement();
    %s s = %s.valueOf(request.getParameter("s"));
    st.executeQuery("select * from t order by " + s.column);
  }
}
"""

HOST = "<?php\n$u = $_GET['u'];\n$h = parse_url($u, PHP_URL_HOST);\n%s\nfile_get_contents($u);"
HOSTS = [HOST % "if (!in_array($h, ['a.example'], true)) { die(); }", HOST % "if ($h !== 'a.example') { die(); }",
         HOST % "if (parse_url($u, PHP_URL_HOST) !== 'a.example') { die(); }"]
NOT_HOSTS = [HOST % "if (!in_array($h, ['a.example'], true)) { echo 1; }", HOST % "if ($h === 'a.example') { die(); }",
             HOST % "$u = $_GET['v'];\nif (!in_array($h, ['a.example'], true)) { die(); }"]

C = "#include <string.h>\nint main(int argc, char **argv) {\n  char d[64];\n%s\n}\n"
COPY = "strcpy(d, argv[1]);"
GUARDS = ["if (strlen(argv[1]) >= sizeof(d)) return 1;\n" + COPY, "if (strlen(argv[1]) < sizeof d) " + COPY,
          "if (strlen(argv[1]) > 63) { exit(1); }\n" + COPY]
NOT_GUARDS = ["if (strlen(argv[1]) > sizeof(d)) return 1;\n" + COPY, "if (strlen(argv[1]) <= 64) " + COPY,
              "if (strlen(argv[1]) < 64) { puts(d); }\n" + COPY, "if (strlen(argv[2]) >= 64) return 1;\n" + COPY,
              "if (strlen(argv[1]) >= 64 && argc) return 1;\n" + COPY, "if (strlen(argv[1]) >= 64) puts(d);\n" + COPY,
              "if (strlen(argv[1]) >= 64) return 1;\nargv[1] = getenv(\"Y\");\n" + COPY]
RUN = ['execlp("ping", "ping", argv[1], NULL);', 'execl("/bin/ls", "ls", argv[1], NULL);']
SHELLS = ['execlp("sh", "sh", "-c", argv[1], NULL);', 'execl("/bin/bash", "bash", "-c", argv[1], NULL);',
          'execlp("git", "git", argv[1], NULL);']


class FalseAlarms(unittest.TestCase):
    def test_marks(self):
        for body, want in [(b, False) for b in MARKS] + [(b, True) for b in NOT_MARKS]:
            with self.subTest(code=body):
                self.assertEqual("sqli" in {f[0] for f in js.check_file("/x/a.js", node(body))}, want)

    def test_enum(self):
        for kind, want in (("Sort", False), ("Other", True)):
            with self.subTest(kind=kind):
                self.assertEqual(any(f[0] == "sql" for f in jf.scan_file("/x/A.java", text=JAVA % (kind, kind))), want)

    def test_php_host(self):
        for code, want in [(c, False) for c in HOSTS] + [(c, True) for c in NOT_HOSTS]:
            with self.subTest(code=code):
                self.assertEqual("ssrf" in {r for r, _ in php.scan_text(code)}, want)

    def test_c(self):
        cases = [(b, "buffer", False) for b in GUARDS] + [(b, "buffer", True) for b in NOT_GUARDS] \
            + [(b, "command", False) for b in RUN] + [(b, "command", True) for b in SHELLS]
        for body, rule, want in cases:
            with self.subTest(code=body):
                self.assertEqual(rule in {f[0] for f in cflow.scan_file("/x/a.c", text=C % body)}, want)
                self.assertEqual(rule in {r for r, _ in more.scan_text(C % body, "c")}, want)


if __name__ == "__main__":
    unittest.main()
