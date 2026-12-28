#!/usr/bin/env python3
"""round 20 (part a): what the round 19 fixes left open. Synthetic, offline; every value is made up here.

1. sqlx Select/Get with the context first: db.SelectContext(c.Request.Context(), &rows, query) (gin) kept the context
   as the first argument, so "&rows" was not seen and the call was let go; a query held in a name such as "s" or
   "sel" was taken for a cache key. Both passed the gate with exit 0.
2. vorwatch-notify-chat and -notify-more mask only the first 4000 characters: a key the cut went through was masked
   no more (too short for its pattern), and the long run before it folds to "[long value]", so half the key was sent.
3. a method too long to follow to its end (round 19 fix) made vorwatch-javaflow drop every finding of the file: in C#,
   whose line rules do not see a query built in a variable, a real HIGH in a short method beside the long one was lost.
4. `vorwatch report` read a named pipe as the nginx log with wc and awk, and waited for ever.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
NET = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
       "HTTPS_PROXY": "http://127.0.0.1:9", "no_proxy": "localhost,127.0.0.1,::1", "NO_PROXY": "localhost,127.0.0.1,::1"}


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r20a", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def gate(files):
    """{name: exit code} of vorwatch-ci --fail-on HIGH, one folder per file"""
    out = {}
    with tempfile.TemporaryDirectory() as d:
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(NET, HOME=d)
        for i, (name, text) in enumerate(files.items()):
            src = os.path.join(d, "s%d" % i)
            os.mkdir(src)
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
            out[name] = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                                        "--out", os.path.join(d, "o%d" % i)], env=env, capture_output=True, text=True,
                                       timeout=300).returncode
    return out


GO = ('package main\nimport (\n\t"context"\n\t"fmt"\n\t"github.com/gin-gonic/gin"\n\t"github.com/jmoiron/sqlx"\n)\n'
      'var db *sqlx.DB\nvar ctx = context.Background()\nvar cache interface{ Get(v interface{}, k string) error }\n'
      'func main() {\n\tr := gin.Default()\n\tr.GET("/u/:id", func(c *gin.Context) {\n\t\tvar u []string\n'
      '\t\tid := c.Param("id")\n\t\t_ = fmt.Sprint\n\t\t_ = ctx\n%s\n\t\tc.JSON(200, u)\n\t})\n}\n')
BAD = {
    "reqctx_select.go": '\t\tdb.SelectContext(c.Request.Context(), &u, "SELECT name FROM users WHERE id = "+id)',
    "reqctx_get.go": '\t\tdb.GetContext(c.Request.Context(), &u, "SELECT name FROM users WHERE id = "+id)',
    "s_var.go": '\t\ts := fmt.Sprintf("SELECT name FROM users WHERE id = %s", id)\n\t\tdb.Get(&u, s)',
    "sel_var.go": '\t\tsel := "SELECT name FROM users WHERE id = " + id\n\t\tdb.Select(&u, sel)',
}
SAFE = {
    "cache_key.go": '\t\tcache.Get(&u, "user:"+id)',
    "cache_key_var.go": '\t\tk := fmt.Sprintf("u:%s", id)\n\t\tcache.Get(&u, k)',
    "reqctx_bound.go": '\t\tdb.SelectContext(c.Request.Context(), &u, "SELECT name FROM users WHERE id = $1", id)',
    "gin_get.go": '\t\tv, _ := c.Get("user")\n\t\t_ = v',
}


class GoInto(unittest.TestCase):
    def test_context_first_and_query_names(self):
        got = gate({k: GO % v for k, v in dict(BAD, **SAFE).items()})
        for name in BAD:
            self.assertEqual(got[name], 1, name + " passed the gate")
        for name in SAFE:
            self.assertEqual(got[name], 0, name + " failed the gate")


class CutWord(unittest.TestCase):
    FAKE = "ghp_" + "Zq7Lw2Xr9Kd4Mn8Pb3Vt6Yc1Hs5Jf0Ga2Qe"    # made up, the shape of a GitHub token

    def test_half_a_key_at_the_cut_is_not_sent(self):
        for name in ("vorwatch-notify-chat", "vorwatch-notify-more"):
            mod = load(name)
            for cut in (6, 12, 16):
                line = "ALERT " + "/a" * 2100
                line = line[:4000 - cut - 1] + " " + self.FAKE
                self.assertEqual(line[4000 - cut:4000], self.FAKE[:cut])
                out = mod.clean(line)
                with self.subTest(name=name, cut=cut):
                    self.assertNotIn(self.FAKE[4:cut], out)

    def test_long_lines_keep_their_start(self):
        for name in ("vorwatch-notify-chat", "vorwatch-notify-more"):
            mod = load(name)
            self.assertEqual(mod.clean("x" * 9000), "[long value]")
            self.assertTrue(mod.clean("CRITICAL probe " + "word " * 2000).startswith("CRITICAL probe word"))
            began = time.monotonic()
            mod.clean("a" * 200000)
            self.assertLess(time.monotonic() - began, 5)


CS = ('using System.Data.SqlClient;\nusing Microsoft.AspNetCore.Mvc;\npublic class C : Controller {\n  [HttpGet]\n'
      '  public string A(string q) {\n    int x = 0;\n    var c = new SqlCommand("SELECT 1");\n%s    return "";\n  }\n'
      '  [HttpGet]\n  public string B(string id) { var s = "SELECT * FROM u WHERE id = " + id; var c = new SqlCommand(s); '
      'c.ExecuteReader(); return ""; }\n}\n')


class LongMethod(unittest.TestCase):
    def test_findings_beside_a_long_method_stay(self):
        got = gate({"padded.cs": CS % ("    x = x + 1;\n" * 6000), "short.cs": CS % ""})
        self.assertEqual(got, {"padded.cs": 1, "short.cs": 1})

    def test_long_safe_method_is_said(self):
        text = ("import org.springframework.jdbc.core.JdbcTemplate;\npublic class L {\nJdbcTemplate jdbc;\npublic Object a(String q) {\n"
                "int x = 0;\njdbc.queryForList(\"SELECT 1\");\n" + "x = x + 1;\n" * 6000 + "return null;\n}\n}\n")
        self.assertEqual(gate({"L.java": text}), {"L.java": 3})


@unittest.skipIf(os.name == "nt" or not hasattr(os, "mkfifo"), "named pipes and the shell tool are Linux only")
class ReportPipe(unittest.TestCase):
    def test_report_does_not_wait_on_a_pipe(self):
        t = tempfile.mkdtemp(prefix="vwr20a-")
        self.addCleanup(shutil.rmtree, t, True)
        os.mkfifo(t + "/access.log")
        os.makedirs(t + "/d")
        env = dict(os.environ, **NET, HOME=t, VORWATCH_DIR=t + "/d", VORWATCH_CONFIG=t + "/none", VORWATCH_NGINX_LOG=t + "/access.log")
        load_fns = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; '
        try:
            subprocess.run(["bash", "-c", load_fns + "report_nginx_text", BIN + "/vorwatch"], env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            self.fail("report_nginx_text waited on a named pipe as the nginx log")
        with open(t + "/real.log", "w") as f:
            f.write('203.0.113.9 - - [28/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n')
        env["VORWATCH_NGINX_LOG"] = t + "/real.log"
        r = subprocess.run(["bash", "-c", load_fns + "report_nginx_text", BIN + "/vorwatch"], env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=60)
        self.assertIn("Requests logged:        1", r.stdout)


if __name__ == "__main__":
    unittest.main()
