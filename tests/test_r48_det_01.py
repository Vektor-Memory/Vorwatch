"""A C# MVC controller action with no attribute at all takes request input (conventional routing)."""
import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
ACTION = '''public class %s {
 public IActionResult Get(string name) {
  var u = db.Users.FromSqlRaw($"SELECT * FROM U WHERE N = '{name}'").ToList();
  return View(u);
 }
}
'''
SAFE = '''public class E : Controller {
 public IActionResult Get(string name) {
  var u = db.Users.FromSqlRaw("SELECT * FROM U WHERE N = {0}", name).ToList();
  return View(u);
 }
 private IActionResult Helper(string table) {
  var u = db.Users.FromSqlRaw($"SELECT * FROM {table}").ToList();
  return View(u);
 }
}
'''


def scan(code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "E.cs"), "w") as f:
            f.write(code)
        env = dict(os.environ, VORWATCH_PAR_ROOTS=d, VORWATCH_APP_DIRS=d)
        return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-coderules-more"), d],
                              capture_output=True, text=True, env=env, timeout=120).stdout


for head in ("E : Controller", "E : Microsoft.AspNetCore.Mvc.Controller"):
    out = scan(ACTION % head)
    assert "[csharp-sql]" in out, (head, out)
for name, code in (("safe", SAFE), ("not a controller", ACTION % "Repo")):
    out = scan(code)
    assert "STAT\tcode files read: csharp 1" in out and "FIND" not in out, (name, out)
print("ok")
