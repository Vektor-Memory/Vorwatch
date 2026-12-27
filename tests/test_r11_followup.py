#!/usr/bin/env python3
"""Round 11, second look: shapes the first set of fixes left open or closed too far. Each quiet shape has a risky twin
that must be reported. Planted values are built here from pieces; none is real."""
import base64
import importlib.machinery
import importlib.util
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok, got=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)))
    if not ok:
        failed.append(name)


rb, php, app, cloud, pr = [load("vorwatch-" + n) for n in ("rbflow", "phpflow", "appscan", "cloud", "prcomment")]
RUBY = "class HatsController < ApplicationController\n  def a\n%s\n  end\nend\n"
QUERY = "$db->query(\"SELECT * FROM t WHERE n='\" . $x . \"'\");\n"
CLASS = "class A {\n  private $p;\n  function __construct($p) {\n    $this->p = $p;\n%s  }\n}\n"
MATCH = ("class A {\n\tfunction f(string $s) {\n\t\t$o = match ($s) {\n\t\t\t'a' => 'x.a',\n\t\t\tdefault => %s,\n\t\t};\n"
         "\t\t$this->pdo->prepare(\"SELECT 1 ORDER BY {$o}\");\n\t}\n}\n")


def ruby(name, risky, body):
    got = {r for r, _ in rb.scan_text(RUBY % body)}
    report("ruby, %s: %s" % ("reported" if risky else "quiet", name), ("redirect" in got) == risky, got)


def check(name, rule, risky, text):
    got = {r for r, _ in php.scan_text("<?php\n" + text)}
    report("php, %s: %s" % ("reported" if risky else "quiet", name), (rule in got) == risky, got)


# ---- a name ending in _url or _path is only a route when it is called as one and the program does not define it
ruby("a variable named return_url", True, "    return_url = params[:return_url]\n    redirect_to return_url")
ruby("a record's website_url", True, "    user = User.find(params[:id])\n    redirect_to user.website_url")
ruby("a _path method of the program's own", True,
     "    redirect_to clean_path(params[:to])\n  end\n  def clean_path(x)\n    x")
ruby("a _url method of the program's own", True, "    redirect_to back_url\n  end\n  def back_url\n    params[:back]")
ruby("input before a route", True, "    redirect_to params[:base] + hat_path(1)")
ruby("the first part of a split parameter", True, "    @m = params[:m].split(',').first\n    redirect_to @m")
ruby("an address built with .new", True, "    @m = Addressable::URI.new(params[:x])\n    redirect_to @m")
ruby("a record name later given a parameter", True, "    @m = M.find(1)\n    @m = params[:x]\n    redirect_to @m")
ruby("a host compared with a parameter", True,
     "    u = URI.parse(params[:r])\n    if u.host == params[:h]\n      redirect_to u.to_s\n    end")
ruby("a host compared with the request's", False,
     "    u = URI.parse(params[:r])\n    if u.host == request.host\n      return redirect_to u.to_s\n    end")
ruby("a route of an engine", False, "    redirect_to main_app.root_path(q: params[:q])")
ruby("a record made through an association", False,
     "    x = @user.mails.find(params[:a])\n    @m = x.msgs.new(params[:b])\n    redirect_to @m.mail")

# ---- tmp_name is PHP's own only when it comes from $_FILES
check("tmp_name from $_POST", "file", True, "readfile($_POST['tmp_name']);\n")
check("tmp_name of a posted array", "file", True, "$d = $_POST;\nreadfile($d['tmp_name']);\n")
check("an upload replaced by input", "file", True,
      "$f = $_FILES['a'];\n$f = $_POST['a'];\nreadfile($f['tmp_name']);\n")
check("tmp_name of an upload", "file", False,
      "$f = $_FILES['a'];\nreadfile($f['tmp_name']);\nforeach ($_FILES as $g) {\n  readfile($g['tmp_name']);\n}\n")

# ---- what is tested or matched is not the result, what an arm or a branch gives back is
check("a ternary's test", "sql", False, "$x = $_GET['b'] === 'T' ? 'a' : 'b';\n" + QUERY)
check("a ternary's first branch", "sql", True, "$x = $y ? $_GET['b'] : 'c';\n" + QUERY)
check("a ternary's second branch", "sql", True, "$x = isset($_GET['b']) ? 'c' : $_GET['b'];\n" + QUERY)
check("the short ternary", "sql", True, "$x = $_GET['b'] ?: 'c';\n" + QUERY)
check("input joined before a ternary", "sql", True, "$x = $_GET['b'] . ($y ? 'c' : 'd');\n" + QUERY)
check("a sink inside the test", "command", True, "$x = system($_GET['c']) ? 'a' : 'b';\n")
check("a match on a parameter, fixed arms", "sql", False, MATCH % "'x.b'")
check("a match that gives the parameter back (extra tier)", "sql-maybe", True, MATCH % "$s")
check("a match arm with input", "sql", True, "$x = match ($y) { 'a' => 'q', 'c', 'd' => $_GET['b'], };\n" + QUERY)
check("input added after a match", "sql", True, "$x = match ($s) {\n\t'a' => 'x.a',\n};\n$x .= $_GET['x'];\n" + QUERY)

# ---- a table prefix from the object's settings, against a value, a visitor's prefix and a bare parameter
check("a table prefix from the constructor", "sql", False,
      CLASS % "    $this->db->query('CREATE TABLE `' . $this->p . 'x`');\n")
check("the same property as a value (extra tier)", "sql-maybe", True,
      CLASS % "    $this->db->query('SELECT 1 FROM `' . $this->p . \"x` WHERE a='\" . $this->p . \"'\");\n")
check("a table prefix from the request", "sql", True,
      "class A {\n  function f() {\n    $this->p = $_GET['p'];\n    $this->db->query('DROP TABLE `' . $this->p . 'x`');\n  }\n}\n")
check("a column name in a parameter (extra tier)", "sql-maybe", True,
      "function f($p) {\n  $db->query('SELECT 1 FROM t ORDER BY `' . $p . '`');\n}\n")

# ---- input that reaches the query through a constructor, a named argument or a framework's getter
check("a constructor's value used in another method (extra tier)", "sql-maybe", True,
      "class U {\n  function __construct($i) {\n    $this->id = $i;\n  }\n  function load() {\n"
      "    $this->db->query(\"SELECT * FROM t WHERE id=\" . $this->id);\n  }\n}\n")
check("a named argument", "sql", True,
      "function f($a = '', $b = '') {\n  $db->query(\"SELECT 1 WHERE x='\" . $b . \"'\");\n}\nf(b: $_GET['q']);\n")
check("CodeIgniter input", "sql", True, "$x = $this->input->get('n');\n" + QUERY)
check("a request object's getter", "sql", True, "$x = $request->getParam('n');\n" + QUERY)
check("a request getter that gives a number", "sql", False, "$x = $request->integer('n');\n" + QUERY)
check("a request getter whose name only starts like one", "sql", True, "$x = $request->interpret('n');\n" + QUERY)
check("Input::post", "sql", True, "$x = Input::post('n');\n" + QUERY)

# ---- the Host header cannot be set for someone else's browser: the page rule only, and only on its own
check("the site's own host in a page", "xss", False, "echo $_SERVER['HTTP_HOST'];\n")
check("the host next to a parameter", "xss", True, "echo $_SERVER['HTTP_HOST'] . $_GET['a'];\n")
check("the request address in a page", "xss", True, "echo $_SERVER['REQUEST_URI'];\n")
check("the host in a query", "sql", True, "$x = $_SERVER['HTTP_HOST'];\n" + QUERY)

# ---- secrets in awkward forms are masked
rnd = random.Random(7)


def value():
    while True:
        s = "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(22))
        if all(any(f(c) for c in p) for p in (s[:8], s[8:]) for f in (str.isupper, str.islower, str.isdigit)):
            return s


FORMS = [
    ("split over a continued line", lambda a, b: "export DB_PASSWORD=" + a + "\\\n" + b),
    ("value on the line after a backslash", lambda a, b: "db.password=\\\n    " + a + b),
    ("value on the next line", lambda a, b: "PASSWORD=\n" + a + b + "\n"),
    ("value on the next line, Windows ends", lambda a, b: "PASSWORD=\r\n" + a + b + "\r\n"),
    ("quoted, opened on the next line and wrapped", lambda a, b: "api_key =\n  '" + a + "\n" + b + "'\nafter"),
    ("double-quoted, opened on the next line and wrapped", lambda a, b: "PASSWORD=\r\n\"" + a + "\r\n" + b + "\"\r\nafter"),
    ("opened on the next line and never closed", lambda a, b: "password =\n  \"" + a + "\n" + b),
    ("yaml block", lambda a, b: "password: |-\n  " + a + "\n  " + b),
    ("yaml folded", lambda a, b: "secret: >\n  " + a + "\n  " + b),
    ("CDATA", lambda a, b: "<password><![CDATA[" + a + b + "]]></password>"),
    ("element over lines", lambda a, b: "<password>\n  " + a + b + "\n</password>"),
    ("json inside json inside a string", lambda a, b: 'cfg = "{\\\\\\"password\\\\\\": \\\\\\"' + a + b + '\\\\\\"}"'),
    ("percent encoded twice", lambda a, b: "next=%2Flogin%3Fpassword%253D" + a + b),
    ("percent encoded three times", lambda a, b: "token%25253D" + a + b),
    ("full-width equals sign", lambda a, b: "password\uff1d" + a + b),
    ("full-width colon", lambda a, b: "password\uff1a" + a + b),
    ("quoted part, then a bare part", lambda a, b: 'password="' + a + '"' + b),
    ("an environment entry in yaml", lambda a, b: "env:\n  - name: DB_PASSWORD\n    value: " + a + b),
    ("json with a line break", lambda a, b: json.dumps({"password": a + "\n" + b})),
    ("basic sign-in header", lambda a, b: "Authorization: Basic " + base64.b64encode(("u:" + a + b).encode()).decode()),
]
for form, make in FORMS:
    one = value()
    out = cloud.redact_secrets(make(one[:8], one[8:]))
    # the value is never printed, only how much of it is left
    left = max([n for n in range(5, 23) for i in range(23 - n) if one[i:i + n] in out] or [0])
    report("masked: " + form, left == 0 and make("", "").count("\n") == out.count("\n"), "%d characters left" % left)
for plain in ("PASSWORD=\nDB_HOST=db1.internal\n", "TOKEN=\n\n[section1]\n", "password=\n/run/secrets/db1\n",
              "secrets: file\nabc123def456\n"):
    report("left alone: %r" % plain[:18], cloud.redact_secrets(plain) == plain)

# ---- a path in a pull request comment: versions in names stay readable, a key used as a folder name does not
for path in ("src/Controllers/Api/V2/UsersController.php", "app/Http/Middleware/OAuth2TokenVerifierMiddleware.php"):
    report("path shown: " + path, pr.masked(path, "x", True) == path)
one = value()
report("path with a key in it is masked", one not in pr.masked("a/%s/b" % one, "x", True))

# ---- nothing here may stall
SHAPE = dict(app.KEY_SHAPES)["hard-coded secret"]
IN_ARRAY = "<?php\n$o = in_array($o, [%s], true) ? $o : 'a';\n"
for name, run in (
        ("spaces after a secret name", lambda: SHAPE.search("password=" + " " * 60000 + "x")),
        ("digits in in_array", lambda: php.scan_text(IN_ARRAY % ("1" * 60 + "x"))),
        ("spaces in in_array", lambda: php.scan_text(IN_ARRAY % ("1 " * 40 + "x"))),
        ("a long name", lambda: cloud.redact_secrets("name: " + "auth" * 25000)),
        ("open CDATA", lambda: cloud.redact_secrets("<password><![CDATA[" * 30000)),
        ("secret names in a row", lambda: cloud.redact_secrets("password=" * 50000)),
        ("names, then blank lines", lambda: cloud.redact_secrets(("password:\n" + " \n" * 50) * 3000)),
        ("open ternaries", lambda: php.scan_text("<?php\n$x = " + "$a ? " * 20000 + "1;\n")),
        ("open match blocks", lambda: php.scan_text("<?php\n" + "$x = match ($a) {\n" * 3000 + "1;\n")),
        ("route calls in route calls", lambda: rb.scan_text("def a\n  x = " + "a_path(" * 3000 + "\nend\n"))):
    start = time.time()
    run()
    report("no stall: " + name, time.time() - start < 15, "%.1f s" % (time.time() - start))

# ---- purge deletes Vorwatch's own settings and nothing beside them: the function alone, on a new folder
if os.name == "posix" and shutil.which("bash"):
    with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
        text = f.read()
    start = text.index("\n_purge_settings() {")
    function = text[start:text.index("\n}\n", start) + 3]
    base = tempfile.mkdtemp(prefix="vw-settings-")
    try:
        for name, extra in (("only its own files", None), ("a file of the user's", "notes.txt")):
            folder = tempfile.mkdtemp(dir=base)
            os.mkdir(os.path.join(folder, "checks.d"))
            for file in ("vorwatch.conf", "cloud.conf", "installed.sha256") + ((extra,) if extra else ()):
                with open(os.path.join(folder, file), "w") as f:
                    f.write("x\n")
            subprocess.run(["bash", "-c", function + '_purge_settings "$1"', "_", folder], timeout=60)
            left = os.listdir(folder) if os.path.isdir(folder) else None
            report("purge, " + name, left == ([extra] if extra else None), left)
    finally:
        shutil.rmtree(base, True)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
