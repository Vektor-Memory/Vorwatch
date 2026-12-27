"""What a check on the way is worth: a real one ends a finding, a weak one does not. Go fields that were checked or that name
a temporary file, records looked up in a database, Yii and CodeIgniter 3 parameters, Rails lists, weak Python path checks,
and the line that says calls were not followed."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:600])


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def ci(files):
    """(exit code, findings) of vorwatch ci --fail-on HIGH"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            return p.returncode, [(e["sev"], e["tier"], e["path"], e["line"], e["what"]) for e in json.load(f)["findings"]]


taint = load("vorwatch-taint")

# ---------------------------------------------------------------- Python: weak and real checks of a path

F='from flask import Flask, request, abort\nimport os\nfrom pathlib import Path\napp = Flask(__name__)\nOK = load_names()\nALLOWED = {".txt", ".pdf"}\n'
def one(helper, body): return F+helper+'@app.route("/a")\ndef a():\n    n = request.args["n"]\n'+body
H='def read(n):\n    return open("/srv/data/" + n).read()\n'
R='    return read(n)\n'
C=[
("length",one(H,'    if len(n) > 200:\n        abort(400)\n'+R),True),
("length constant",one(H,'    if len(n) > MAX:\n        abort(400)\n'+R),True),
("type",one(H,'    if not isinstance(n, str):\n        abort(400)\n'+R),True),
("blank text",one(H,'    if not n.strip():\n        abort(400)\n'+R),True),
("NUL",one(H,'    if "\\0" in n:\n        abort(400)\n'+R),True),
("starts with /",one(H,'    if n.startswith("/"):\n        abort(400)\n'+R),True),
("isabs",one(H,'    if os.path.isabs(n):\n        abort(400)\n'+R),True),
("ending",one(H,'    if not n.endswith(".txt"):\n        abort(400)\n'+R),True),
("ending, two",one(H,'    if not n.lower().endswith((".txt", ".pdf")):\n        abort(400)\n'+R),True),
("splitext in list",one(H,'    if os.path.splitext(n)[1].lower() not in ALLOWED:\n        abort(400)\n'+R),True),
("splitext named",one(H,'    ext = os.path.splitext(n)[1]\n    if ext not in ALLOWED:\n        abort(400)\n'+R),True),
("splitext pair",one(H,'    base, ext = os.path.splitext(n)\n    if ext not in (".txt", ".pdf"):\n        abort(400)\n'+R),True),
("allowed_file inline",one(H,'    if not ("." in n and n.rsplit(".", 1)[1].lower() in ALLOWED):\n        abort(400)\n'+R),True),
("suffix",one(H,'    if Path(n).suffix != ".txt":\n        abort(400)\n'+R),True),
("replace ../ once",one(H,'    n = n.replace("../", "")\n'+R),True),
("strip, lower",one(H,'    n = n.strip().lower()\n'+R),True),
("lstrip /",one(H,'    return read(n.lstrip("/"))\n'),True),
("normpath alone",one('def read(n):\n    p = os.path.normpath(os.path.join("/srv", n))\n    return open(p).read()\n',R),True),
("abspath, exists",one('def read(n):\n    p = os.path.abspath(os.path.join("/srv", n))\n    if not os.path.isfile(p):\n        abort(404)\n    return open(p).read()\n',R),True),
("in helper",one('def read(n):\n    if len(n) > 100 or not n.endswith(".md"):\n        abort(400)\n    return open("/srv/" + n).read()\n',R),True),
("length and ..",one(H,'    if len(n) > 200 or ".." in n:\n        abort(400)\n'+R),False),
("starts with / or ..",one(H,'    if n.startswith("/") or ".." in n:\n        abort(400)\n'+R),False),
("ending, then list",one(H,'    if not n.endswith(".txt"):\n        abort(400)\n    if n not in OK:\n        abort(404)\n'+R),False),
("replace ..",one(H,'    n = n.replace("..", "")\n'+R),False),
("replace /",one(H,'    n = n.replace("/", "_")\n'+R),False),
("normpath, startswith",one('def read(n):\n    p = os.path.normpath(os.path.join("/srv", n))\n    if not p.startswith("/srv/"):\n        abort(403)\n    return open(p).read()\n',R),False),
("realpath, startswith BASE",one('def read(n):\n    p = os.path.realpath(os.path.join(BASE, n))\n    if not p.startswith(BASE + os.sep):\n        abort(403)\n    return open(p).read()\n',R),False),
("resolve, parents",one('def read(n):\n    p = (Path(BASE) / n).resolve()\n    if BASE not in p.parents:\n        abort(403)\n    return open(p).read()\n',R),False),
("resolve, is_relative_to",one('def read(n):\n    p = (Path(BASE) / n).resolve()\n    if not p.is_relative_to(BASE):\n        abort(403)\n    return open(p).read()\n',R),False),
("dirname compared",one('def read(n):\n    p = os.path.abspath(os.path.join(BASE, n))\n    if os.path.dirname(p) != BASE:\n        abort(403)\n    return open(p).read()\n',R),False),
("length of parts",one(H,'    if len(n.split("/")) > 1:\n        abort(400)\n'+R),False),
("isalnum",one(H,'    if not n.isalnum():\n        abort(400)\n'+R),False),
("re",one(H,'    import re\n    if not re.fullmatch("[a-z]+", n):\n        abort(400)\n'+R),False),
("ending only used",one('def read(e):\n    return open("/srv/x" + e).read()\n','    ext = os.path.splitext(n)[1]\n    if ext not in ALLOWED:\n        abort(400)\n    return read(ext)\n'),False),
("equal to a word",one(H,'    if n != "a.txt":\n        abort(400)\n'+R),False),
("project check",one(H,'    if not allowed_file(n):\n        abort(400)\n'+R),False),
("basename",one(H,'    n = os.path.basename(n)\n'+R),False),
("secure_filename",one(H,'    n = secure_filename(n)\n'+R),False),
]
for name, text, want in C:
    with tempfile.TemporaryDirectory() as root:
        write(root, {"a.py": text})
        found = taint.scan(root)[0]
    got = any(rule == "pathtraver" and getattr(chain, "asis", False) for _, _, rule, chain in found)
    report("Python path, %s: %s" % (name, "default tier" if want else "not"), got == want, found)
code, found = ci({"a.py": dict((n, t) for n, t, _ in C)["ending"]})
report("the gate fails on a path whose check is weak", code == 1 and any(f[0] == "HIGH" and f[1] == "default" for f in found), (code, found))

# ---------------------------------------------------------------- Ruby: a list asked about where the parameter is used

RAILS="class UController < ApplicationController\n  COLS = %w[name date].freeze\n  def index\n"
SORT='    User.order("#{params[:sort]} asc")\n'
RUBY={
"ok same line if":'    User.order("#{params[:sort]} asc") if %w[name date].include?(params[:sort])\n',
"ok block":'    if %w[name date].include?(params[:sort])\n      User.order("#{params[:sort]} asc")\n    end\n',
"ok return unless":'    return unless %w[name date].include?(params[:sort])\n'+SORT,
"ok quoted key":"    return head(400) unless %w(name date).include?(params['sort'])\n"+SORT,
"ok array":'    return unless ["name", "date"].include?(params[:sort].to_s)\n'+SORT,
"ok const":'    return unless COLS.include?(params[:sort])\n'+SORT,
"ok ternary var":'    s = %w[name date].include?(params[:sort]) ? params[:sort] : "name"\n    User.order("#{s} asc")\n',
"ok if value":'    s = params[:sort] if %w[name date].include?(params[:sort])\n    User.order("#{s} asc")\n',
"ok in?":'    return unless params[:sort].in?(%w[name date])\n'+SORT,
"ok exclude":'    return if %w[name date].exclude?(params[:sort])\n'+SORT,
"ok nested":'    return unless %w[name date].include?(params[:q][:sort])\n    User.order("#{params[:q][:sort]} asc")\n',
"ok regex":'    return unless params[:sort] =~ /\\A[a-z]+\\z/\n'+SORT,
"ok passed on":'    User.sorted(params[:sort]) if %w[name date].include?(params[:sort])\n  end\n  def sorted(x)\n    User.order("#{x} asc")\n',
"BAD plain":SORT,
"BAD other key":'    return unless %w[name date].include?(params[:dir])\n'+SORT,
"BAD blocklist":'    return if blocked.include?(params[:sort])\n'+SORT,
"BAD negated wrong":'    return if %w[name date].include?(params[:sort])\n'+SORT,
"BAD after block":'    if %w[name date].include?(params[:sort])\n      x = 1\n    end\n'+SORT,
"BAD nested vs outer":'    return unless %w[name date].include?(params[:sort])\n    User.order("#{params[:sort][:x]} asc")\n',
"BAD else":'    if %w[name date].include?(params[:sort])\n      x = 1\n    else\n      User.order("#{params[:sort]} asc")\n    end\n',
"BAD in? record":'    return unless params[:sort].in?(blocked)\n'+SORT,
}
RUBY["BAD disallowed"] = RUBY["BAD blocklist"].replace("blocked", "disallowed")
RUBY["ok allowed_columns"] = RUBY["BAD blocklist"].replace("return if blocked", "return unless allowed_columns")
ruby = load("vorwatch-rbflow")
for name, text in RUBY.items():
    got = any(rule == "sql" for rule, _ in ruby.fc.scan_text(RAILS + text + "  end\nend\n", ruby.LANG))
    report("Rails, " + name, got == name.startswith("BAD"), text)

# ---------------------------------------------------------------- PHP and Go

flows = {".php": load("vorwatch-phpflow"), ".go": load("vorwatch-goflow")}


def traced(files, rule):
    """True when request input is traced to this kind of call"""
    with tempfile.TemporaryDirectory() as root:
        write(root, files)
        module = flows[os.path.splitext(next(iter(files)))[1]]
        flow, found = module.Flow(module.Project(root)), set()
        for rel, text in files.items():
            found |= flow.scan_file(os.path.join(root, rel), text)
        return any(r == rule for r, _, _ in found)


def yii(head, method="actionView", base="Controller", use="use yii\\web\\Controller;\n", shown="public"):
    return {"controllers/UserController.php": "<?php\nnamespace app\\controllers;\n%sclass UserController extends %s {\n  %s function %s(%s) {\n"
            "    return Yii::$app->db->createCommand(\"SELECT * FROM u WHERE id = '$id'\")->queryAll();\n  }\n}\n" % (use, base, shown, method, head)}


def igniter(head, method="show", base="CI_Controller", shown="public"):
    return {"application/controllers/Users.php": "<?php\nclass Users extends %s {\n  %s function %s(%s) {\n"
            "    $this->db->query(\"SELECT * FROM u WHERE id = '$id'\");\n  }\n}\n" % (base, shown, method, head)}


def bound(files, old, new):
    return {k: v.replace(old, new) for k, v in files.items()}


for name, files, want in (
        ("Yii 2 action", yii("$id"), True),
        ("Yii 2, bound", bound(yii("$id"), "'$id'\")", ":id\", [':id' => $id])"), False),
        ("Yii 2, quoted by the database", bound(yii("$id"), "'$id'\")", "\" . Yii::$app->db->quoteValue($id))"), False),
        ("Yii 2 action, text", yii("string $id"), True),
        ("Yii 2 action, number", yii("int $id"), False),
        ("Yii 2, not an action", yii("$id", method="findUser"), False),
        ("Yii 2, private", yii("$id", shown="private"), False),
        ("Yii 1 action", yii("$id", base="CController", use=""), True),
        ("CodeIgniter 3 method", igniter("$id"), True),
        ("CodeIgniter 3, own base class", igniter("$id", base="MY_Controller"), True),
        ("CodeIgniter 3, number", igniter("int $id"), False),
        ("CodeIgniter 3, private by its name", igniter("$id", method="_show"), False),
        ("CodeIgniter 3, private", igniter("$id", shown="private"), False),
        ("CodeIgniter 3, a model", igniter("$id", base="CI_Model"), False)):
    report("%s: %s" % (name, "traced" if want else "not traced"), traced(files, "sql") == want, files)

RPC = "func (s *Server) Put(ctx context.Context, req *pb.PutRequest) (*pb.File, error) {\n"
VALID = "func validName(name string) bool {\n\tif !filepath.IsLocal(name) || strings.ContainsAny(name, \"/\\\\\") {\n\t\treturn false\n\t}\n%s\treturn true\n}\n"
MAKE = RPC + "%s\tfile := &store.File{\n\t\tKind: req.Kind,\n\t\tName: req.File.Name,\n\t}\n%s\treturn nil, s.save(ctx, file)\n}\n"
SAVE = "func (s *Server) save(ctx context.Context, file *store.File) error {\n\treturn os.WriteFile(filepath.Join(s.dir, file.%s), file.Data, 0600)\n}\n"
CHECK = "\tif !validName(req.File.Name) {\n\t\treturn nil, errors.New(\"bad name\")\n\t}\n"


def upload(field="Name", check=CHECK, later="", valid=VALID % "", split=True, more=""):
    files = {"api/a.go": "package api\n" + MAKE % (check, later) + SAVE % field + more}
    files["api/b.go" if split else "api/a.go"] = ("package api\n" if split else files["api/a.go"]) + valid
    return files


SESSION = ("package api\ntype session[T any] struct {\n\tpath string\n\tkind string\n\tstate T\n}\ntype upload = session[int]\n"
           "func open(dir, kind string) *upload {\n\tfile, err := os.CreateTemp(dir, \"up-*\")\n\tif err != nil {\n\t\treturn nil\n\t}\n"
           "\treturn &session[int]{\n\t\tkind: kind,\n\t\tpath: %s,\n\t}\n}\n")
USED = RPC + "\tvar up *upload\n\tup = open(%s, req.Kind)\n\treturn nil, os.Remove(up.%s)\n}\n"
ROWS = RPC + "\trow := s.db.QueryRowContext(ctx, \"SELECT path FROM f WHERE id = ?\", req.Id)\n\treturn nil, os.Remove(%s)\n}\n"
for name, files, rule, want in (
        ("a field checked in another file", upload(), "file", False),
        ("a field checked in the same file", upload(split=False), "file", False),
        ("no check", upload(check=""), "file", True),
        ("another field than the one checked", upload("Kind"), "file", True),
        ("a check that lets it go on", upload(check="\tif !validName(req.File.Name) {\n\t\ts.count++\n\t}\n"), "file", True),
        ("a check that also says yes early", upload(valid=VALID.replace("{\n\tif", "{\n\tif len(name) > 9 {\n\t\treturn true\n\t}\n\tif", 1) % ""), "file", True),
        ("the checked field is set again", upload(later="\tfile.Name = req.Other\n"), "file", True),
        ("another field is set to a number", upload("Kind", later="\tfile.Size = 5\n"), "file", True),
        ("the struct is filled by a function of the project",
         upload(later="\tfill(file, req.Other)\n", more="func fill(f *store.File, n string) {\n\tf.Name = n\n}\n"), "file", True),
        ("the struct is filled by code that is not read", upload(later="\tother.Fill(file, req.Other)\n"), "file", True),
        ("the name of a temporary file", {"api/a.go": SESSION % "file.Name()" + USED % ("s.dir", "path")}, "file", False),
        ("another field beside it", {"api/a.go": SESSION % "file.Name()" + USED % ("s.dir", "kind")}, "file", True),
        ("a field that is given input", {"api/a.go": SESSION % "kind" + USED % ("s.dir", "path")}, "file", True),
        ("a temporary file in a folder the visitor names", {"api/a.go": SESSION % "file.Name()" + USED % ("req.Dir", "path")}, "file", True),
        ("a row looked up with a bound value", {"api/a.go": "package api\n" + ROWS % "row.Path"}, "file", False),
        ("the value it was looked up with", {"api/a.go": "package api\n" + ROWS % "req.Id"}, "file", True),
        ("the query itself", {"api/a.go": "package api\n" + RPC + "\trow := s.db.QueryRowContext(ctx, \"SELECT 1 FROM f WHERE id = \" + req.Id)\n\treturn nil, row.Err()\n}\n"}, "sql", True),
        ("a record from a store that is not read", {"api/a.go": "package api\n" + RPC + "\tf, err := s.store.GetFile(ctx, &store.FindFile{ID: req.Id})\n\treturn nil, os.Remove(f.Path)\n}\n"}, "file", False),
        ("gin's Query", {"api/a.go": "package api\nfunc h(c *gin.Context) {\n\tos.Remove(c.Query(\"f\"))\n}\n"}, "file", True),
        ("gin's File", {"api/a.go": "package api\nfunc h(c *gin.Context) {\n\tc.File(c.Query(\"f\"))\n}\n"}, "file", True),
        ("a package's File", {"api/a.go": "package api\nimport ai \"example.com/ai\"\nfunc h(c *gin.Context) {\n\tai.File(c.Query(\"f\"))\n}\n"}, "file", False),
        ("two values, the first is fixed", {"api/a.go": "package api\n" + RPC + "\tp, q := \"/srv/a\", req.Id\n\ts.log(q)\n\treturn nil, os.Remove(p)\n}\n"}, "file", False),
        ("two values, the second is not", {"api/a.go": "package api\n" + RPC + "\tp, q := \"/srv/a\", req.Id\n\ts.log(p)\n\treturn nil, os.Remove(q)\n}\n"}, "file", True)):
    report("Go, %s: %s" % (name, "traced" if want else "not traced"), traced(files, rule) == want, files)

# ---------------------------------------------------------------- calls that go too deep are said


def said(files):
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=300, env=env)
        return p.returncode, [x for x in p.stdout.split("\n") if x.startswith("calls not followed: ")]


def python(n):
    files = {"m%d.py" % i: "from m%d import f%d as g\ndef f%d(x):\n    return g(x)\n" % (i + 1, i + 1, i) for i in range(n)}
    files["m%d.py" % n] = "import os\ndef f%d(x):\n    os.system('ping ' + x)\n" % n
    files["app.py"] = "from flask import Flask, request\nfrom m0 import f0\napp = Flask(__name__)\n@app.route('/a')\ndef a():\n    return f0(request.args['h'])\n"
    return files


def script(n):
    files = {"m%d.js" % i: "const n = require('./m%d');\nexports.f = (x) => n.f(x);\n" % (i + 1) for i in range(n)}
    files["m%d.js" % n] = "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.f = (x) => pool.query('SELECT * FROM u WHERE id = ' + x);\n"
    files["app.js"] = "const express = require('express');\nconst m = require('./m0');\nconst app = express();\napp.get('/a', (req, res) => { res.send(m.f(req.query.h)) });\n"
    return files


def rails(n):
    text = "class UController < ApplicationController\n  def index\n    step0(params[:q])\n  end\n"
    text += "".join("  def step%d(x)\n    step%d(x)\n  end\n" % (i, i + 1) for i in range(n))
    return {"u_controller.rb": text + "  def step%d(x)\n    User.where(\"a = '#{x}'\")\n  end\nend\n" % n}


for name, near, far in (("Python", python(4), python(6)), ("JavaScript", script(2), script(4)), ("Ruby", rails(2), rails(4))):
    a, b = said(near), said(far)
    report("%s: calls within reach fail the gate and nothing is said" % name, a == (1, []), a)
    report("%s: calls past it are said, and the gate is not failed for that" % name, b[0] == 0 and len(b[1]) == 1, b)

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
