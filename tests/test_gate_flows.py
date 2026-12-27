"""Request input that reaches a risky call through a helper, a route's parameter, a controller or a remote call fails
--fail-on HIGH; the same shape with a check or a number does not. The first eleven cases are an outside tester's."""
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


GATE = {
    "py same-file helper, path traversal": {"a.py":'from flask import Flask, request\napp = Flask(__name__)\ndef read(n):\n    return open("/srv/data/" + n).read()\n@app.route("/a")\ndef a():\n    return read(request.args["n"])\n'},
    "py direct path traversal (control)": {"a.py":'from flask import Flask, request\napp = Flask(__name__)\n@app.route("/a")\ndef a():\n    return open("/srv/data/" + request.args["n"]).read()\n'},
    "laravel route param SQL": {"app/Http/Controllers/U.php":'<?php\nuse Illuminate\\Support\\Facades\\DB;\nclass U extends Controller {\n  public function show($id) {\n    return DB::select("SELECT * FROM u WHERE id = $id");\n  }\n}\n', "routes/web.php":"<?php\nRoute::get('/u/{id}', [U::class, 'show']);\n"},
    "symfony route param SQL": {"C.php":'<?php\nclass C {\n  #[Route("/u/{id}")]\n  public function show(string $id, Connection $db) {\n    $db->executeQuery("SELECT * FROM u WHERE id = \'$id\'");\n  }\n}\n'},
    "rails controller->model SQL": {"app/controllers/u_controller.rb":'class UController < ApplicationController\n  def index\n    User.search(params[:q])\n  end\nend\n', "app/models/user.rb":'class User < ApplicationRecord\n  def self.search(q)\n    where("name LIKE \'%#{q}%\'")\n  end\nend\n'},
    "go gin handler->repo SQL": {"a.go":'package a\nfunc h(c *gin.Context) {\n\trepo.Find(c.Param("id"))\n}\n', "repo.go":'package a\nfunc (r *Repo) Find(id string) {\n\tr.db.Query("SELECT * FROM u WHERE id = \'" + id + "\'")\n}\n'},
    "go grpc handler SQL": {"s.go":'package a\nfunc (s *Server) Get(ctx context.Context, req *pb.GetRequest) (*pb.User, error) {\n\ts.db.QueryRow("SELECT * FROM u WHERE id = \'" + req.Id + "\'")\n\treturn nil, nil\n}\n'},
    "go JSON body struct SQL": {"s.go":'package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tvar in Input\n\tjson.NewDecoder(r.Body).Decode(&in)\n\tdb.Query("SELECT * FROM u WHERE n = \'" + in.Name + "\'")\n}\n'},
    "aws lambda python SQL": {"h.py":'def handler(event, context):\n    n = event["queryStringParameters"]["n"]\n    cur.execute("SELECT * FROM u WHERE n = \'" + n + "\'")\n'},
    "fastapi param -> service path": {"m.py":'from fastapi import FastAPI\nfrom svc import load\napp = FastAPI()\n@app.get("/f")\ndef f(name: str):\n    return load(name)\n', "svc.py":'def load(name):\n    return open("/data/" + name).read()\n'},
    "django view -> helper XSS+path": {"views.py":'from django.http import HttpResponse\nfrom util import load\ndef v(request):\n    return HttpResponse(load(request.GET.get("f")))\n', "util.py":'def load(f):\n    return open("/d/" + f).read()\n'},
}
for name, files in GATE.items():
    code, found = ci(files)
    report("the gate fails: " + name, code == 1 and any(f[0] == "HIGH" and f[1] == "default" for f in found), (code, found))

# ---------------------------------------------------------------- Python: handed on as it was sent, or looked at on the way

F = 'from flask import Flask, request, abort\nimport os\napp = Flask(__name__)\nOK = load_names()\n'


def one(helper, body, imports=""):
    return {"a.py": F + imports + helper + '@app.route("/a")\ndef a():\n' + body}


H = 'def read(n):\n    return open("/srv/data/" + n).read()\n'
PYTHON = (
    ("plain", one(H, '    return read(request.args["n"])\n'), True),
    ("get and variable", one(H, '    n = request.args.get("n", "")\n    if not n:\n        abort(400)\n    return read(n)\n'), True),
    ("join, exists", one('def read(n):\n    p = os.path.join("/srv", n)\n    if not os.path.exists(p):\n        abort(404)\n    return open(p).read()\n', '    return read(request.args.get("n"))\n'), True),
    ("f-string, two deep", one(H + 'def mid(n):\n    app.logger.info("read %s", n)\n    return read(f"x/{n}")\n', '    return mid(request.form["n"])\n'), True),
    ("key in request.args", one(H, '    if "n" not in request.args:\n        abort(400)\n    return read(request.args["n"])\n'), True),
    ("path route", {"a.py":  F + H + '@app.route("/a/<path:n>")\ndef a(n):\n    return read(n)\n'}, True),
    ("caller checks membership", one(H, '    n = request.args["n"]\n    if n not in OK:\n        abort(404)\n    return read(n)\n'), False),
    ("caller checks key directly", one(H, '    if request.args["n"] not in OK:\n        abort(404)\n    return read(request.args["n"])\n'), False),
    ("caller calls a validator", one(H, '    n = request.args["n"]\n    validate(n)\n    return read(n)\n'), False),
    ("looked up first", one(H, '    n = request.args["n"]\n    doc = Doc.get_or_404(n)\n    return read(n)\n'), False),
    ("helper tests", one('def read(n):\n    if not allowed(n):\n        abort(403)\n    return open("/srv/" + n).read()\n', '    return read(request.args["n"])\n'), False),
    ("helper realpath", one('def read(n):\n    p = os.path.realpath(os.path.join("/srv", n))\n    if os.path.commonpath([p, "/srv"]) != "/srv":\n        abort(403)\n    return open(p).read()\n', '    return read(request.args["n"])\n'), False),
    ("relative_to", one('from pathlib import Path\ndef read(n):\n    p = Path("/srv") / n\n    p.resolve().relative_to("/srv")\n    return open(p).read()\n', '    return read(request.args["n"])\n'), False),
    ("cleaned", one('def read(n):\n    n = clean(n)\n    return open("/srv/" + n).read()\n', '    return read(request.args["n"])\n'), False),
    ("parts tested", one('def read(n):\n    parts = n.split("/")\n    if ".." in parts:\n        abort(403)\n    return open("/srv/" + n).read()\n', '    return read(request.args["n"])\n'), False),
    ("if-expression", one(H, '    n = request.args["n"]\n    return read(n) if n in OK else abort(404)\n'), False),
    ("number", one(H, '    return read(str(int(request.args["n"])))\n'), False),
    ("typed get", one(H, '    return read(str(request.args.get("n", type=int)))\n'), False),
    ("plain route part", {"a.py": F + H + '@app.route("/a/<n>")\ndef a(n):\n    return read(n)\n'}, False),
    ("fastapi pattern", {"m.py": 'from fastapi import FastAPI, Query\nfrom svc import load\napp = FastAPI()\n@app.get("/f")\ndef f(name: str = Query(pattern="^[a-z]+$")):\n    return load(name)\n', "svc.py": 'def load(name):\n    return open("/data/" + name).read()\n'}, False),
    ("try int", one(H, '    n = request.args["n"]\n    try:\n        int(n)\n    except ValueError:\n        abort(400)\n    return read(n)\n'), False),
)
taint = load("vorwatch-taint")
for name, files, want in PYTHON:
    with tempfile.TemporaryDirectory() as root:
        write(root, files)
        found = taint.scan(root)[0]
    got = any(rule == "pathtraver" and getattr(chain, "asis", False) for _, _, rule, chain in found)
    report("Python path through a helper, %s: %s" % (name, "default tier" if want else "not"), got == want, found)

rules = load("vorwatch-coderules")
RUN = '    cur.execute("SELECT * FROM u WHERE n = \'" + n + "\'")\n'
for name, text, want in (
        ("get with a default", 'def lambda_handler(event, context):\n    n = event.get("queryStringParameters", {}).get("n")\n', True),
        ("any function name", 'def main(event, context):\n    p = event.get("queryStringParameters") or {}\n    n = p.get("n")\n', True),
        ("the body", 'import json\ndef create(event, _):\n    n = json.loads(event["body"])["n"]\n', True),
        ("a number", 'def h(event, context):\n    n = int(event["queryStringParameters"]["n"])\n', False),
        ("a queue message", 'def h(event, context):\n    n = event["Records"][0]["s3"]\n', False)):
    got = rules.py_flows(text + RUN)
    report("AWS Lambda, %s: %s" % (name, want), any(r == "sqli" for r, _, _ in got) == want, got)

# ---------------------------------------------------------------- PHP, Go and Ruby

flows = {ext: load("vorwatch-" + name) for ext, name in ((".php", "phpflow"), (".go", "goflow"), (".rb", "rbflow"))}


def traced(files):
    """True when request input is traced to a database query"""
    with tempfile.TemporaryDirectory() as root:
        write(root, files)
        module = next(m for ext, m in flows.items() if any(f.endswith(ext) for f in files))
        flow, found = module.Flow(module.Project(root)), set()
        for rel, text in files.items():
            found |= flow.scan_file(os.path.join(root, rel), text)
        return any(rule == "sql" for rule, _, _ in found)


def laravel(routes, head="$id", name="$id", method="show", space="App\\Http\\Controllers"):
    return {"routes/web.php": "<?php\n" + routes, "app/Http/Controllers/U.php": "<?php\nnamespace %s;\nclass U extends Controller {\n  public function %s(%s) {\n"
            "    return DB::select(\"SELECT * FROM u WHERE id = '%s'\");\n  }\n}\n" % (space, method, head, name)}


def symfony(route, head="string $id", above=""):
    return {"C.php": "<?php\n%sclass C {\n  %s\n  public function show(%s, Connection $db) {\n    $db->executeQuery(\"SELECT * FROM u WHERE id = '$id'\");\n  }\n}\n"
            % (above, route, head)}


def rpc(head, use='req.Id', extra=""):
    return {"s.go": "package a\n%sfunc %s {\n\ts.db.QueryRow(\"SELECT * FROM u WHERE id = '\" + %s + \"'\")\n\treturn nil, nil\n}\n" % (extra, head, use)}


USE = "use App\\Http\\Controllers\\U;\n"
for name, files, want in (
        ("Laravel: the old text form", laravel("Route::get('/u/{id}', 'U@show');\n"), True),
        ("Laravel: a controller group", laravel("Route::controller(U::class)->group(function () {\n  Route::get('/u/{id}', 'show');\n});\n"), True),
        ("Laravel: a resource", laravel("Route::apiResource('u', U::class);\n", "Request $request, $id", method="update"), True),
        ("Laravel: filled by place", laravel("Route::get('/u/{user}', [U::class, 'show']);\n"), True),
        ("Laravel: a number type", laravel("Route::get('/u/{id}', [U::class, 'show']);\n", "int $id"), False),
        ("Laravel: whereNumber", laravel("Route::get('/u/{id}', [U::class, 'show'])->whereNumber('id');\n"), False),
        ("Laravel: where with digits", laravel("Route::get('/u/{id}', [U::class, 'show'])->where('id', '[0-9]+');\n"), False),
        ("Laravel: where with anything", laravel("Route::get('/u/{id}', [U::class, 'show'])->where('id', '.*');\n"), True),
        ("Laravel: another class of that name", laravel("use App\\Http\\Controllers\\Admin\\U;\nRoute::get('/u/{id}', [U::class, 'show']);\n"), False),
        ("Laravel: the class as imported", laravel(USE + "Route::get('/u/{id}', [U::class, 'show']);\n"), True),
        ("Laravel: a method no route names", laravel(USE + "Route::get('/u/{id}', [U::class, 'show']);\n", method="find"), False),
        ("Symfony: digits in the route", symfony('#[Route("/u/{id<\\d+>}")]'), False),
        ("Symfony: digits in requirements", symfony("#[Route('/u/{id}', requirements: ['id' => '\\d+'])]"), False),
        ("Symfony: a comment annotation", symfony('/** @Route("/u/{id}") */'), True),
        ("Symfony: a part named on the class", symfony("#[Route('/show')]", above="#[Route('/u/{id}')]\n"), True),
        ("Symfony: a parameter the route does not have", symfony("#[Route('/u/{slug}')]"), False),
        ("Symfony: no route", symfony(""), False),
        ("gRPC: a getter", rpc("(s *Server) Get(ctx context.Context, req *pb.GetRequest) (*pb.User, error)", "req.GetId()"), True),
        ("gRPC: another package name", rpc("(s *Server) Get(ctx context.Context, in *userv1.GetRequest) (*userv1.User, error)", "in.Id",
                                           'import "google.golang.org/grpc"\n'), True),
        ("Connect", rpc("(s *Server) Get(ctx context.Context, req *connect.Request[pb.GetRequest]) (*connect.Response[pb.User], error)", "req.Msg.Id"), True),
        ("gRPC: a client", rpc("(s *Client) Get(ctx context.Context, req *pb.GetRequest, o ...grpc.CallOption) (*pb.User, error)"), False),
        ("gRPC: a number", rpc("(s *Server) Get(ctx context.Context, req *pb.GetRequest) (*pb.User, error)", 'fmt.Sprintf("%d", req.Id)'), False),
        ("Go: a repository's own type", rpc("(s *Repo) Get(ctx context.Context, req *model.User) (*model.User, error)"), False),
        ("Rails: a number", {"app/controllers/u_controller.rb": "class UController < ApplicationController\n  def index\n    User.search(params[:q].to_i)\n  end\nend\n",
                             "app/models/user.rb": "class User < ApplicationRecord\n  def self.search(q)\n    where(\"name LIKE '%#{q}%'\")\n  end\nend\n"}, False)):
    got = traced(files)
    report("%s: %s" % (name, "traced" if want else "not traced"), got == want, files)

# ---------------------------------------------------------------- settings that may be left out

app = load("vorwatch-appscan")
for name, path, text, want in (
        ("None written out", "a.py", 'P = os.getenv("DB_PASSWORD", None)\n', [("DB_PASSWORD", app.NAMED_NONE)]),
        ("None on its own line", "a.py", 'P = os.environ.get(\n    "DB_PASSWORD",\n    None,\n)\n', [("DB_PASSWORD", app.NAMED_NONE)]),
        ("no fallback", "a.py", 'P = os.getenv("DB_PASSWORD")\n', [("DB_PASSWORD", app.NO)]),
        ("an empty text", "a.py", 'P = os.getenv("DB_PASSWORD", "")\n', [("DB_PASSWORD", app.NO)]),
        ("a value", "a.py", 'P = os.getenv("DB_PASSWORD", "x")\n', [("DB_PASSWORD", app.YES)]),
        ("null in JavaScript", "a.js", "const p = process.env.DB_PASSWORD ?? null;\n", [("DB_PASSWORD", app.NAMED_NONE)])):
    got = list(app.code_reads(path, text))
    report("setting, " + name, got == want, got)
for name, second, want in (("optional everywhere", 'os.getenv("DB_PASSWORD", None)', "LOW"), ("also read with no fallback", 'os.environ["DB_PASSWORD"]', "HIGH")):
    code, found = ci({".env": "PORT=1\n", "requirements.txt": "x==1\n", "a.py": 'import os\nP = os.getenv("DB_PASSWORD", None)\nQ = %s\n' % second})
    got = [f[0] for f in found if "DB_PASSWORD" in f[4]]
    report("a secret that is %s: %s" % (name, want), got == [want], found)

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
