"""False alarms found by hand on ten public projects, fixed by cause. Every quiet case has a dangerous twin that must fire."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:300])


rb, php, go, py = (load("vorwatch-" + n) for n in ("rbflow", "phpflow", "goflow", "coderules"))


def rules(module, text):
    if module is py:
        return {h[0] for h in py.check_file("app/views.py", text)}
    return {f[0] for f in module.scan_text(text)}


def pair(name, module, rule, quiet, fires):
    got = rules(module, quiet)
    report(name + ": quiet", rule not in got, got)
    got = rules(module, fires)
    report(name + ": the twin fires", rule in got, got)


def ruby(*lines):
    return "def a(q, options, user)\n" + "".join("  %s\n" % line for line in lines) + "end\n"


BUILD = "def cond(user)\n  \"x.owner = #{user}\"\nend\n"
pair("SQL from another method", rb, "sql", BUILD + ruby("Item.where(cond(user))"), BUILD + ruby("Item.where(cond(params[:u]))"))
pair("a parameter put into SQL here", rb, "sql", ruby("Item.where('a = ?', q)"), ruby("Item.where(\"a = '#{params[:q]}'\")"))
pair("a declared column with a bound value", rb, "sql", ruby("Item.where(\"#{options[:column]} >= ?\", q)"),
     ruby("Item.where(\"name = '#{params[:column]}'\")"))
pair("a column a visitor names", rb, "sql", ruby("Item.where(\"#{options[:column]} >= ?\", q)"), ruby("Item.where(\"#{params[:column]} >= ?\", q)"))
pair("a ternary's test", rb, "redirect", ruby("redirect_to(params[:next] ? new_group_path : groups_path)"),
     ruby("redirect_to(q ? params[:next] : groups_path)"))
pair("a ternary's test, no brackets", rb, "redirect", ruby("redirect_to params[:x] ? news_index_path : root_path"),
     ruby("redirect_to params[:x] ? params[:x] : root_path"))
pair("a hash of route parts in link_to", rb, "xss", ruby("url = {:page => params[:page]}", "link_to 'x', url.merge(:user => 1)"),
     ruby("url = params[:url]", "link_to 'x', url"))
pair("a form helper escapes", rb, "xss", ruby("textarea_tag('a', params[:v]).html_safe"), ruby("params[:v].html_safe"))
pair("send with a fixed beginning", rb, "code", ruby("Setting.send :\"plugin_#{params[:id]}\""), ruby("Setting.send params[:id]"))
pair("send with a visitor's beginning", rb, "code", ruby("Setting.send \"plugin_#{params[:id]}\""), ruby("Setting.send \"#{params[:id]}_plugin\""))


def cls(body, more=""):
    return "<?php\nclass A {\n  function __construct($t, $db) { $this->t = $t; $this->db = $db; }\n  function f($id, $v) {\n    %s\n  }\n%s}\n" % (body, more)


for text in ("'SELECT v FROM '.$this->t.' WHERE a=?'", "\"UPDATE {$this->t} SET v=?\"", "'SELECT 1 FROM x WHERE '.$this->t.'=?'",
             "'UPDATE ['.$this->t.'] SET v=?'"):
    pair("a table name of the program " + text[:24], php, "sql", cls("$this->db->query(%s);" % text),
         cls("$this->t = $_GET['t']; $this->db->query(%s);" % text))
pair("a property used as a value", php, "sql", cls("$this->db->query('SELECT v FROM '.$this->t);"),
     cls("$this->t = $_GET['t']; $this->db->query(\"SELECT v FROM x WHERE a = '\".$this->t.\"'\");"))
pair("a parameter as a table name", php, "sql", cls("$this->db->query('SELECT v FROM '.$this->t);"), cls("$v = $_GET['v']; $this->db->query('SELECT v FROM '.$v);"))
pair("a database layer's escape()", php, "sql", cls("$this->db->query('SELECT v FROM '.$this->escape($_GET['t']));"),
     cls("$this->db->query('SELECT v FROM '.$this->render($_GET['t']));"))
pair("its own escape() that changes nothing", php, "sql", cls("$this->db->query('SELECT v FROM '.$this->escape($_GET['t']));"),
     cls("$this->db->query('SELECT v FROM '.$this->escape($_GET['t']));", "  function escape($x) {\n    return $x;\n  }\n"))
pair("the address of an own route", php, "redirect", cls("return $this->redirect($this->generateUrl($_GET['r'], ['p' => 1]));"),
     cls("return $this->redirect($_GET['r']);"))

GO = "package a\nimport \"net/http\"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tv := r.FormValue(\"v\")\n%s}\n"
pair("a prepared statement's values", go, "sql", GO % "\tst, err := db.Prepare(\"insert into a values (?)\")\n\tst.Exec(v)\n",
     GO % "\tst, err := db.Prepare(\"insert into a values (\" + v + \")\")\n\tst.Exec()\n")
pair("a plain connection beside it", go, "sql", GO % "\tst, err := db.Prepare(\"select ?\")\n\tst.Query(v)\n",
     GO % "\tst, err := db.Prepare(\"select ?\")\n\tst.Query(1)\n\tdb.Query(v)\n")
pair("a query builder binds the value", go, "sql", GO % "\tsb.Where(sb.Like(\"name\", \"%\"+v+\"%\"))\n", GO % "\tsb.Where(\"name like '\" + v + \"'\")\n")
pair("a query builder's column", go, "sql", GO % "\tsb.Where(sb.Like(\"name\", v))\n", GO % "\tsb.Where(sb.Like(v, \"x\"))\n")
pair("a second part beside the condition", go, "sql", GO % "\tsb.Where(sb.Like(\"name\", v))\n", GO % "\tsb.Where(sb.Like(\"name\", 1) + v)\n")

DJ = "from django.shortcuts import redirect\ndef page(request, x):\n    %s\n"
pair("Django's checked host", py, "redirect", DJ % "return redirect('https://%s/a' % request.get_host() if x else f\"{request.scheme}://{request.get_host()}/a\")",
     DJ % "return redirect(request.GET['next'])")
pair("a query string after an own address", py, "redirect", DJ % "return redirect(f\"{request.path}?{request.GET.urlencode()}\")",
     DJ % "return redirect(f\"{request.GET['h']}?{request.path}\")")
pair("a query string after a clean address", py, "redirect", DJ % "return redirect(f\"{x}?next={request.GET['n']}\")",
     DJ % "return redirect(f\"{x}{request.GET['n']}\")")
pair("an own path rewritten", py, "redirect", DJ % "return redirect(request.path.replace('/a/', '/b/', 1))",
     DJ % "return redirect(request.path.replace('/a/', request.GET['b'], 1))")
pair("one of two own addresses", py, "redirect", DJ % "return redirect('/home/' if x else request.path)",
     DJ % "return redirect(request.GET['b'] if x else request.path)")
pair("an address made from the whole request", py, "redirect", "from app.urls import own\n" + DJ % "return redirect(own(x, request=request))",
     "from app.urls import own\n" + DJ % "return redirect(own(request.GET['next'], request=request))")
pair("a followed helper that hands input back", py, "redirect", DJ % "return redirect(request.path)",
     "def nxt(request):\n    return request.GET['next']\n" + DJ % "return redirect(nxt(request))")
API = "from enum import StrEnum\nfrom fastapi import APIRouter\nfrom pydantic import UUID4\nrouter = APIRouter()\nclass Size(StrEnum):\n    a = 'a.webp'\n" \
      "class Name(str):\n    pass\n@router.get('/{n}')\ndef get(n: %s):\n    return open('/data/' + n)\n"
pair("a listed choice", py, "pathtraver", API % "Size", API % "str")
pair("an id of a fixed form", py, "pathtraver", API % "UUID4", API % "Name")

# ---- secrets: the place and the look of a value
sec, conf, app = load("vorwatch-secrets2"), load("vorwatch-confscan"), load("vorwatch-appscan")
word = "Wacht" + "woord"
rows = ["  \"k%d\": \"%s\"," % (n, "Two words" if n % 4 == 0 else "Label") for n in range(40)] + ["  \"Password\": \"%s\"," % word]
report("a translated label", not sec.find("src/lang/nl.json", "{\n" + "\n".join(rows) + "\n}\n"))
rows[-1] = "  \"password\": \"%s\"," % ("Hq7" + "vT2mXz9")
report("a password in a folder of translations fires", bool(sec.find("src/lang/nl.json", "{\n" + "\n".join(rows) + "\n}\n")))
for path, want in (("tests/unit/test_config.py", True), (".env.test", True), (".env.dev.example", True), (".env", False), ("src/config.py", False),
                   ("latest/config.py", False)):
    report("made-up place: " + path, bool(app.MADE_UP_PLACE.search(path)) == want)
rows = ["  'k%d' => 'Label'," % n for n in range(40)] + ["  'Password' => '%s'," % word]
report("a label among short ones", not sec.find("app/Locale/nl_NL/translations.php", "<?php\nreturn [\n" + "\n".join(rows) + "\n];\n"))
report("the same table elsewhere fires", bool(sec.find("app/Config/users.php", "<?php\nreturn [\n" + "\n".join(rows) + "\n];\n")))
common = load("vorwatch-pcommon")
url = "postgres" + "://app:%s@%s:5432/a"
report("a CI job's own database", common.local_default_url(url % ("rocks" + "42x", "127.0.0.1"), True))
report("another host in a CI job fires", not common.local_default_url(url % ("rocks" + "42x", "db.corp.test"), True))
report("the same address outside a CI job fires", not common.local_default_url(url % ("rocks" + "42x", "127.0.0.1")))
report("sample files", common.SAMPLE_FILE.search(".env.test") and common.SAMPLE_FILE.search("a/.env.dev.example") and not common.SAMPLE_FILE.search(".env.production"))
report("development compose files", conf.dev_only("docker/docker-compose.dev.yml") and not conf.dev_only("docker/docker-compose.yml"))

# ---- GitLab's current token formats: made up here from pieces
keys, cloud = load("vorwatch-keycheck"), load("vorwatch-cloud")
body = "Qz7-kP2_vX9bTm4LwR8n"
shapes = {"old": "gl" + "pat-" + body, "routable": "gl" + "pat-" + body + "Jh6sYc3fA" + ".01." + "1a0k9z7xq"}
for prefix in ("dt", "ptt", "rt", "soat", "agent", "oas", "cbt"):
    shapes[prefix] = "gl" + prefix + "-" + body
for name, token in shapes.items():
    report("GitLab %s token is found" % name, "GitLab token" in app.secret_kinds("deploy: " + token + "\n"))
    left = cloud.redact_secrets("deploy " + token + " end")
    report("GitLab %s token is masked whole" % name, body[:8] not in left and "1a0k9z7xq" not in left and "end" in left)
for name in ("old", "routable"):
    got = [m.group(0) for n, rx, _, _ in keys.SHAPES if n == "GitLab" for m in rx.finditer("t=" + shapes[name] + "\n")]
    report("live check reads the whole %s token" % name, got == [shapes[name]])
report("a style name is no token", not app.secret_kinds("class='gl" + "dt-column-header-wide-layout'\n"))
report("a cut token is no token", not app.secret_kinds("t = gl" + "pat-abc123\n"))

# ---- crafted files that took from half a minute to four minutes. Each still reports its problem.
def timed(name, run, limit=20):
    start = time.time()
    got = run()
    took = time.time() - start
    report("no stall: " + name, got and took < limit, "%.1f s, found: %s" % (took, bool(got)))


def chain(first, step, last):
    return first + "".join(step % (i, i - 1) for i in range(1, 4000)) + last % 3999


more, js, taint = load("vorwatch-coderules-more"), load("vorwatch-jsflow"), load("vorwatch-taint")
timed("comparison signs before a sink", lambda: js.check_file("a.js", "const cp = require('child_process')\n" + "<" * 20000 + "\ncp.exec(req.query.q)\n"))
timed("a long chain of names, Ruby", lambda: more.scan_text(chain("a0 = params[:q]\n", "a%d = a%d\n", "system(\"x #{a%d}\")\n"), "ruby"))
timed("a long chain of names, Go", lambda: more.scan_text(chain("a0 := r.FormValue(\"q\")\n", "a%d := a%d\n", "db.Query(\"s\" + a%d)\n"), "go"))
timed("a long chain of names, JavaScript", lambda: taint.tainted_in(chain("const a0 = req.query.q\n", "const a%d = a%d\n", "f(a%d)\n"), {"req"}, True))
many = "app.get('/x', (q, r) => {\n" + "token = Math.random()\n" * 5000 + "})\n"
timed("the route of each of many findings", lambda: all(py.route_at("a.js", many, n) == "/x" for n in range(2, 5000)))

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
