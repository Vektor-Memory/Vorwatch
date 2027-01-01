"""Round 13 (part 1b): traced holes the HIGH gate passed at 283632a, a Java file that hid its whole content from the
Java reader without a word, and the safe twin of each case. Every case runs vorwatch ci --fail-on HIGH."""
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
        print("      " + str(detail)[:800])


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def ci(files):
    """(exit code, findings, log) of vorwatch ci --fail-on HIGH"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = [(e["sev"], e["tier"], os.path.basename(e["path"]), e["line"], e["what"]) for e in json.load(f)["findings"]]
        return p.returncode, found, p.stdout + p.stderr


def high(found):
    return [f for f in found if f[0] in ("HIGH", "CRITICAL") and f[1] == "default"]


NEST_CTL = ('import { Controller, Get, Param%s } from "@nestjs/common";\nimport { UsersService } from "./users.service";\n'
            '@Controller("users")\nexport class UsersController {\n  constructor(private readonly users: UsersService) {}\n'
            '  @Get(":id")\n  find(@Param("id"%s) id: %s) {\n    return this.users.lookup(id);\n  }\n}\n')
NEST_SVC = ('import { DataSource } from "typeorm";\nexport class UsersService {\n  constructor(private ds: DataSource) {}\n'
            '  lookup(id: %s) {\n    return this.ds.query(%s);\n  }\n}\n')
JS_APP = ('const express = require("express");\nconst db = require("./db");\nconst app = express();\n'
          'app.get("/u", async (req, res) => { res.json(await db.getUser(req.query.id)); });\n')
JS_DB = 'const mysql = require("mysql");\nconst pool = mysql.createPool({});\nexports.getUser = (id) => new Promise(r => pool.query(%s, (e, rows) => r(rows)));\n'
DJ_VIEW = ('from django.db import connection\nfrom django.http import HttpResponse\ndef u(request, name):\n'
           '    with connection.cursor() as c:\n        c.execute(%s)\n        return HttpResponse(str(c.fetchall()))\n')
JAVA_HEAD = ('import javax.servlet.http.*;\nclass A extends HttpServlet {\n  public void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {\n'
             '    String h = r.getParameter("h");\n%s\n  }\n%s\n}\n')
SPRING = ('package a;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.jdbc.core.JdbcTemplate;\n'
          '@RestController\npublic class UC {\n  private JdbcTemplate jdbc;\n  @PostMapping("/u")\n  public Object post(@RequestBody UserDto dto) {\n'
          '    return jdbc.queryForList(%s);\n  }\n}\n')
DTO = ('package a;\npublic class UserDto {\n  private String name;\n  private Long id;\n  public String getName() { return name; }\n'
       '  public Long getId() { return id; }\n  public String getClean() { return name.replaceAll("[^a-z]", ""); }\n}\n')

CASES = [
    # name, files, gate must fail
    ("nest controller @Param -> service query, text joined", {
        "src/users.controller.ts": NEST_CTL % ("", "", "string"),
        "src/users.service.ts": NEST_SVC % ("string", "\"SELECT * FROM users WHERE id = '\" + id + \"'\"")}, True),
    ("nest controller @Param -> service query, template", {
        "src/users.controller.ts": NEST_CTL % ("", "", "string"),
        "src/users.service.ts": NEST_SVC % ("string", "`SELECT * FROM users WHERE id = '${id}'`")}, True),
    ("safe twin: nest ParseIntPipe -> bound query", {
        "src/users.controller.ts": NEST_CTL % (", ParseIntPipe", ", ParseIntPipe", "number"),
        "src/users.service.ts": NEST_SVC % ("number", "\"SELECT * FROM users WHERE id = $1\", [id]")}, False),
    ("express -> helper whose query runs inside new Promise", {
        "app.js": JS_APP, "db.js": JS_DB % '"SELECT * FROM users WHERE id = " + id'}, True),
    ("safe twin: new Promise with a bound query", {
        "app.js": JS_APP, "db.js": JS_DB % '"SELECT * FROM users WHERE id = ?", [id]'}, False),
    ("django URL keyword argument into SQL", {
        "manage.py": "", "app/__init__.py": "",
        "app/urls.py": 'from django.urls import path\nfrom . import views\nurlpatterns = [path("u/<str:name>", views.u)]\n',
        "app/views.py": DJ_VIEW % "\"SELECT * FROM u WHERE n = '%s'\" % name"}, True),
    ("django class-based view keyword argument into a command", {
        "manage.py": "", "app/__init__.py": "",
        "app/urls.py": 'from django.urls import re_path\nfrom .views import P\nurlpatterns = [re_path(r"^p/(?P<host>.+)$", P.as_view())]\n',
        "app/views.py": 'import os\nfrom django.views import View\nfrom django.http import HttpResponse\nclass P(View):\n'
                        '    def get(self, request, host):\n        return HttpResponse(os.popen("ping -c1 " + host).read())\n'}, True),
    ("safe twin: django <int:name> joined into SQL", {
        "manage.py": "", "app/__init__.py": "",
        "app/urls.py": 'from django.urls import path\nfrom . import views\nurlpatterns = [path("u/<int:name>", views.u)]\n',
        "app/views.py": DJ_VIEW % '"SELECT * FROM u WHERE id = %d" % name'}, False),
    ("safe twin: django str argument, bound SQL", {
        "manage.py": "", "app/__init__.py": "",
        "app/urls.py": 'from django.urls import path\nfrom . import views\nurlpatterns = [path("u/<name>", views.u)]\n',
        "app/views.py": DJ_VIEW % '"SELECT * FROM u WHERE n = %s", [name]'}, False),
    ("safe twin: django helper taking request and a fixed table", {
        "manage.py": "", "app/__init__.py": "",
        "app/urls.py": 'from django.urls import path\nfrom . import views\nurlpatterns = [path("u", views.u)]\n',
        "app/views.py": 'from django.db import connection\nfrom django.http import HttpResponse\ndef rows(request, table):\n'
                        '    with connection.cursor() as c:\n        c.execute("SELECT * FROM " + table)\n        return c.fetchall()\n'
                        'def u(request):\n    return HttpResponse(str(rows(request, "users")))\n'}, False),
    ("java: a command hidden behind a \\u000a escape in a comment", {
        "A.java": JAVA_HEAD % ('    // note \\u000a Runtime.getRuntime().exec("sh -c ping " + h);', "")}, True),
    ("java 21: a type-pattern switch keeps the file readable", {
        "A.java": JAVA_HEAD % ('    Runtime.getRuntime().exec("sh -c ping " + h);',
                               "  static Object d(Number n) {\n    return switch (n) {\n      case null -> null;\n"
                               "      case Long l when l > 0 -> l;\n      case Integer i -> i;\n      default -> n;\n    };\n  }")}, True),
    ("spring @RequestBody dto.getName() into SQL", {
        "src/main/java/a/UC.java": SPRING % "\"SELECT * FROM users WHERE name = '\" + dto.getName() + \"'\"",
        "src/main/java/a/UserDto.java": DTO}, True),
    ("safe twin: dto.getId() is a Long", {
        "src/main/java/a/UC.java": SPRING % '"SELECT * FROM users WHERE id = " + dto.getId()',
        "src/main/java/a/UserDto.java": DTO}, False),
    ("safe twin: a getter that keeps only letters", {
        "src/main/java/a/UC.java": SPRING % "\"SELECT * FROM users WHERE name = '\" + dto.getClean() + \"'\"",
        "src/main/java/a/UserDto.java": DTO}, False),
    ("safe twin: dto.getName() as a bound argument", {
        "src/main/java/a/UC.java": SPRING % '"SELECT * FROM users WHERE name = ?", dto.getName()',
        "src/main/java/a/UserDto.java": DTO}, False),
]

for name, files, must_fail in CASES:
    code, found, log = ci(files)
    if must_fail:
        report(name, code == 1 and high(found), (code, found))
    else:
        report(name, code == 0 and not high(found), (code, found))

# a Java file the reader cannot parse (nesting deeper than it follows) is said, and the gate does not pass quietly
deep = JAVA_HEAD % ('    Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping " + h});',
                    "  int x = " + "(" * 300 + "1" + ")" * 300 + ";")
code, found, log = ci({"A.java": deep})
report("java file too deep for the reader: incomplete, not a quiet pass", code in (1, 3) and "could not be read" in log, (code, found, log[-600:]))

if failed:
    print("%d failed" % len(failed))
    sys.exit(1)
print("all passed")
