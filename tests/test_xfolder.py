"""Java, Kotlin, C#, Rust, Swift and Scala: request input is followed from a controller to a helper in another folder of
the project, and only to the one the calling file means. Each language has vulnerable cases (1) and safe twins (0): the
query is fixed or bound, the value is a number, the class of the same name is another one, or the type is a library's."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []
os.environ["VORWATCH_APP_JOBS"] = "1"       # no worker processes: nothing to wait for at the end


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:600])


loader = importlib.machinery.SourceFileLoader("vwappscan", os.path.join(BIN, "vorwatch-appscan"))
app = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwappscan", loader))
loader.exec_module(app)


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def sql(files, rule="-sql]"):
    """(findings of one rule, database by default; errors; seconds) of the code check"""
    with tempfile.TemporaryDirectory() as root:
        write(root, files)
        scan, began = app.Scan(300, 200000), time.monotonic()
        app.check_more(scan, [root])
        scan.cache.stop()
        return [f for f in scan.finds if rule in f[3]], scan.errors, time.monotonic() - began


SPR = "import org.springframework.web.bind.annotation.*;\n"
JC = "package a.web;\n" + SPR + "import a.core.%s;\n@RestController\npublic class C {\n  private final %s s;\n  public C(%s s) { this.s = s; }\n  @GetMapping(\"/u\")\n  public Object h(@RequestParam String q) { return s.%s(%s); }\n}\n"


def j(t, m="lookup", a="q"):
    return JC % (t, t, t, m, a)


JREPO = "package a.%s;\nimport java.sql.*;\npublic class Users {\n  private Connection db;\n  public Object lookup(String q) throws Exception {\n    return db.createStatement().executeQuery(\"select * from u where n = '\" + q + \"'\");\n  }\n}\n"
JSAFE = "package a.%s;\nimport java.sql.*;\npublic class Users {\n  private Connection db;\n  public Object lookup(String q) throws Exception {\n    PreparedStatement p = db.prepareStatement(\"select * from u where n = ?\");\n    p.setString(1, q);\n    return p.executeQuery();\n  }\n}\n"
W = "web/src/main/java/a/web/C.java"
KC = "package a.web\nimport org.springframework.web.bind.annotation.*\nimport a.core.Users\n@RestController\nclass C(private val s: Users) {\n  @GetMapping(\"/u\")\n  fun h(@RequestParam q: String): Any {\n    return s.lookup(%s)\n  }\n}\n"
KR = "package a.%s\nclass Users(private val db: Connection) {\n  fun lookup(q: String): Any {\n    return db.createStatement().executeQuery(%s)\n  }\n}\n"
KBAD, KOK = '"select * from u where n = \'$q\'"', '"select 1"'
CSC = "using Microsoft.AspNetCore.Mvc;\nusing A.Core;\nnamespace A.Web {\n  [ApiController]\n  public class UController : ControllerBase {\n    private readonly Users _s;\n    public UController(Users s) { _s = s; }\n    [HttpGet(\"/u\")]\n    public object Get(string q) { return _s.Lookup(%s); }\n  }\n}\n"
CSR = "using System.Data.SqlClient;\nnamespace A.%s {\n  public class Users {\n    private SqlConnection db;\n    public object Lookup(string q) {\n      var c = new SqlCommand(%s, db);\n      return c.ExecuteReader();\n    }\n  }\n}\n"
CSBAD, CSOK = '"select * from u where n = \'" + q + "\'"', '"select 1"'
RC = "use axum::extract::Query;\nuse crate::core::users;\npub async fn h(Query(p): Query<Params>) -> String {\n    %s\n}\n"
RR = "pub async fn lookup_user(q: &str) -> String {\n    sqlx::query(%s).execute(&pool).await\n}\n"
RBAD, ROK = "&format!(\"select * from u where n = '{}'\", q)", "\"select 1\""
SC = "import Vapor\nstruct C {\n  let users: Users\n  func h(req: Request) async throws -> Response {\n    let q = req.query[String.self, at: \"q\"]!\n    return try await users.lookup(%s)\n  }\n}\n"
SR = "import SQLite3\nstruct Users {\n  func lookup(_ q: String) async throws -> Response {\n    let s = \"select * from u where n = '\\(q)'\"\n    sqlite3_exec(db, %s, nil, nil, nil)\n  }\n}\n"
LC = "package controllers\nimport core.Users\nclass C(users: Users) extends Controller {\n  def h(name: String) = Action { implicit request =>\n    val q = request.getQueryString(\"q\").getOrElse(\"\")\n    Ok(users.lookup(%s))\n  }\n}\n"
LR = "package %s\nclass Users(st: Statement) {\n  def lookup(q: String): String = {\n    st.executeQuery(%s)\n  }\n}\n"
LBAD, LOK = "s\"select * from u where n = '$q'\"", '"select 1"'
CASES = {
 "java": {"class": ({W: j("Users"), "core/src/main/java/a/core/Users.java": JREPO % "core"}, 1),
          "iface": ({W: j("UserApi"), "core/src/main/java/a/core/UserApi.java": "package a.core;\npublic interface UserApi { Object lookup(String q); }\n", "impl/src/main/java/a/db/Users.java": (JREPO % "db").replace("class Users", "class Users implements a.core.UserApi")}, 1),
          "bound": ({W: j("Users"), "core/src/main/java/a/core/Users.java": JSAFE % "core"}, 0),
          "number": ({W: j("Users", a="String.valueOf(Integer.parseInt(q))"), "core/src/main/java/a/core/Users.java": JREPO % "core"}, 0),
          "other": ({W: j("Users"), "core/src/main/java/a/core/Users.java": JSAFE % "core", "aa/src/main/java/a/old/Users.java": JREPO % "old"}, 0),
          "lib": ({W: j("Users"), "aa/src/main/java/a/old/Users.java": JREPO % "old"}, 0)},
 "kotlin": {"class": ({"web/C.kt": KC % "q", "core/Users.kt": KR % ("core", KBAD)}, 1),
          "top": ({"web/C.kt": KC.replace("s.lookup", "lookupUser").replace("a.core.Users", "a.core.lookupUser") % "q", "core/Users.kt": "package a.core\nfun lookupUser(q: String): Any {\n    return db.executeQuery(%s)\n}\n" % KBAD}, 1),
          "iface": ({"web/C.kt": KC % "q", "core/Users.kt": "package a.core\ninterface Users {\n  fun lookup(q: String): Any\n}\n", "db/SqlUsers.kt": (KR % ("db", KBAD)).replace("package a.db", "package a.db\nimport a.core.Users").replace("class Users(private val db: Connection)", "class SqlUsers(private val db: Connection) : Users")}, 1),
          "bound": ({"web/C.kt": KC % "q", "core/Users.kt": KR % ("core", KOK)}, 0),
          "number": ({"web/C.kt": KC % "q.toInt()", "core/Users.kt": KR % ("core", KBAD)}, 0),
          "other": ({"web/C.kt": KC % "q", "core/Users.kt": KR % ("core", KOK), "aa/Users.kt": KR % ("old", KBAD)}, 0),
          "lib": ({"web/C.kt": KC.replace("a.core.Users", "org.lib.Client").replace("Users", "Client") % "q", "aa/Users.kt": KR % ("old", KBAD)}, 0),
          "barelib": ({"web/C.kt": KC.replace("s.lookup", "lookup") % "q", "aa/Users.kt": KR % ("old", KBAD)}, 0)},
 "csharp": {"class": ({"Web/UController.cs": CSC % "q", "Core/Users.cs": CSR % ("Core", CSBAD)}, 1),
          "iface": ({"Web/UController.cs": (CSC % "q").replace("Users", "IUsers"), "Core/IUsers.cs": "namespace A.Core { public interface IUsers { object Lookup(string q); } }\n", "Db/Users.cs": (CSR % ("Db", CSBAD)).replace("namespace", "using A.Core;\nnamespace").replace("class Users", "class Users : IUsers")}, 1),
          "bound": ({"Web/UController.cs": CSC % "q", "Core/Users.cs": CSR % ("Core", CSOK)}, 0),
          "number": ({"Web/UController.cs": CSC % "int.Parse(q).ToString()", "Core/Users.cs": CSR % ("Core", CSBAD)}, 0),
          "other": ({"Web/UController.cs": CSC % "q", "Core/Users.cs": CSR % ("Core", CSOK), "Aa/Users.cs": CSR % ("Old", CSBAD)}, 0),
          "lib": ({"Web/UController.cs": CSC % "q", "Aa/Users.cs": CSR % ("Old", CSBAD)}, 0)},
 "rust": {"module": ({"src/web/h.rs": RC % "users::lookup_user(&p.q).await", "src/core/users.rs": RR % RBAD}, 1),
          "common": ({"src/web/h.rs": RC % "users::find(&p.q).await", "src/core/users.rs": (RR % RBAD).replace("lookup_user", "find"), "src/core/teams.rs": (RR % ROK).replace("lookup_user", "find")}, 1),
          "use": ({"src/web/h.rs": (RC % "lookup_user(&p.q).await").replace("core::users", "core::users::lookup_user"), "src/core/users.rs": RR % RBAD}, 1),
          "type": ({"src/web/h.rs": (RC % "User::lookup(&p.q).await").replace("core::users", "core::User"), "src/core/user.rs": "impl User {\n" + (RR % RBAD).replace("lookup_user", "lookup") + "}\n"}, 1),
          "bound": ({"src/web/h.rs": RC % "users::lookup_user(&p.q).await", "src/core/users.rs": RR % ROK}, 0),
          "number": ({"src/web/h.rs": RC % "let n: i64 = p.q.parse()?;\n    users::lookup_user(&n.to_string()).await", "src/core/users.rs": RR % RBAD}, 0),
          "other": ({"src/web/h.rs": RC % "users::find(&p.q).await", "src/core/users.rs": (RR % ROK).replace("lookup_user", "find"), "src/aa/teams.rs": (RR % RBAD).replace("lookup_user", "find")}, 0),
          "lib": ({"src/web/h.rs": (RC % "remote.lookup_user(&p.q).await").replace("use crate::core::users;\n", ""), "src/aa/teams.rs": "impl Teams {\n" + (RR % RBAD).replace("(q", "(&self, q") + "}\n"}, 0)},
 "swift": {"class": ({"Sources/App/Web/C.swift": SC % "q", "Sources/App/Core/Users.swift": SR % "s"}, 1),
          "top": ({"Sources/App/Web/C.swift": SC.replace("users.lookup", "lookupUser") % "q", "Sources/App/Core/Users.swift": "import SQLite3\nfunc lookupUser(_ q: String) async throws -> Response {\n    sqlite3_exec(db, \"select * from u where n = '\\(q)'\", nil, nil, nil)\n}\n"}, 1),
          "bound": ({"Sources/App/Web/C.swift": SC % "q", "Sources/App/Core/Users.swift": SR % '"select 1"'}, 0),
          "number": ({"Sources/App/Web/C.swift": SC % "Int(q)", "Sources/App/Core/Users.swift": SR % "s"}, 0),
          "other": ({"Sources/App/Web/C.swift": SC % "q", "Sources/App/Core/Users.swift": SR % '"select 1"', "Sources/App/Aa/Teams.swift": (SR % "s").replace("Users", "Teams")}, 0),
          "lib": ({"Sources/App/Web/C.swift": SC.replace("Users", "HTTPClient") % "q", "Sources/App/Aa/Teams.swift": (SR % "s").replace("Users", "Teams")}, 0)},
 "scala": {"class": ({"app/controllers/C.scala": LC % "q", "app/core/Users.scala": LR % ("core", LBAD)}, 1),
          "object": ({"app/controllers/C.scala": (LC % "q").replace("users.lookup", "Users.lookup"), "app/core/Users.scala": (LR % ("core", LBAD)).replace("class Users(st: Statement)", "object Users")}, 1),
          "bound": ({"app/controllers/C.scala": LC % "q", "app/core/Users.scala": LR % ("core", LOK)}, 0),
          "number": ({"app/controllers/C.scala": LC % "q.toInt.toString", "app/core/Users.scala": LR % ("core", LBAD)}, 0),
          "other": ({"app/controllers/C.scala": LC % "q", "app/core/Users.scala": LR % ("core", LOK), "app/aa/Users.scala": LR % ("aa", LBAD)}, 0),
          "lib": ({"app/controllers/C.scala": (LC % "q").replace("Users", "WSClient").replace("core.", "play.api."), "app/aa/Teams.scala": (LR % ("aa", LBAD)).replace("Users", "Teams")}, 0)},
}

JX, KX = CASES["java"]["class"][0], CASES["kotlin"]["class"][0]
HELPER = "core/src/main/java/a/core/Users.java"
BAD, OK = CSBAD, CSOK
TWO = "package a.core;\nimport java.sql.*;\npublic class Users {\n  private Connection db;\n  public Object lookup(String q) throws Exception { return db.createStatement().executeQuery(%s); }\n  public Object lookup(java.nio.file.Path q) throws Exception { return db.createStatement().executeQuery(%s); }\n}\n"
CASES["java"]["overload that takes the text"] = ({W: j("Users"), HELPER: TWO % (BAD, OK)}, 1)
CASES["java"]["overload for another type"] = ({W: j("Users"), HELPER: TWO % (OK, BAD)}, 0)
CASES["java"]["two programs side by side"] = ({"one/pom.xml": "<project/>", "one/" + W: j("Users"), "two/pom.xml": "<project/>",
                                               "two/src/a/core/Users.java": JREPO % "core"}, 0)
CASES["java"]["modules of one build"] = (dict(JX, **{"pom.xml": "<project/>", "web/pom.xml": "<project/>", "core/pom.xml": "<project/>"}), 1)
CASES["kotlin"]["modules of one build"] = (dict(KX, **{"settings.gradle.kts": "", "web/build.gradle.kts": "", "core/build.gradle.kts": ""}), 1)
CASES["kotlin"]["method of a base class"] = ({"web/C.kt": (KC % "q").replace("s.lookup", "lookup").replace("(private val s: Users)", " : Users()"), "core/Users.kt": KR % ("core", KBAD)}, 1)
BASE = "package a.web\nimport a.core.Users\nabstract class Base : Users()\n"
CASES["kotlin"]["method two base classes up, among other files"] = (dict({"web/C.kt": (KC % "q").replace("s.lookup", "lookup").replace("(private val s: Users)", " : Base()"), "web/Base.kt": BASE,
                                                      "core/Users.kt": KR % ("core", KBAD)}, **{"core/A%d.kt" % i: "package a.core\nclass A%d : Users()\n" % i for i in range(5)}), 1)
# the visitor's id picks a stored record; what is in the record is not his. The lookup's own query still counts
KREC = (KC % "bookRepository.findByIdOrNull(q)").replace("val s: Users", "val s: Users, private val bookRepository: BookRepository")
CASES["kotlin"]["stored record found by an id"] = ({"web/C.kt": KREC, "core/Users.kt": KR % ("core", KBAD)}, 0)
CASES["kotlin"]["lookup that builds its own query"] = ({"web/C.kt": (KC % "q").replace("s.lookup", "userDao.findById").replace("val s: Users", "val userDao: Users"),
                                                       "core/Users.kt": (KR % ("core", KBAD)).replace("fun lookup", "fun findById")}, 1)
JREC = j("Users", a="bookRepository.findById(q)").replace("  private final", "  private BookRepository bookRepository;\n  private final", 1)
CASES["java"]["stored record found by an id"] = ({W: JREC, HELPER: (JREPO % "core").replace("String q", "Object q")}, 0)
CASES["java"]["lookup that builds its own query"] = ({W: j("Users", m="findById").replace("this.s = s", "this.userDao = s").replace("Users s;", "Users userDao;").replace("s.findById", "userDao.findById"),
                                                     HELPER: (JREPO % "core").replace("Object lookup", "Object findById")}, 1)
ORG = "namespace A.Core {\n  public class Org {\n    public Guid Id { get; set; }\n    public string Name { get; set; }\n  }\n}\n"
ORGC = CSC.replace("string q", "[FromBody] Org q")
for name, use, bad in (("text of an object", "q.Name", 1), ("Guid of an object", "q.Id", 0)):
    CASES["csharp"][name] = ({"Web/UController.cs": ORGC % "q", "Core/Org.cs": ORG,
                              "Core/Users.cs": (CSR % ("Core", CSBAD.replace("+ q +", "+ %s +" % use))).replace("string q", "Org q")}, bad)
for name, kind, bad in (("list of texts", "List<string>", 1), ("list of Guids", "List<Guid?>", 0)):
    CASES["csharp"][name] = ({"Web/UController.cs": CSC.replace("string q", "[FromBody] Batch q") % "q.Rows",
                              "Core/Users.cs": (CSR % ("Core", CSBAD.replace("+ q +", "+ q[0] +"))).replace("string q", kind + " q")}, bad)
CASES["csharp"]["namespace imported for the whole project"] = ({"Web/UController.cs": (CSC % "q").replace("using A.Core;\n", ""), "Web/GlobalUsings.cs": "global using A.Core;\n",
                                                                "Core/Users.cs": CSR % ("Core", CSBAD)}, 1)
CASES["rust"]["crates of one workspace"] = ({"Cargo.toml": "[workspace]\n", "web/Cargo.toml": "", "web/src/h.rs": (RC % "users::find(&p.q).await").replace("crate::core", "my_core"),
                                             "my-core/Cargo.toml": "", "my-core/src/users.rs": (RR % RBAD).replace("lookup_user", "find")}, 1)
CASES["rust"]["module of the standard library"] = ({"src/web/h.rs": (RC % "process::lookup_user(&p.q).await").replace("crate::core::users", "std::process"),
                                                    "src/core/process.rs": RR % RBAD}, 0)
CASES["scala"]["other class of the same name imported"] = ({"app/controllers/C.scala": (LC % "q").replace("core.Users", "org.lib.Users"), "app/core/Users.scala": LR % ("core", LBAD)}, 0)

for lang, cases in CASES.items():
    for name, (files, bad) in cases.items():
        found, errors, _ = sql(files)
        report("%s, %s: %s" % (lang, name, "found" if bad else "quiet"), bool(found) == bool(bad) and not errors, (found, errors))

# the HIGH gate fails on each
for lang in CASES:
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, CASES[lang]["module" if lang == "rust" else "class"][0])
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = [(e["sev"], e["tier"], e["path"], e["what"]) for e in json.load(f)["findings"]]
        report("%s: the gate fails" % lang, p.returncode == 1 and any(f[0] == "HIGH" and f[1] == "default" for f in found), (p.returncode, found))

# a field that the framework fills in looks like null; that is not carried into another folder
found = sql({"web/src/a/web/C.java": "package a.web;\nimport a.core.Props;\npublic class C {\n  @Value(\"${x}\")\n  private String x;\n  public Object h() { return Props.parts(x); }\n}\n",
             "core/src/a/core/Props.java": "package a.core;\npublic class Props {\n  public static String[] parts(String s) { return s.split(\";\"); }\n}\n"}, "nullderef]")[0]
report("java: an injected setting is not null in another folder", not found, found)

# many folders that all have the same names: nothing is mixed up, and it takes seconds
many = {"m%d/web/C.kt" % i: (KC % "q").replace("a.web", "a%d.web" % i).replace("a.core", "a%d.core" % i) for i in range(150)}
many.update({"m%d/core/Users.kt" % i: (KR % ("core", KBAD if i == 7 else KOK)).replace("package a.", "package a%d." % i) for i in range(150)})
found, errors, seconds = sql(many)
report("150 modules with the same names: one finding, in the right one", len(found) == 1 and os.path.join("m7", "core") in found[0][2] and not errors, (found, errors))
report("150 modules with the same names: under 60 seconds", seconds < 60, seconds)

# lines made to stall a pattern: each would have taken minutes to hours
for name, files in (("spaces after a package name", {"web/C.kt": KC % "q", "core/Users.kt": "package a.core" + " " * 200000 + "x\n" + KR % ("core", KBAD)}),
                    ("one word of 500 kB", {"web/C.kt": KC % "q", "core/Users.kt": KR % ("core", KBAD), "core/W.kt": "package a.core\n// " + "a" * 500000 + "\nfun w(lookup: Int) = 1\n"}),
                    ("empty lines", {"src/web/h.rs": RC % "users::lookup_user(&p.q).await", "src/core/users.rs": RR % RBAD, "src/core/w.rs": "\n" * 300000 + "x"})):
    seconds = sql(files)[2]
    report("no stall: " + name, seconds < 60, seconds)

# a project too large to list in full is said, not passed over
for lang, module in (("java", "vorwatch-javaflow"), ("csharp", "vorwatch-csflow"), ("kotlin", "vorwatch-flowcore")):
    with tempfile.TemporaryDirectory() as root:
        write(root, CASES[lang]["class"][0])
        scan = app.Scan(300, 200000)
        app.check_more(scan, [root])
        quiet = [x for x in scan.shallow if "too large" in x]
        code = ("import importlib.machinery as m, importlib.util as u, sys\nsys.dont_write_bytecode = True\n"
                "l = m.SourceFileLoader('x', sys.argv[1]); x = u.module_from_spec(u.spec_from_loader('x', l)); l.exec_module(x)\n"
                "getattr(x, 'jf', x).INDEX_SECONDS = -1\n"
                "class L: name, extensions, defines = 'kotlin', ('.kt',), __import__('re').compile('fun (.)')\n"
                "p = x.Project(sys.argv[2]); p.index(*[L] * (sys.argv[3] == 'kotlin')); print(p.partial)\n")
        said = subprocess.run([sys.executable, "-I", "-c", code, os.path.join(BIN, module), root, lang], capture_output=True, text=True, timeout=60)
        scan.cache.stop()
    report("%s: a project cut short is said" % lang, said.stdout.startswith("calls not followed: " + lang) and not quiet, (said.stdout, said.stderr, quiet))

print("\n%s" % ("FAILED: " + ", ".join(failed) if failed else "all passed"))
sys.exit(1 if failed else 0)
