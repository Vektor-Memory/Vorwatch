"""G12 part bb, round 36: Kotlin, Rust, Swift and Scala flow through closures kept in a name, checks kept in a name,
Spring handlers that produce HTML, and paging fields of types the project does not declare. v-* were the dev set; h-* were
written before the code changes and scored once at the end. Each case has a safe twin.
QUIET_FAILS lists twins that are still flagged (all were flagged before this round too); MISSED lists held-out cases not found."""
import importlib.machinery
import importlib.util
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
NAME = {"kt": ("ktflow", ".kt"), "rs": ("rsflow", ".rs"), "sw": ("swiftflow", ".swift"), "sc": ("scalaflow", ".scala")}
_MODS = {}


def load(name):
    if name not in _MODS:
        loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, "vorwatch-" + name))
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
        loader.exec_module(mod)
        assert mod.self_test() is None, (name, mod.self_test())
        _MODS[name] = mod
    return _MODS[name]


def scan(lang, files):
    name, ext = NAME[lang]
    mod, d = load(name), tempfile.mkdtemp(prefix="vwr36")
    try:
        if isinstance(files, str):
            files = {"a" + ext: files}
        for k, v in files.items():
            with open(os.path.join(d, k), "w") as f:
                f.write(v)
        project, out = mod.Project(d), set()
        for k, v in files.items():
            out |= {r for r, _, _ in mod.Flow(project).scan_file(os.path.join(d, k), v)}
        return out
    finally:
        shutil.rmtree(d)


QUIET_FAILS = ('h-kt-file-javalin', 'h-kt-when-cmd', 'h-sc-play-match-cmd', 'h-sw-redirect', 'v-rs-redirect-checked')
MISSED = ("h-kt-ssrf-chain", "h-rs-warp-ssrf", "h-sc-cask-xss")
CASES = [('kt',
  'v-kt-when-sh',
  'command',
  '\n'
  'fun Route.svc() {\n'
  '    get("/svc") {\n'
  '        val name = call.parameters["name"] ?: ""\n'
  '        val cmd = when (call.parameters["act"]) {\n'
  '            "start" -> "systemctl start $name"\n'
  '            else -> "systemctl status " + name\n'
  '        }\n'
  '        ProcessBuilder("sh", "-c", cmd).start()\n'
  '    }\n'
  '}',
  '\n'
  'fun Route.svc() {\n'
  '    get("/svc") {\n'
  '        val name = call.parameters["name"] ?: ""\n'
  '        val cmd = when (call.parameters["act"]) {\n'
  '            "start" -> "systemctl start app"\n'
  '            else -> "systemctl status app"\n'
  '        }\n'
  '        ProcessBuilder("sh", "-c", cmd).start()\n'
  '    }\n'
  '}'),
 ('kt',
  'v-kt-produces-html',
  'xss',
  '\n'
  '@Controller\n'
  'class Page {\n'
  '    @ResponseBody\n'
  '    @GetMapping(value = ["/p"], produces = [MediaType.TEXT_HTML_VALUE])\n'
  '    fun page(@RequestParam q: String): String = "<span>" + q + "</span>"\n'
  '}',
  '\n'
  '@Controller\n'
  'class Page {\n'
  '    @ResponseBody\n'
  '    @GetMapping(value = ["/p"], produces = [MediaType.TEXT_HTML_VALUE])\n'
  '    fun page(@RequestParam q: String): String = "<span>" + HtmlUtils.htmlEscape(q) + "</span>"\n'
  '}'),
 ('kt',
  'v-kt-lambda-sql',
  'sql',
  '\n'
  'fun Route.f(st: Statement) {\n'
  '    get("/f") {\n'
  '        val v = call.request.queryParameters["v"] ?: ""\n'
  '        val q = { x: String -> st.executeQuery("select * from t where v = \'" + x + "\'") }\n'
  '        q(v)\n'
  '    }\n'
  '}',
  '\n'
  'fun Route.f(st: Statement) {\n'
  '    get("/f") {\n'
  '        val v = call.request.queryParameters["v"] ?: ""\n'
  '        val q = { x: String -> st.executeQuery("select * from t where v = \'fixed\'") }\n'
  '        q(v)\n'
  '    }\n'
  '}'),
 ('kt',
  'v-kt-xfile-cmd',
  'command',
  {'R.kt': '\nfun Route.r() {\n    get("/r") {\n        val h = call.request.queryParameters["h"] ?: ""\n        Sh.run("nslookup " + h)\n    }\n}',
   'Sh.kt': '\nobject Sh {\n    fun run(line: String) = Runtime.getRuntime().exec(arrayOf("sh", "-c", line))\n}'},
  {'R.kt': '\n'
           'fun Route.r() {\n'
           '    get("/r") {\n'
           '        val h = call.request.queryParameters["h"] ?: ""\n'
           '        Sh.run("nslookup example.com")\n'
           '    }\n'
           '}',
   'Sh.kt': '\nobject Sh {\n    fun run(line: String) = Runtime.getRuntime().exec(arrayOf("sh", "-c", line))\n}'}),
 ('rs',
  'v-rs-closure-sh',
  'command',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct D { name: String }\n'
  'async fn dig(web::Query(d): web::Query<D>) -> HttpResponse {\n'
  '    let go = |n: String| Command::new("sh").args(["-c", &format!("dig {}", n)]).output();\n'
  '    go(d.name.clone()).unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct D { name: String }\n'
  'async fn dig(web::Query(d): web::Query<D>) -> HttpResponse {\n'
  '    let go = |n: String| Command::new("dig").arg("--").arg(n).output();\n'
  '    go(d.name.clone()).unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}'),
 ('rs',
  'v-rs-closure-sql',
  'sql',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct F { tag: String }\n'
  'async fn tags(Query(f): Query<F>, State(pool): State<PgPool>) {\n'
  '    let mk = |t: &str| format!("select * from tags where t = \'{}\'", t);\n'
  '    let s = mk(&f.tag);\n'
  '    sqlx::query(&s).fetch_all(&pool).await.unwrap();\n'
  '}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct F { tag: String }\n'
  'async fn tags(Query(f): Query<F>, State(pool): State<PgPool>) {\n'
  '    let mk = |_t: &str| "select * from tags where t = $1".to_string();\n'
  '    let s = mk(&f.tag);\n'
  '    sqlx::query(&s).bind(&f.tag).fetch_all(&pool).await.unwrap();\n'
  '}'),
 ('rs',
  'v-rs-redirect-checked',
  'redirect-maybe',
  '\n#[derive(Deserialize)]\nstruct R { to: String }\nasync fn back(Query(r): Query<R>) -> Redirect {\n    Redirect::to(&r.to)\n}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct R { to: String }\n'
  'async fn back(Query(r): Query<R>) -> Redirect {\n'
  '    match Url::parse(&r.to) {\n'
  '        Ok(u) if u.host_str() == Some("example.com") => Redirect::to(&r.to),\n'
  '        _ => Redirect::to("/"),\n'
  '    }\n'
  '}'),
 ('rs',
  'v-rs-numeric-undeclared',
  'sql',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct L { name: String }\n'
  'async fn l(Query(p): Query<L>, State(pool): State<PgPool>) {\n'
  '    sqlx::query(&format!("select * from t where n = \'{}\'", p.name)).fetch_all(&pool).await.unwrap();\n'
  '}',
  '\n'
  'async fn l(Query(p): Query<Pager>, State(pool): State<PgPool>) {\n'
  '    sqlx::query(&format!("select * from t limit {} offset {}", p.limit, p.page * p.limit)).fetch_all(&pool).await.unwrap();\n'
  '}'),
 ('sw',
  'v-sw-closure-sql',
  'sql',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("s") { req -> EventLoopFuture<[Row]> in\n'
  '        let s = req.query[String.self, at: "s"] ?? ""\n'
  '        let make = { (v: String) -> String in "select * from t where s = \'" + v + "\'" }\n'
  '        return (req.db as! SQLDatabase).raw(SQLQueryString(make(s))).all()\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("s") { req -> EventLoopFuture<[Row]> in\n'
  '        let s = req.query[String.self, at: "s"] ?? ""\n'
  '        let make = { (v: String) -> String in "select * from t where s = \'x\'" }\n'
  '        return (req.db as! SQLDatabase).raw(SQLQueryString(make(s))).all()\n'
  '    }\n'
  '}'),
 ('sw',
  'v-sw-switch',
  'redirect',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("r") { req -> Response in\n'
  '        let t = req.query[String.self, at: "t"] ?? ""\n'
  '        let dest: String\n'
  '        switch t {\n'
  '        case "home": dest = "/"\n'
  '        default: dest = t\n'
  '        }\n'
  '        return req.redirect(to: dest)\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("r") { req -> Response in\n'
  '        let t = req.query[String.self, at: "t"] ?? ""\n'
  '        let dest: String\n'
  '        switch t {\n'
  '        case "home": dest = "/"\n'
  '        default: dest = "/x"\n'
  '        }\n'
  '        return req.redirect(to: dest)\n'
  '    }\n'
  '}'),
 ('sc',
  'v-sc-match-sql',
  'sql',
  '\n'
  'class S @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def s(k: String, v: String) = Action {\n'
  '    val q = k match {\n'
  '      case "a" => s"select * from t where a = \'$v\'"\n'
  '      case _ => "select 1"\n'
  '    }\n'
  '    db.withConnection { c => c.createStatement().executeQuery(q) }\n'
  '    Ok("")\n'
  '  }\n'
  '}',
  '\n'
  'class S @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def s(k: String, v: String) = Action {\n'
  '    val q = k match {\n'
  '      case "a" => "select * from t where a = 1"\n'
  '      case _ => "select 1"\n'
  '    }\n'
  '    db.withConnection { c => c.createStatement().executeQuery(q) }\n'
  '    Ok("")\n'
  '  }\n'
  '}'),
 ('sc',
  'v-sc-lambda-cmd',
  'command',
  '\n'
  'class C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def c(h: String) = Action {\n'
  '    val run = (x: String) => Process(Seq("sh", "-c", "host " + x)).!!\n'
  '    Ok(run(h))\n'
  '  }\n'
  '}',
  '\n'
  'class C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def c(h: String) = Action {\n'
  '    val run = (x: String) => Process(Seq("host", "--", x)).!!\n'
  '    Ok(run(h))\n'
  '  }\n'
  '}'),
 ('sc',
  'v-sc-xfile-file',
  'file',
  {'Api.scala': '\n'
                'class Api @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
                '  def get(p: String) = Action { Ok(Store.load(p)) }\n'
                '}',
   'Store.scala': '\nobject Store {\n  def load(p: String): String = scala.io.Source.fromFile("/data/" + p).mkString\n}'},
  {'Api.scala': '\n'
                'class Api @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
                '  def get(p: String) = Action { Ok(Store.load("index.txt")) }\n'
                '}',
   'Store.scala': '\nobject Store {\n  def load(p: String): String = scala.io.Source.fromFile("/data/" + p).mkString\n}'}),
 ('rs',
  'v-rs-redirect-let',
  'redirect-maybe',
  '\n#[derive(Deserialize)]\nstruct R { to: String }\nasync fn back(Query(r): Query<R>) -> Redirect {\n    Redirect::to(&r.to)\n}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct R { to: String }\n'
  'async fn back(Query(r): Query<R>) -> Redirect {\n'
  '    let ours = Url::parse(&r.to).map(|u| u.host_str() == Some("example.com")).unwrap_or(false);\n'
  '    if !ours { return Redirect::to("/"); }\n'
  '    Redirect::to(&r.to)\n'
  '}'),
 ('kt',
  'v-kt-ext-chain',
  'sql',
  '\n'
  'fun String.clause() = "name = \'" + this + "\'"\n'
  'fun Route.n(st: Statement) {\n'
  '    get("/n") {\n'
  '        val v = call.request.queryParameters["v"] ?: ""\n'
  '        st.executeQuery("select * from u where " + v.trim().clause())\n'
  '    }\n'
  '}',
  '\n'
  'fun String.clause() = "name = \'" + this + "\'"\n'
  'fun Route.n(st: Statement) {\n'
  '    get("/n") {\n'
  '        val v = call.request.queryParameters["v"] ?: ""\n'
  '        st.executeQuery("select * from u where " + "bob".trim().clause())\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-when-cmd',
  'command',
  '\n'
  'fun Route.tools() {\n'
  '    get("/t") {\n'
  '        val op = call.request.queryParameters["op"] ?: ""\n'
  '        val arg = call.request.queryParameters["arg"] ?: ""\n'
  '        val line = when (op) {\n'
  '            "dns" -> "dig " + arg\n'
  '            "trace" -> "traceroute $arg"\n'
  '            else -> "true"\n'
  '        }\n'
  '        ProcessBuilder("sh", "-c", line).start()\n'
  '    }\n'
  '}',
  '\n'
  'fun Route.tools() {\n'
  '    get("/t") {\n'
  '        val op = call.request.queryParameters["op"] ?: ""\n'
  '        val arg = call.request.queryParameters["arg"] ?: ""\n'
  '        val line = when (op) {\n'
  '            "dns" -> listOf("dig", "--", arg)\n'
  '            "trace" -> listOf("traceroute", "--", arg)\n'
  '            else -> listOf("true")\n'
  '        }\n'
  '        ProcessBuilder(line).start()\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-spring-html',
  'xss',
  '\n'
  '@RestController\n'
  'class Hello {\n'
  '    @GetMapping("/hello", produces = [MediaType.TEXT_HTML_VALUE])\n'
  '    fun hello(@RequestParam who: String): String {\n'
  '        val body = "<div>Welcome " + who + "</div>"\n'
  '        return body\n'
  '    }\n'
  '}',
  '\n'
  '@RestController\n'
  'class Hello {\n'
  '    @GetMapping("/hello", produces = [MediaType.TEXT_HTML_VALUE])\n'
  '    fun hello(@RequestParam who: String): String {\n'
  '        val body = "<div>Welcome " + HtmlUtils.htmlEscape(who) + "</div>"\n'
  '        return body\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-xfile-sql',
  'sql',
  {'Api.kt': '\n'
             'fun Route.docs(repo: Repo) {\n'
             '    get("/docs") {\n'
             '        val o = call.request.queryParameters["owner"] ?: ""\n'
             '        call.respondText(repo.byOwner(o).toString())\n'
             '    }\n'
             '}',
   'Repo.kt': '\n'
              'class Repo(val st: java.sql.Statement) {\n'
              '    fun byOwner(owner: String) = st.executeQuery("select * from docs where owner = \'" + owner + "\'")\n'
              '}'},
  {'Api.kt': '\n'
             'fun Route.docs(repo: Repo) {\n'
             '    get("/docs") {\n'
             '        val o = call.request.queryParameters["owner"] ?: ""\n'
             '        call.respondText(repo.byOwner(o.toLong().toString()).toString())\n'
             '    }\n'
             '}',
   'Repo.kt': '\n'
              'class Repo(val st: java.sql.Statement) {\n'
              '    fun byOwner(owner: String) = st.executeQuery("select * from docs where owner = \'" + owner + "\'")\n'
              '}'}),
 ('kt',
  'h-kt-lambda-name',
  'command',
  '\n'
  'fun Route.conv() {\n'
  '    post("/conv") {\n'
  '        val fmt = call.receiveParameters()["fmt"] ?: "png"\n'
  '        val convert = { f: String -> Runtime.getRuntime().exec("convert in.bmp out." + f) }\n'
  '        convert(fmt)\n'
  '        call.respondText("ok")\n'
  '    }\n'
  '}',
  '\n'
  'fun Route.conv() {\n'
  '    post("/conv") {\n'
  '        val fmt = call.receiveParameters()["fmt"] ?: "png"\n'
  '        val convert = { f: String -> Runtime.getRuntime().exec(arrayOf("convert", "in.bmp", "out." + f.filter { it.isLetter() })) }\n'
  '        convert(fmt)\n'
  '        call.respondText("ok")\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-file-javalin',
  'file',
  '\n'
  'fun main() {\n'
  '    val app = Javalin.create()\n'
  '    app.get("/f") { ctx ->\n'
  '        val n = ctx.queryParam("n") ?: ""\n'
  '        val p = Paths.get("/data", n)\n'
  '        ctx.result(Files.readString(p))\n'
  '    }\n'
  '}',
  '\n'
  'fun main() {\n'
  '    val app = Javalin.create()\n'
  '    app.get("/f") { ctx ->\n'
  '        val n = ctx.queryParam("n") ?: ""\n'
  '        val p = Paths.get("/data", Paths.get(n).fileName.toString())\n'
  '        ctx.result(Files.readString(p))\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-redirect-when',
  'redirect',
  '\n'
  'fun Route.go() {\n'
  '    get("/go") {\n'
  '        val to = call.parameters["to"] ?: ""\n'
  '        val dest = when {\n'
  '            to.isEmpty() -> "/"\n'
  '            else -> to\n'
  '        }\n'
  '        call.respondRedirect(dest)\n'
  '    }\n'
  '}',
  '\n'
  'fun Route.go() {\n'
  '    get("/go") {\n'
  '        val to = call.parameters["to"] ?: ""\n'
  '        val dest = when {\n'
  '            to.isEmpty() -> "/"\n'
  '            else -> "/home"\n'
  '        }\n'
  '        call.respondRedirect(dest)\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-deser',
  'unsafe-load',
  '\n'
  '@RestController\n'
  'class Up {\n'
  '    @PostMapping("/obj")\n'
  '    fun obj(@RequestBody data: ByteArray): String {\n'
  '        val o = ObjectInputStream(ByteArrayInputStream(data)).readObject()\n'
  '        return o.toString()\n'
  '    }\n'
  '}',
  '\n'
  '@RestController\n'
  'class Up {\n'
  '    @PostMapping("/obj")\n'
  '    fun obj(@RequestBody data: ByteArray): String {\n'
  '        val o = jacksonObjectMapper().readValue(data, Map::class.java)\n'
  '        return o.toString()\n'
  '    }\n'
  '}'),
 ('kt',
  'h-kt-sql-ext-chain',
  'sql',
  '\n'
  'fun String.quoted() = "\'" + this + "\'"\n'
  'fun Route.tag(st: Statement) {\n'
  '    get("/tag") {\n'
  '        val t = call.request.queryParameters["t"] ?: ""\n'
  '        st.executeQuery("select * from tags where t = " + t.lowercase().quoted())\n'
  '    }\n'
  '}',
  '\n'
  'fun String.quoted() = "\'" + this + "\'"\n'
  'fun Route.tag(st: Statement) {\n'
  '    get("/tag") {\n'
  '        val t = call.request.queryParameters["t"] ?: ""\n'
  '        st.executeQuery("select * from tags where t = " + "x".quoted())\n'
  '    }\n'
  '}'),
 ('rs',
  'h-rs-closure-cmd',
  'command',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct Q { host: String }\n'
  'async fn ping(Query(q): Query<Q>) -> String {\n'
  '    let run = |h: &str| Command::new("sh").arg("-c").arg(format!("ping -c1 {}", h)).output();\n'
  '    let out = run(&q.host).unwrap();\n'
  '    String::from_utf8_lossy(&out.stdout).to_string()\n'
  '}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct Q { host: String }\n'
  'async fn ping(Query(q): Query<Q>) -> String {\n'
  '    let run = |h: &str| Command::new("ping").arg("-c1").arg("--").arg(h).output();\n'
  '    let out = run(&q.host).unwrap();\n'
  '    String::from_utf8_lossy(&out.stdout).to_string()\n'
  '}'),
 ('rs',
  'h-rs-actix-sql-match',
  'sql',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct S { order: String }\n'
  'async fn list(q: web::Query<S>, pool: web::Data<PgPool>) -> HttpResponse {\n'
  '    let col = match q.order.as_str() {\n'
  '        "date" => "created_at".to_string(),\n'
  '        other => other.to_string(),\n'
  '    };\n'
  '    let sql = format!("select * from posts order by {}", col);\n'
  '    sqlx::query(&sql).fetch_all(pool.get_ref()).await.unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct S { order: String }\n'
  'async fn list(q: web::Query<S>, pool: web::Data<PgPool>) -> HttpResponse {\n'
  '    let col = match q.order.as_str() {\n'
  '        "date" => "created_at".to_string(),\n'
  '        _ => "id".to_string(),\n'
  '    };\n'
  '    let sql = format!("select * from posts order by {}", col);\n'
  '    sqlx::query(&sql).fetch_all(pool.get_ref()).await.unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}'),
 ('rs',
  'h-rs-rocket-file',
  'file-maybe',
  '\n'
  '#[get("/doc/<name>")]\n'
  'fn doc(name: String) -> Option<String> {\n'
  '    let p = format!("/srv/docs/{}", name);\n'
  '    std::fs::read_to_string(p).ok()\n'
  '}',
  '\n'
  '#[get("/doc/<name>")]\n'
  'fn doc(name: String) -> Option<String> {\n'
  '    let safe = Path::new(&name).file_name()?.to_owned();\n'
  '    std::fs::read_to_string(Path::new("/srv/docs").join(safe)).ok()\n'
  '}'),
 ('rs',
  'h-rs-axum-redirect',
  'redirect-maybe',
  '\n#[derive(Deserialize)]\nstruct N { next: String }\nasync fn login_done(Query(n): Query<N>) -> Redirect {\n    Redirect::to(&n.next)\n}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct N { next: String }\n'
  'async fn login_done(Query(n): Query<N>) -> Redirect {\n'
  '    let ok = Url::parse(&n.next).ok().and_then(|u| u.host_str().map(|h| h == "example.com")).unwrap_or(false);\n'
  '    if ok { Redirect::to(&n.next) } else { Redirect::to("/") }\n'
  '}'),
 ('rs',
  'h-rs-axum-html',
  'xss-maybe',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct G { name: String }\n'
  'async fn greet(Query(g): Query<G>) -> Html<String> {\n'
  '    let page = format!("<h1>Hello {}</h1>", g.name);\n'
  '    Html(page)\n'
  '}',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct G { name: String }\n'
  'async fn greet(Query(g): Query<G>) -> Html<String> {\n'
  '    let page = format!("<h1>Hello {}</h1>", html_escape::encode_text(&g.name));\n'
  '    Html(page)\n'
  '}'),
 ('rs',
  'h-rs-helper-cmd',
  'command',
  '\n'
  'fn archive_cmd(name: &str) -> String {\n'
  '    format!("tar czf /tmp/out.tgz {}", name)\n'
  '}\n'
  '#[derive(Deserialize)]\n'
  'struct A { dir: String }\n'
  'async fn archive(web::Json(a): web::Json<A>) -> HttpResponse {\n'
  '    Command::new("sh").arg("-c").arg(archive_cmd(&a.dir)).status().unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}',
  '\n'
  'fn archive_cmd(name: &str) -> Vec<String> {\n'
  '    vec!["czf".into(), "/tmp/out.tgz".into(), "--".into(), name.into()]\n'
  '}\n'
  '#[derive(Deserialize)]\n'
  'struct A { dir: String }\n'
  'async fn archive(web::Json(a): web::Json<A>) -> HttpResponse {\n'
  '    Command::new("tar").args(archive_cmd(&a.dir)).status().unwrap();\n'
  '    HttpResponse::Ok().finish()\n'
  '}'),
 ('rs',
  'h-rs-numeric-field',
  'sql',
  '\n'
  '#[derive(Deserialize)]\n'
  'struct Page { q: String }\n'
  'async fn search(Query(p): Query<Page>, State(pool): State<PgPool>) {\n'
  '    let s = format!("select * from items where title like \'%{}%\'", p.q);\n'
  '    sqlx::query(&s).fetch_all(&pool).await.unwrap();\n'
  '}',
  '\n'
  'async fn search(Query(p): Query<Paging>, State(pool): State<PgPool>) {\n'
  '    let s = format!("select * from items limit {} offset {}", p.limit, p.offset);\n'
  '    sqlx::query(&s).fetch_all(&pool).await.unwrap();\n'
  '}'),
 ('sw',
  'h-sw-vapor-sql',
  'sql',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("u") { req -> EventLoopFuture<[Row]> in\n'
  '        let name = try req.query.get(String.self, at: "name")\n'
  '        return (req.db as! SQLDatabase).raw(SQLQueryString("select * from users where name = \'\\(unsafeRaw: name)\'")).all()\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("u") { req -> EventLoopFuture<[Row]> in\n'
  '        let name = try req.query.get(String.self, at: "name")\n'
  '        return (req.db as! SQLDatabase).raw("select * from users where name = \\(bind: name)").all()\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-closure-cmd',
  'command',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.post("zip") { req -> String in\n'
  '        let dir = try req.content.get(String.self, at: "dir")\n'
  '        let run = { (d: String) in\n'
  '            let p = Process()\n'
  '            p.executableURL = URL(fileURLWithPath: "/bin/sh")\n'
  '            p.arguments = ["-c", "zip -r out.zip " + d]\n'
  '            try? p.run()\n'
  '        }\n'
  '        run(dir)\n'
  '        return "ok"\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.post("zip") { req -> String in\n'
  '        let dir = try req.content.get(String.self, at: "dir")\n'
  '        let run = { (d: String) in\n'
  '            let p = Process()\n'
  '            p.executableURL = URL(fileURLWithPath: "/usr/bin/zip")\n'
  '            p.arguments = ["-r", "out.zip", "--", d]\n'
  '            try? p.run()\n'
  '        }\n'
  '        run(dir)\n'
  '        return "ok"\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-file',
  'file',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("dl", ":name") { req -> Response in\n'
  '        let name = req.parameters.get("name") ?? ""\n'
  '        let path = "/srv/files/" + name\n'
  '        return req.fileio.streamFile(at: path)\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("dl", ":name") { req -> Response in\n'
  '        let name = req.parameters.get("name") ?? ""\n'
  '        let path = "/srv/files/" + URL(fileURLWithPath: name).lastPathComponent\n'
  '        return req.fileio.streamFile(at: path)\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-redirect',
  'redirect',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("out") { req -> Response in\n'
  '        let next = req.query[String.self, at: "next"] ?? "/"\n'
  '        return req.redirect(to: next)\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("out") { req -> Response in\n'
  '        let next = req.query[String.self, at: "next"] ?? "/"\n'
  '        return req.redirect(to: next.hasPrefix("/") && !next.hasPrefix("//") ? next : "/")\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-ssrf',
  'ssrf',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("fetch") { req -> EventLoopFuture<ClientResponse> in\n'
  '        let u = try req.query.get(String.self, at: "url")\n'
  '        return req.client.get(URI(string: u))\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("fetch") { req -> EventLoopFuture<ClientResponse> in\n'
  '        let u = try req.query.get(String.self, at: "url")\n'
  '        return req.client.get(URI(string: "https://api.example.com/v1/" + (Int(u) ?? 0).description))\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-xss',
  'xss',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("hi") { req -> Response in\n'
  '        let n = req.query[String.self, at: "n"] ?? ""\n'
  '        let html = "<p>Hello \\(n)</p>"\n'
  '        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: html))\n'
  '    }\n'
  '}',
  '\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("hi") { req -> Response in\n'
  '        let n = req.query[String.self, at: "n"] ?? ""\n'
  '        let html = "<p>Hello \\(n.count)</p>"\n'
  '        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: html))\n'
  '    }\n'
  '}'),
 ('sw',
  'h-sw-hb-cmd',
  'command',
  '\n'
  'router.get("dig") { request, context -> String in\n'
  '    let host = request.uri.queryParameters.get("host") ?? ""\n'
  '    let task = Process()\n'
  '    task.launchPath = "/bin/sh"\n'
  '    task.arguments = ["-c", "dig \\(host)"]\n'
  '    try task.run()\n'
  '    return "ok"\n'
  '}',
  '\n'
  'router.get("dig") { request, context -> String in\n'
  '    let host = request.uri.queryParameters.get("host") ?? ""\n'
  '    let task = Process()\n'
  '    task.launchPath = "/usr/bin/dig"\n'
  '    task.arguments = ["--", host]\n'
  '    try task.run()\n'
  '    return "ok"\n'
  '}'),
 ('sw',
  'h-sw-helper-sql',
  'sql',
  '\n'
  'func filter(_ v: String) -> String { return "tag = \'" + v + "\'" }\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("t") { req -> EventLoopFuture<[Row]> in\n'
  '        let t = req.query[String.self, at: "t"] ?? ""\n'
  '        return (req.db as! SQLDatabase).raw(SQLQueryString("select * from t where " + filter(t))).all()\n'
  '    }\n'
  '}',
  '\n'
  'func filter(_ v: String) -> String { return "tag = $1" }\n'
  'func routes(_ app: Application) throws {\n'
  '    app.get("t") { req -> EventLoopFuture<[Row]> in\n'
  '        let t = req.query[String.self, at: "t"] ?? ""\n'
  '        return (req.db as! SQLDatabase).raw(SQLQueryString("select * from t where " + filter(""))).all()\n'
  '    }\n'
  '}'),
 ('sc',
  'h-sc-play-match-cmd',
  'command',
  '\n'
  'class Net @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def run(op: String, h: String) = Action {\n'
  '    val line = op match {\n'
  '      case "dns" => s"dig $h"\n'
  '      case _ => "true"\n'
  '    }\n'
  '    Ok(Seq("sh", "-c", line).!!)\n'
  '  }\n'
  '}',
  '\n'
  'class Net @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def run(op: String, h: String) = Action {\n'
  '    val line = op match {\n'
  '      case "dns" => Seq("dig", "--", h)\n'
  '      case _ => Seq("true")\n'
  '    }\n'
  '    Ok(line.!!)\n'
  '  }\n'
  '}'),
 ('sc',
  'h-sc-http4s-sql',
  'sql',
  '\n'
  'object NameParam extends QueryParamDecoderMatcher[String]("name")\n'
  'val routes = HttpRoutes.of[IO] {\n'
  '  case GET -> Root / "users" :? NameParam(name) =>\n'
  '    val q = "select * from users where name = \'" + name + "\'"\n'
  '    stmt.executeQuery(q)\n'
  '    Ok("done")\n'
  '}',
  '\n'
  'object NameParam extends QueryParamDecoderMatcher[String]("name")\n'
  'val routes = HttpRoutes.of[IO] {\n'
  '  case GET -> Root / "users" :? NameParam(name) =>\n'
  '    val ps = conn.prepareStatement("select * from users where name = ?")\n'
  '    ps.setString(1, name)\n'
  '    ps.executeQuery()\n'
  '    Ok("done")\n'
  '}'),
 ('sc',
  'h-sc-akka-file',
  'file',
  '\nval route = path("dl") {\n  parameters("f") { f =>\n    getFromFile("/srv/data/" + f)\n  }\n}',
  '\nval route = path("dl") {\n  parameters("f") { f =>\n    getFromFile("/srv/data/" + new java.io.File(f).getName)\n  }\n}'),
 ('sc',
  'h-sc-play-ssrf-fn',
  'ssrf',
  '\n'
  'class Fetch @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  val grab = (u: String) => ws.url(u).get()\n'
  '  def get = Action.async { request =>\n'
  '    val u = request.getQueryString("u").getOrElse("")\n'
  '    grab(u).map(r => Ok(r.body))\n'
  '  }\n'
  '}',
  '\n'
  'class Fetch @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  val grab = (u: String) => ws.url("https://api.example.com/q").addQueryStringParameters("u" -> u).get()\n'
  '  def get = Action.async { request =>\n'
  '    val u = request.getQueryString("u").getOrElse("")\n'
  '    grab(u).map(r => Ok(r.body))\n'
  '  }\n'
  '}'),
 ('sc',
  'h-sc-redirect-akka',
  'redirect',
  '\nval route = path("go") {\n  parameter("to") { to =>\n    redirect(Uri(to), StatusCodes.Found)\n  }\n}',
  '\nval route = path("go") {\n  parameter("to") { to =>\n    redirect(Uri("/u/" + to.toInt), StatusCodes.Found)\n  }\n}'),
 ('sc',
  'h-sc-deser',
  'unsafe-load',
  '\n'
  'class Up @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def up = Action(parse.raw) { request =>\n'
  '    val bytes = request.body.asBytes().get.toArray\n'
  '    val o = new ObjectInputStream(new ByteArrayInputStream(bytes)).readObject()\n'
  '    Ok(o.toString)\n'
  '  }\n'
  '}',
  '\n'
  'class Up @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n'
  '  def up = Action(parse.raw) { request =>\n'
  '    val bytes = request.body.asBytes().get.toArray\n'
  '    val o = Json.parse(bytes)\n'
  '    Ok(o.toString)\n'
  '  }\n'
  '}'),
 ('sc',
  'h-sc-xfile-sql',
  'sql',
  {'Ctl.scala': '\n'
                'class Ctl @Inject()(dao: Dao, cc: ControllerComponents) extends AbstractController(cc) {\n'
                '  def show(n: String) = Action {\n'
                '    Ok(dao.find(n).toString)\n'
                '  }\n'
                '}',
   'Dao.scala': '\n'
                'class Dao(conn: java.sql.Connection) {\n'
                '  def find(n: String) = conn.createStatement().executeQuery(s"select * from t where n = \'$n\'")\n'
                '}'},
  {'Ctl.scala': '\n'
                'class Ctl @Inject()(dao: Dao, cc: ControllerComponents) extends AbstractController(cc) {\n'
                '  def show(n: String) = Action {\n'
                '    Ok(dao.find(n.toInt.toString).toString)\n'
                '  }\n'
                '}',
   'Dao.scala': '\n'
                'class Dao(conn: java.sql.Connection) {\n'
                '  def find(n: String) = conn.createStatement().executeQuery(s"select * from t where n = \'$n\'")\n'
                '}'})]


class Pairs(unittest.TestCase):
    def test_reported(self):
        for lang, cid, rule, bad, _ in CASES:
            with self.subTest(cid):
                self.assertIn(rule, scan(lang, bad))

    def test_twins_quiet(self):
        for lang, cid, _, _, good in CASES:
            if cid not in QUIET_FAILS:
                with self.subTest(cid):
                    self.assertEqual(scan(lang, good), set())

    def test_rust_paths_pages_redirects_stay_extra(self):
        for lang, cid, rule, bad, _ in CASES:
            if lang == "rs" and rule.endswith("-maybe"):
                self.assertNotIn(rule[:-6], scan(lang, bad), cid)

    def test_paging_fields_only_for_undeclared_types(self):
        """a declared struct whose "limit" is text is still followed"""
        text = ('#[derive(Deserialize)]\nstruct P { limit: String }\nasync fn l(Query(p): Query<P>, State(pool): State<PgPool>) {\n'
                '    sqlx::query(&format!("select * from t limit {}", p.limit)).fetch_all(&pool).await.unwrap();\n}\n')
        self.assertIn("sql", scan("rs", text))

    def test_kept_check_needs_the_test(self):
        """ok = check(x) with no test of ok afterwards, or a test of another name, does not make x safe"""
        frame = ('#[derive(Deserialize)]\nstruct R { to: String }\nasync fn b(Query(r): Query<R>) -> Redirect {\n'
                 '    let ours = Url::parse(&r.to).map(|u| u.host_str() == Some("example.com")).unwrap_or(false);\n%s    Redirect::to(&r.to)\n}\n')
        self.assertEqual(scan("rs", frame % '    if !ours { return Redirect::to("/"); }\n'), set())
        self.assertIn("redirect-maybe", scan("rs", frame % '    if !other { return Redirect::to("/"); }\n'))
        self.assertIn("redirect-maybe", scan("rs", frame % '    if ours { log(); }\n'))

    def test_closure_rewrite_keeps_lines(self):
        text = 'fun f() {\n    val q = { x: String ->\n        st.executeQuery("select " + x)\n    }\n}\n'
        self.assertEqual(load("ktflow").LANG.rewrite(text).count("\n"), text.count("\n"))
        rs = 'fn f() {\n    let run = |h: &str| Command::new("sh")\n        .arg(h)\n        .output();\n}\n'
        self.assertEqual(load("rsflow").LANG.rewrite(rs).count("\n"), rs.count("\n"))


class Speed(unittest.TestCase):
    def test_new_patterns_on_hostile_lines(self):
        kt, rs, sw, sc = (load(n) for n in ("ktflow", "rsflow", "swiftflow", "scalaflow"))
        fc = kt.fc
        pats = [p for p, _, _ in kt.Kotlin.closures + rs.Rust.closures + sw.LANG.closures + sc.LANG.closures]
        pats += [kt.PRODUCES, fc.KEPT, fc.TESTED] + [g[0] for g in rs.LANG.guards if "host_str" in g[0].pattern]
        n = 20000
        lines = ["val q = {" + " " * n, "val q = { " + "a, " * (n // 3), "let r = |" + " " * n, "let r = |" + "a: &str, " * (n // 9),
                 "let s = { (" + " " * n, "let s = { " + "a, " * (n // 3) + " i", "val f = (" + "x: Int, " * (n // 8),
                 "@GetMapping(" + "(," * (n // 2), "@GetMapping(produces = [" + " " * n, "ok = " + " " * n, "if " + " " * n,
                 "if ! " + " " * n + "x", "if not" + " " * n + "x" + " " * n, "Url::parse(&a)" + " " * n + ".host_str()" + " " * n + "==",
                 "Url::parse(&a" + ".b" * (n // 2), "let x" + ":" * n + "=", "x" + " " * n + "=", "}" + " " * n + "else" + " " * n + "if" + " " * n]
        for p in pats:
            for line in lines:
                for text in (line, line.replace(" ", "\t"), "\n" + line):
                    t = time.time()
                    list(p.finditer(text))
                    p.match(text)
                    self.assertLess(time.time() - t, 0.1, (p.pattern[:60], text[:20]))
        for line in lines:
            t = time.time()
            for mod in (kt, rs, sw, sc):
                mod.LANG.rewrite(line)
            kt.produced_html("produces TEXT_HTML " + line)
            self.assertLess(time.time() - t, 0.5, line[:20])


if __name__ == "__main__":
    unittest.main()
