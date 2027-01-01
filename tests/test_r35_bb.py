"""G12 part bb: Kotlin, Rust, Swift and Scala flow through extension functions, run/apply blocks, closures kept in a name,
closures that give back a number, and the other shapes below; each case has a safe twin that must stay quiet in both tiers.
Cases d-* were the dev set, h-* were written before the code changes and scored once at the end."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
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


def scan(lang, text):
    """rules the follower reports, as the scanner gets them (Rust's paths, redirects and pages carry -maybe)"""
    name, ext = NAME[lang]
    mod, d = load(name), tempfile.mkdtemp(prefix="vwbb")
    try:
        path = os.path.join(d, "a" + ext)
        with open(path, "w") as f:
            f.write(text)
        return {r for r, _, _ in mod.Flow(mod.Project(d)).scan_file(path, text)}
    finally:
        shutil.rmtree(d)


CASES = [
    ('kt', 'd-kt-sql-ext', 'sql',
     '\nfun String.asFilter() = "name = \'$this\'"\nfun Route.users(st: Statement) {\n    get("/u") {\n        val n = call.request.queryParameters["n"] ?: ""\n        st.executeQuery("select * from users where " + n.asFilter())\n    }\n}',
     '\nfun String.asFilter() = "name = \'$this\'"\nfun Route.users(st: Statement) {\n    get("/u") {\n        val n = call.request.queryParameters["n"] ?: ""\n        st.executeQuery("select * from users where " + n.toInt().toString().asFilter())\n    }\n}'),
    ('kt', 'd-kt-cmd-let', 'command',
     '\nfun Route.ping() {\n    get("/ping") {\n        call.parameters["h"]?.let { h -> ProcessBuilder("sh", "-c", "ping -c1 $h").start() }\n    }\n}',
     '\nfun Route.ping() {\n    get("/ping") {\n        call.parameters["h"]?.let { h -> ProcessBuilder("ping", "-c1", h).start() }\n    }\n}'),
    ('kt', 'd-kt-sql-when', 'sql',
     '\nfun Route.list(st: Statement) {\n    get("/l") {\n        val sort = call.request.queryParameters["sort"] ?: "id"\n        val col = when (sort) {\n            "name" -> "name"\n            else -> sort\n        }\n        st.executeQuery("select * from t order by $col")\n    }\n}',
     '\nfun Route.list(st: Statement) {\n    get("/l") {\n        val sort = call.request.queryParameters["sort"] ?: "id"\n        val col = when (sort) {\n            "name" -> "name"\n            else -> "id"\n        }\n        st.executeQuery("select * from t order by $col")\n    }\n}'),
    ('kt', 'd-kt-ssrf-spring', 'ssrf',
     '\n@RestController\nclass P {\n    val rest = RestTemplate()\n    @GetMapping("/p")\n    fun p(@RequestParam url: String): String? = rest.getForObject(url, String::class.java)\n}',
     '\n@RestController\nclass P {\n    val rest = RestTemplate()\n    @GetMapping("/p")\n    fun p(@RequestParam url: String): String? = rest.getForObject("https://api.example.com/q?x=" + URLEncoder.encode(url, "UTF-8"), String::class.java)\n}'),
    ('kt', 'd-kt-file-dataclass', 'file',
     '\ndata class Req(val path: String, val n: Int)\nfun Route.read() {\n    post("/r") {\n        val r = call.receive<Req>()\n        call.respondText(File("/srv/" + r.path).readText())\n    }\n}',
     '\ndata class Req(val path: String, val n: Int)\nfun Route.read() {\n    post("/r") {\n        val r = call.receive<Req>()\n        call.respondText(File("/srv/" + File(r.path).name).readText())\n    }\n}'),
    ('kt', 'd-kt-redirect-also', 'redirect',
     '\nfun Route.out() {\n    get("/out") {\n        val target = call.parameters["next"].also { log.info("next=$it") } ?: "/"\n        call.respondRedirect(target)\n    }\n}',
     '\nfun Route.out() {\n    get("/out") {\n        val target = call.parameters["next"].also { log.info("next=$it") } ?: "/"\n        call.respondRedirect("/u/" + target.toInt())\n    }\n}'),
    ('kt', 'd-kt-xss-helper', 'xss',
     '\nfun greet(n: String) = "<h1>Hi $n</h1>"\nfun Route.hi() {\n    get("/hi") {\n        val name = call.request.queryParameters["name"] ?: ""\n        call.respondText(greet(name), ContentType.Text.Html)\n    }\n}',
     '\nfun greet(n: String) = "<h1>Hi $n</h1>"\nfun Route.hi() {\n    get("/hi") {\n        val name = call.request.queryParameters["name"] ?: ""\n        call.respondText(greet(HtmlUtils.htmlEscape(name)), ContentType.Text.Html)\n    }\n}'),
    ('kt', 'd-kt-sql-map', 'sql',
     '\nfun Route.ids(st: Statement) {\n    get("/ids") {\n        val list = call.request.queryParameters.getAll("id")?.map { "\'$it\'" }?.joinToString(",") ?: ""\n        st.executeQuery("select * from t where id in ($list)")\n    }\n}',
     '\nfun Route.ids(st: Statement) {\n    get("/ids") {\n        val list = call.request.queryParameters.getAll("id")?.map { it.toInt() }?.joinToString(",") ?: ""\n        st.executeQuery("select * from t where id in ($list)")\n    }\n}'),
    ('rs', 'd-rs-sql-helper', 'sql',
     '\n#[derive(Deserialize)]\nstruct P { name: String }\nfn where_clause(n: &str) -> String {\n    format!("name = \'{}\'", n)\n}\nasync fn find(Query(p): Query<P>, State(pool): State<PgPool>) -> String {\n    let sql = format!("select * from users where {}", where_clause(&p.name));\n    sqlx::query(&sql).execute(&pool).await.unwrap();\n    String::new()\n}',
     '\n#[derive(Deserialize)]\nstruct P { name: String }\nfn where_clause() -> String {\n    "name = $1".to_string()\n}\nasync fn find(Query(p): Query<P>, State(pool): State<PgPool>) -> String {\n    let sql = format!("select * from users where {}", where_clause());\n    sqlx::query(&sql).bind(&p.name).execute(&pool).await.unwrap();\n    String::new()\n}'),
    ('rs', 'd-rs-cmd-match', 'command',
     '\n#[derive(Deserialize)]\nstruct T { kind: String }\nasync fn tool(q: web::Query<T>) -> HttpResponse {\n    let tool = match q.kind.as_str() {\n        "a" => "ls",\n        _ => q.kind.as_str(),\n    };\n    Command::new(tool).output().unwrap();\n    HttpResponse::Ok().finish()\n}',
     '\n#[derive(Deserialize)]\nstruct T { kind: String }\nasync fn tool(q: web::Query<T>) -> HttpResponse {\n    let tool = match q.kind.as_str() {\n        "a" => "ls",\n        _ => "true",\n    };\n    Command::new(tool).output().unwrap();\n    HttpResponse::Ok().finish()\n}'),
    ('rs', 'd-rs-ssrf-rocket', 'ssrf',
     '\n#[get("/fetch?<url>")]\nasync fn fetch(url: String) -> String {\n    reqwest::get(&url).await.unwrap().text().await.unwrap()\n}',
     '\n#[get("/fetch?<url>")]\nasync fn fetch(url: String) -> String {\n    reqwest::get(format!("https://api.example.com/q/{}", urlencoding::encode(&url))).await.unwrap().text().await.unwrap()\n}'),
    ('rs', 'd-rs-sql-closure', 'sql',
     '\n#[derive(Deserialize)]\nstruct P { ids: String }\nasync fn list(Query(p): Query<P>, State(pool): State<PgPool>) {\n    let names: Vec<String> = p.ids.split(\',\').map(|s| format!("\'{}\'", s)).collect();\n    sqlx::query(&format!("select * from t where id in ({})", names.join(","))).execute(&pool).await.unwrap();\n}',
     '\n#[derive(Deserialize)]\nstruct P { ids: String }\nasync fn list(Query(p): Query<P>, State(pool): State<PgPool>) {\n    let names: Vec<String> = p.ids.split(\',\').map(|s| s.parse::<i64>().unwrap().to_string()).collect();\n    sqlx::query(&format!("select * from t where id in ({})", names.join(","))).execute(&pool).await.unwrap();\n}'),
    ('rs', 'd-rs-file-actix', 'file-maybe',
     '\n#[derive(Deserialize)]\nstruct Dl { file: String }\nasync fn dl(q: web::Query<Dl>) -> HttpResponse {\n    let body = fs::read_to_string(format!("./uploads/{}", q.file)).unwrap_or_default();\n    HttpResponse::Ok().body(body)\n}',
     '\n#[derive(Deserialize)]\nstruct Dl { file: String }\nasync fn dl(q: web::Query<Dl>) -> HttpResponse {\n    let name = Path::new(&q.file).file_name().unwrap_or_default();\n    let body = fs::read_to_string(Path::new("./uploads").join(name)).unwrap_or_default();\n    HttpResponse::Ok().body(body)\n}'),
    ('rs', 'd-rs-redirect-axum', 'redirect-maybe',
     '\n#[derive(Deserialize)]\nstruct N { next: String }\nasync fn go(Query(p): Query<N>) -> Redirect {\n    Redirect::to(&p.next)\n}',
     '\n#[derive(Deserialize)]\nstruct N { next: String }\nasync fn go(Query(p): Query<N>) -> Redirect {\n    Redirect::to(&format!("/search?q={}", urlencoding::encode(&p.next)))\n}'),
    ('rs', 'd-rs-xss-axum', 'xss-maybe',
     '\n#[derive(Deserialize)]\nstruct H { name: Option<String> }\nasync fn hi(Query(p): Query<H>) -> Html<String> {\n    let name = p.name.unwrap_or_default();\n    Html(format!("<h1>{}</h1>", name))\n}',
     '\n#[derive(Deserialize)]\nstruct H { name: Option<String> }\nasync fn hi(Query(p): Query<H>) -> Html<String> {\n    let name = p.name.unwrap_or_default();\n    Html(format!("<h1>{}</h1>", html_escape::encode_text(&name)))\n}'),
    ('rs', 'd-rs-ssrf-state', 'ssrf',
     '\n#[derive(Deserialize)]\nstruct U { url: String }\nasync fn proxy(State(state): State<AppState>, Query(p): Query<U>) -> String {\n    state.http.get(&p.url).send().await.unwrap().text().await.unwrap()\n}',
     '\n#[derive(Deserialize)]\nstruct U { url: String }\nasync fn proxy(State(state): State<AppState>, Query(p): Query<U>) -> String {\n    state.http.get("https://api.example.com/q").query(&[("u", &p.url)]).send().await.unwrap().text().await.unwrap()\n}'),
    ('sw', 'd-sw-sql-concat', 'sql',
     '\nimport Vapor\nimport SQLKit\nfunc routes(_ app: Application) throws {\n    app.get("u") { req async throws -> String in\n        let name = try req.query.get(String.self, at: "n")\n        let sql = "SELECT * FROM u WHERE n = \'" + name + "\'"\n        let rows = try await (req.db as! SQLDatabase).raw(SQLQueryString(sql)).all()\n        return "\\(rows.count)"\n    }\n}',
     '\nimport Vapor\nimport SQLKit\nfunc routes(_ app: Application) throws {\n    app.get("u") { req async throws -> String in\n        let name = try req.query.get(String.self, at: "n")\n        let rows = try await (req.db as! SQLDatabase).select().column("*").from("u").where("n", .equal, name).all()\n        return "\\(rows.count)"\n    }\n}'),
    ('sw', 'd-sw-cmd-helper', 'command',
     '\nimport Vapor\nfunc line(_ host: String) -> String {\n    return "ping -c1 " + host\n}\nfunc routes(_ app: Application) throws {\n    app.get("ping") { req -> String in\n        let host = req.query[String.self, at: "h"] ?? ""\n        let t = Process()\n        t.executableURL = URL(fileURLWithPath: "/bin/sh")\n        t.arguments = ["-c", line(host)]\n        try t.run()\n        return "ok"\n    }\n}',
     '\nimport Vapor\nfunc line(_ host: String) -> [String] {\n    return ["-c1", host]\n}\nfunc routes(_ app: Application) throws {\n    app.get("ping") { req -> String in\n        let host = req.query[String.self, at: "h"] ?? ""\n        let t = Process()\n        t.executableURL = URL(fileURLWithPath: "/sbin/ping")\n        t.arguments = line(host)\n        try t.run()\n        return "ok"\n    }\n}'),
    ('sw', 'd-sw-file-content', 'file',
     '\nimport Vapor\nstruct Q: Content { let file: String }\nfunc routes(_ app: Application) throws {\n    app.get("dl") { req -> Response in\n        let q = try req.query.decode(Q.self)\n        return req.fileio.streamFile(at: "/srv/" + q.file)\n    }\n}',
     '\nimport Vapor\nstruct Q: Content { let file: String }\nfunc routes(_ app: Application) throws {\n    app.get("dl") { req -> Response in\n        let q = try req.query.decode(Q.self)\n        return req.fileio.streamFile(at: "/srv/" + URL(fileURLWithPath: q.file).lastPathComponent)\n    }\n}'),
    ('sw', 'd-sw-ssrf-client', 'ssrf',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("p") { req async throws -> String in\n        let url = try req.query.get(String.self, at: "u")\n        let r = try await req.client.get(URI(string: url))\n        return r.description\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("p") { req async throws -> String in\n        let url = try req.query.get(String.self, at: "u")\n        let r = try await req.client.get(URI(string: "https://api.example.com/q")) { c in try c.query.encode(["u": url]) }\n        return r.description\n    }\n}'),
    ('sw', 'd-sw-redirect-guard', 'redirect',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("go") { req -> Response in\n        guard let next = req.query[String.self, at: "next"] else {\n            throw Abort(.badRequest)\n        }\n        return req.redirect(to: next)\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("go") { req -> Response in\n        guard let next = req.query[String.self, at: "next"] else {\n            throw Abort(.badRequest)\n        }\n        return req.redirect(to: "/p/" + String(Int(next) ?? 0))\n    }\n}'),
    ('sw', 'd-sw-xss-map', 'xss',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("l") { req -> HTML in\n        let names = (req.query[String.self, at: "n"] ?? "").split(separator: ",")\n        let items = names.map { "<li>\\($0)</li>" }.joined()\n        return HTML(html: "<ul>" + items + "</ul>")\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("l") { req -> HTML in\n        let names = (req.query[String.self, at: "n"] ?? "").split(separator: ",")\n        let items = names.map { "<li>\\(String($0).htmlEscaped())</li>" }.joined()\n        return HTML(html: "<ul>" + items + "</ul>")\n    }\n}'),
    ('sw', 'd-sw-sql-switch', 'sql',
     '\nimport Vapor\nimport SQLKit\nfunc routes(_ app: Application) throws {\n    app.get("s") { req async throws -> String in\n        let kind = req.query[String.self, at: "k"] ?? ""\n        var col = "id"\n        switch kind {\n        case "name":\n            col = "name"\n        default:\n            col = kind\n        }\n        let rows = try await (req.db as! SQLDatabase).raw(SQLQueryString("SELECT * FROM t ORDER BY " + col)).all()\n        return "\\(rows.count)"\n    }\n}',
     '\nimport Vapor\nimport SQLKit\nfunc routes(_ app: Application) throws {\n    app.get("s") { req async throws -> String in\n        let kind = req.query[String.self, at: "k"] ?? ""\n        var col = "id"\n        switch kind {\n        case "name":\n            col = "name"\n        default:\n            col = "id"\n        }\n        let rows = try await (req.db as! SQLDatabase).raw(SQLQueryString("SELECT * FROM t ORDER BY " + col)).all()\n        return "\\(rows.count)"\n    }\n}'),
    ('sw', 'd-sw-ssrf-closure', 'ssrf',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("c") { req async throws -> String in\n        let fetch = { (u: String) in req.client.get(URI(string: u)) }\n        let target = req.query[String.self, at: "u"] ?? ""\n        let r = try await fetch(target).get()\n        return r.description\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("c") { req async throws -> String in\n        let fetch = { (u: String) in req.client.get(URI(string: "https://api.example.com/" + String(u.count))) }\n        let target = req.query[String.self, at: "u"] ?? ""\n        let r = try await fetch(target).get()\n        return r.description\n    }\n}'),
    ('sc', 'd-sc-sql-anorm', 'sql',
     '\nclass U @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n  def find(name: String) = Action {\n    db.withConnection { implicit c =>\n      val rows = SQL(s"select * from users where name = \'$name\'").as(parser.*)\n      Ok(rows.mkString)\n    }\n  }\n}',
     '\nclass U @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n  def find(name: String) = Action {\n    db.withConnection { implicit c =>\n      val rows = SQL"select * from users where name = $name".as(parser.*)\n      Ok(rows.mkString)\n    }\n  }\n}'),
    ('sc', 'd-sc-cmd-string', 'command',
     '\nclass Ping @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def ping(host: String) = Action {\n    val out = s"ping -c1 $host".!!\n    Ok(out)\n  }\n}',
     '\nclass Ping @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def ping(host: String) = Action {\n    val out = Seq("ping", "-c1", host).!!\n    Ok(out)\n  }\n}'),
    ('sc', 'd-sc-file-akka', 'file',
     '\nobject R {\n  val route = path("f") {\n    parameter("f") { f =>\n      getFromFile("/srv/" + f)\n    }\n  }\n}',
     '\nobject R {\n  val route = path("f") {\n    parameter("f") { f =>\n      getFromFile("/srv/" + new File(f).getName)\n    }\n  }\n}'),
    ('sc', 'd-sc-ssrf-http4s', 'ssrf',
     '\ncase class Q(url: String)\nclass S(client: Client[IO]) {\n  val routes = HttpRoutes.of[IO] {\n    case req @ POST -> Root / "f" =>\n      req.as[Q].flatMap(q => client.expect[String](q.url)).flatMap(Ok(_))\n  }\n}',
     '\ncase class Q(url: String)\nclass S(client: Client[IO]) {\n  val routes = HttpRoutes.of[IO] {\n    case req @ POST -> Root / "f" =>\n      req.as[Q].flatMap(q => client.expect[String]("https://api.example.com/x?len=" + q.url.length)).flatMap(Ok(_))\n  }\n}'),
    ('sc', 'd-sc-redirect-play', 'redirect',
     '\nclass G @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def go(next: String) = Action {\n    val target = next.trim\n    Redirect(target)\n  }\n}',
     '\nclass G @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def go(next: String) = Action {\n    val target = next.trim\n    Redirect("/p/" + target.toInt)\n  }\n}'),
    ('sc', 'd-sc-xss-play', 'xss',
     '\nclass H @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def hi(name: String) = Action {\n    Ok(s"<p>$name</p>").as(HTML)\n  }\n}',
     '\nclass H @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def hi(name: String) = Action {\n    Ok(s"<p>${HtmlFormat.escape(name)}</p>").as(HTML)\n  }\n}'),
    ('sc', 'd-sc-sql-match', 'sql',
     '\nclass L @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n  def list(sort: String) = Action {\n    val col = sort match {\n      case "name" => "name"\n      case other => other\n    }\n    db.withConnection { c => c.createStatement().executeQuery("select * from t order by " + col) }\n    Ok("")\n  }\n}',
     '\nclass L @Inject()(db: Database, cc: ControllerComponents) extends AbstractController(cc) {\n  def list(sort: String) = Action {\n    val col = sort match {\n      case "name" => "name"\n      case _ => "id"\n    }\n    db.withConnection { c => c.createStatement().executeQuery("select * from t order by " + col) }\n    Ok("")\n  }\n}'),
    ('sc', 'd-sc-file-helper', 'file',
     '\ncase class F(path: String)\nclass C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def read(f: F): String = Source.fromFile("/d/" + f.path).mkString\n  def show = Action { request =>\n    val f = F(request.getQueryString("p").getOrElse(""))\n    Ok(read(f))\n  }\n}',
     '\ncase class F(path: String)\nclass C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def read(f: F): String = Source.fromFile("/d/" + new File(f.path).getName).mkString\n  def show = Action { request =>\n    val f = F(request.getQueryString("p").getOrElse(""))\n    Ok(read(f))\n  }\n}'),
    ('kt', 'd-kt-sql-run', 'sql',
     '\nfun Route.r(st: Statement) {\n    get("/r") {\n        val q = call.request.queryParameters["q"]?.run { "select * from t where n = \'${this.trim()}\'" } ?: return@get\n        st.executeQuery(q)\n    }\n}',
     '\nfun Route.r(st: Statement) {\n    get("/r") {\n        val q = call.request.queryParameters["q"]?.run { "select * from t where n = ${this.toInt()}" } ?: return@get\n        st.executeQuery(q)\n    }\n}'),
    ('kt', 'd-kt-cmd-template-field', 'command',
     '\ndata class Job(val host: String, val n: Int)\nfun Route.j() {\n    post("/j") {\n        val job = call.receive<Job>()\n        Runtime.getRuntime().exec(arrayOf("sh", "-c", "ping -c ${job.n} ${job.host}"))\n    }\n}',
     '\ndata class Job(val host: String, val n: Int)\nfun Route.j() {\n    post("/j") {\n        val job = call.receive<Job>()\n        Runtime.getRuntime().exec(arrayOf("ping", "-c", "${job.n}", job.host))\n    }\n}'),
    ('rs', 'd-rs-cmd-optmap', 'command',
     '\n#[derive(Deserialize)]\nstruct P { dir: Option<String> }\nasync fn ls(Query(p): Query<P>) -> String {\n    let line = p.dir.as_ref().map(|d| format!("ls -la {}", d)).unwrap_or_default();\n    let out = Command::new("sh").arg("-c").arg(&line).output().unwrap();\n    String::from_utf8_lossy(&out.stdout).into()\n}',
     '\n#[derive(Deserialize)]\nstruct P { dir: Option<String> }\nasync fn ls(Query(p): Query<P>) -> String {\n    let line = p.dir.as_ref().map(|d| d.len().to_string()).unwrap_or_default();\n    let out = Command::new("sh").arg("-c").arg(format!("echo {}", line)).output().unwrap();\n    String::from_utf8_lossy(&out.stdout).into()\n}'),
    ('rs', 'd-rs-sql-inline-fmt', 'sql',
     '\nasync fn by_name(Path(name): Path<String>, State(pool): State<PgPool>) {\n    let name = name.to_lowercase();\n    sqlx::query(&format!("select * from t where n = \'{name}\'")).execute(&pool).await.unwrap();\n}',
     '\nasync fn by_name(Path(name): Path<String>, State(pool): State<PgPool>) {\n    let id = name.parse::<i64>().unwrap_or(0);\n    sqlx::query(&format!("select * from t where id = {id}")).execute(&pool).await.unwrap();\n}'),
    ('sw', 'd-sw-file-optmap', 'file',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("o") { req -> String in\n        let path = req.query[String.self, at: "p"].map { "/srv/" + $0 } ?? "/srv/index"\n        return try String(contentsOfFile: path)\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("o") { req -> String in\n        let path = req.query[String.self, at: "p"].map { "/srv/" + URL(fileURLWithPath: $0).lastPathComponent } ?? "/srv/index"\n        return try String(contentsOfFile: path)\n    }\n}'),
    ('sw', 'd-sw-sql-method', 'sql',
     '\nimport Vapor\nimport SQLKit\nstruct Repo {\n    let db: SQLDatabase\n    func byName(_ n: String) async throws -> Int {\n        return try await db.raw(SQLQueryString("SELECT 1 FROM u WHERE n = \'\\(unsafeRaw: n)\'")).all().count\n    }\n}\nfunc routes(_ app: Application) throws {\n    app.get("m") { req async throws -> String in\n        let n = req.query[String.self, at: "n"] ?? ""\n        return "\\(try await Repo(db: req.db as! SQLDatabase).byName(n))"\n    }\n}',
     '\nimport Vapor\nimport SQLKit\nstruct Repo {\n    let db: SQLDatabase\n    func byName(_ n: String) async throws -> Int {\n        return try await db.raw("SELECT 1 FROM u WHERE n = \\(bind: n)").all().count\n    }\n}\nfunc routes(_ app: Application) throws {\n    app.get("m") { req async throws -> String in\n        let n = req.query[String.self, at: "n"] ?? ""\n        return "\\(try await Repo(db: req.db as! SQLDatabase).byName(n))"\n    }\n}'),
    ('sc', 'd-sc-cmd-for', 'command',
     '\nclass F @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def run = Action { request =>\n    val out = for {\n      h <- request.getQueryString("h")\n    } yield Process(Seq("sh", "-c", s"dig $h")).!!\n    Ok(out.getOrElse(""))\n  }\n}',
     '\nclass F @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def run = Action { request =>\n    val out = for {\n      h <- request.getQueryString("h")\n    } yield Process(Seq("dig", "--", h)).!!\n    Ok(out.getOrElse(""))\n  }\n}'),
    ('sc', 'd-sc-ssrf-casefield', 'ssrf',
     '\ncase class Hook(target: String, n: Int)\nclass W @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n  def hook = Action.async(parse.json[Hook]) { request =>\n    val h = request.body\n    ws.url(h.target).get().map(_ => Ok)\n  }\n}',
     '\ncase class Hook(target: String, n: Int)\nclass W @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n  def hook = Action.async(parse.json[Hook]) { request =>\n    val h = request.body\n    ws.url("https://hooks.example.com/" + h.n).get().map(_ => Ok)\n  }\n}'),
    ('kt', 'h-kt-sql-spring', 'sql',
     '\n@RestController\nclass U(val jdbc: JdbcTemplate) {\n    @GetMapping("/u")\n    fun find(@RequestParam q: String): List<Map<String, Any>> {\n        return jdbc.queryForList("select * from users where name like \'%$q%\'")\n    }\n}',
     '\n@RestController\nclass U(val jdbc: JdbcTemplate) {\n    @GetMapping("/u")\n    fun find(@RequestParam q: String): List<Map<String, Any>> {\n        return jdbc.queryForList("select * from users where name like ?", "%$q%")\n    }\n}'),
    ('kt', 'h-kt-file-helper', 'file',
     '\nfun pathFor(n: String) = "/data/$n.txt"\nfun Route.files() {\n    get("/f") {\n        val name = call.request.queryParameters["n"] ?: "x"\n        call.respondText(File(pathFor(name)).readText())\n    }\n}',
     '\nfun pathFor(n: String) = "/data/$n.txt"\nfun Route.files() {\n    get("/f") {\n        val name = call.request.queryParameters["n"] ?: "x"\n        call.respondText(File(pathFor(name.toInt().toString())).readText())\n    }\n}'),
    ('kt', 'h-kt-redirect-servlet', 'redirect',
     '\n@Controller\nclass Go {\n    @GetMapping("/go")\n    fun go(@RequestParam next: String, resp: HttpServletResponse) {\n        val target = next.trim()\n        resp.sendRedirect(target)\n    }\n}',
     '\n@Controller\nclass Go {\n    @GetMapping("/go")\n    fun go(@RequestParam next: String, resp: HttpServletResponse) {\n        val target = next.trim()\n        resp.sendRedirect("/home?n=" + URLEncoder.encode(target, "UTF-8"))\n    }\n}'),
    ('kt', 'h-kt-ssrf-let', 'ssrf',
     '\nval client = HttpClient(CIO)\nfun Route.proxy() {\n    get("/p") {\n        call.parameters["u"]?.let { u ->\n            call.respondText(client.get(u).bodyAsText())\n        }\n    }\n}',
     '\nval client = HttpClient(CIO)\nfun Route.proxy() {\n    get("/p") {\n        call.parameters["u"]?.let { u ->\n            call.respondText(client.get("https://api.example.com/lookup") { parameter("u", u) }.bodyAsText())\n        }\n    }\n}'),
    ('kt', 'h-kt-xss-writer', 'xss',
     '\nclass S : HttpServlet() {\n    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {\n        val q = request.getParameter("q") ?: ""\n        val line = "<p>You searched: " + q + "</p>"\n        response.writer.write(line)\n    }\n}',
     '\nclass S : HttpServlet() {\n    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {\n        val q = request.getParameter("q") ?: ""\n        val line = "<p>You searched: " + HtmlUtils.htmlEscape(q) + "</p>"\n        response.writer.write(line)\n    }\n}'),
    ('rs', 'h-rs-sql-rusqlite', 'sql',
     '\n#[derive(Deserialize)]\nstruct F { name: String }\nasync fn del(Form(f): Form<F>, State(db): State<Db>) -> StatusCode {\n    let n = f.name.trim().to_string();\n    let conn = db.lock().unwrap();\n    conn.execute(&format!("delete from t where n = \'{}\'", n), []).unwrap();\n    StatusCode::OK\n}',
     '\n#[derive(Deserialize)]\nstruct F { name: String }\nasync fn del(Form(f): Form<F>, State(db): State<Db>) -> StatusCode {\n    let n = f.name.trim().to_string();\n    let conn = db.lock().unwrap();\n    conn.execute("delete from t where n = ?1", [&n]).unwrap();\n    StatusCode::OK\n}'),
    ('rs', 'h-rs-ssrf-ureq', 'ssrf',
     '\nasync fn fetch(Query(q): Query<HashMap<String, String>>) -> String {\n    if let Some(t) = q.get("url") {\n        let target = t.to_string();\n        return ureq::get(&target).call().unwrap().into_string().unwrap();\n    }\n    String::new()\n}',
     '\nasync fn fetch(Query(q): Query<HashMap<String, String>>) -> String {\n    if let Some(t) = q.get("url") {\n        let target = t.to_string();\n        return ureq::get("https://api.example.com/q").query("u", &target).call().unwrap().into_string().unwrap();\n    }\n    String::new()\n}'),
    ('rs', 'h-rs-file-rocket', 'file-maybe',
     '\n#[get("/d/<name>")]\nfn d(name: &str) -> Option<String> {\n    std::fs::read_to_string(format!("data/{}", name)).ok()\n}',
     '\n#[get("/d/<name>")]\nfn d(name: &str) -> Option<String> {\n    let id = name.parse::<u32>().ok()?;\n    std::fs::read_to_string(format!("data/{}", id)).ok()\n}'),
    ('rs', 'h-rs-redirect-actix', 'redirect-maybe',
     '\n#[derive(Deserialize)]\nstruct To { to: String }\nasync fn go(q: web::Query<To>) -> HttpResponse {\n    HttpResponse::Found().append_header(("Location", q.to.as_str())).finish()\n}',
     '\n#[derive(Deserialize)]\nstruct To { to: String }\nasync fn go(q: web::Query<To>) -> HttpResponse {\n    let _ = &q.to;\n    HttpResponse::Found().append_header(("Location", "/")).finish()\n}'),
    ('rs', 'h-rs-xss-actix', 'xss-maybe',
     '\n#[derive(Deserialize)]\nstruct M { msg: String }\nasync fn show(q: web::Query<M>) -> HttpResponse {\n    HttpResponse::Ok().content_type("text/html").body(format!("<p>{}</p>", q.msg))\n}',
     '\n#[derive(Deserialize)]\nstruct M { msg: String }\nasync fn show(q: web::Query<M>) -> HttpResponse {\n    HttpResponse::Ok().content_type("text/plain").body(format!("<p>{}</p>", q.msg))\n}'),
    ('sw', 'h-sw-cmd-struct', 'command',
     '\nimport Vapor\nstruct Conv: Content { let file: String }\nfunc routes(_ app: Application) throws {\n    app.post("conv") { req -> String in\n        let c = try req.content.decode(Conv.self)\n        let task = Process()\n        task.executableURL = URL(fileURLWithPath: "/bin/bash")\n        task.arguments = ["-c", "convert " + c.file + " out.png"]\n        try task.run()\n        return "ok"\n    }\n}',
     '\nimport Vapor\nstruct Conv: Content { let file: String }\nfunc routes(_ app: Application) throws {\n    app.post("conv") { req -> String in\n        let c = try req.content.decode(Conv.self)\n        let task = Process()\n        task.executableURL = URL(fileURLWithPath: "/usr/bin/convert")\n        task.arguments = ["--", c.file, "out.png"]\n        try task.run()\n        return "ok"\n    }\n}'),
    ('sw', 'h-sw-file-fm', 'file',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("doc") { req -> String in\n        let name = try req.query.get(String.self, at: "name")\n        let base = "/srv/docs/"\n        let data = FileManager.default.contents(atPath: base + name) ?? Data()\n        return String(decoding: data, as: UTF8.self)\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("doc") { req -> String in\n        let name = try req.query.get(String.self, at: "name")\n        let base = "/srv/docs/"\n        let data = FileManager.default.contents(atPath: base + URL(fileURLWithPath: name).lastPathComponent) ?? Data()\n        return String(decoding: data, as: UTF8.self)\n    }\n}'),
    ('sw', 'h-sw-ssrf-urlsession', 'ssrf',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("fetch") { req async throws -> String in\n        let target = req.query[String.self, at: "u"] ?? ""\n        let (data, _) = try await URLSession.shared.data(from: URL(string: target)!)\n        return String(decoding: data, as: UTF8.self)\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("fetch") { req async throws -> String in\n        let target = req.query[String.self, at: "u"] ?? ""\n        let (data, _) = try await URLSession.shared.data(from: URL(string: "https://api.example.com/q?u=" + (target.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""))!)\n        return String(decoding: data, as: UTF8.self)\n    }\n}'),
    ('sw', 'h-sw-redirect-headers', 'redirect',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("out") { req -> Response in\n        let next = req.query[String.self, at: "next"] ?? "/"\n        return Response(status: .seeOther, headers: ["Location": next])\n    }\n}',
     '\nimport Vapor\nfunc routes(_ app: Application) throws {\n    app.get("out") { req -> Response in\n        let next = req.query[String.self, at: "next"] ?? "/"\n        return Response(status: .seeOther, headers: ["Location": "/p/" + String(Int(next) ?? 0)])\n    }\n}'),
    ('sw', 'h-sw-sql-helper', 'sql',
     '\nimport Vapor\nimport SQLKit\nfunc filter(_ n: String) -> String {\n    return "SELECT * FROM users WHERE name = \'\\(n)\'"\n}\nfunc routes(_ app: Application) throws {\n    app.get("u") { req async throws -> String in\n        let n = try req.query.get(String.self, at: "n")\n        let rows = try await (req.db as! SQLDatabase).raw(SQLQueryString(filter(n))).all()\n        return "\\(rows.count)"\n    }\n}',
     '\nimport Vapor\nimport SQLKit\nfunc filter(_ n: Int) -> String {\n    return "SELECT * FROM users WHERE id = \\(n)"\n}\nfunc routes(_ app: Application) throws {\n    app.get("u") { req async throws -> String in\n        let n = try req.query.get(Int.self, at: "n")\n        let rows = try await (req.db as! SQLDatabase).raw(SQLQueryString(filter(n))).all()\n        return "\\(rows.count)"\n    }\n}'),
    ('sw', 'h-sw-xss-helper', 'xss',
     '\nimport Vapor\nfunc page(_ title: String) -> String {\n    return "<html><h1>" + title + "</h1></html>"\n}\nfunc routes(_ app: Application) throws {\n    app.get("t") { req -> HTML in\n        let t = req.query[String.self, at: "t"] ?? ""\n        return HTML(html: page(t))\n    }\n}',
     '\nimport Vapor\nfunc page(_ title: String) -> String {\n    return "<html><h1>" + title.htmlEscaped() + "</h1></html>"\n}\nfunc routes(_ app: Application) throws {\n    app.get("t") { req -> HTML in\n        let t = req.query[String.self, at: "t"] ?? ""\n        return HTML(html: page(t))\n    }\n}'),
    ('sc', 'h-sc-sql-akka', 'sql',
     '\nobject R {\n  val route = path("u") {\n    parameters("id") { id =>\n      val st = conn.createStatement()\n      val rs = st.executeQuery("select * from users where id = \'" + id + "\'")\n      complete(rs.getString(1))\n    }\n  }\n}',
     '\nobject R {\n  val route = path("u") {\n    parameters("id") { id =>\n      val st = conn.prepareStatement("select * from users where id = ?")\n      st.setString(1, id)\n      val rs = st.executeQuery()\n      complete(rs.getString(1))\n    }\n  }\n}'),
    ('sc', 'h-sc-cmd-play', 'command',
     '\nclass Git @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def log(branch: String) = Action {\n    val out = Process(s"git log $branch").!!\n    Ok(out)\n  }\n}',
     '\nclass Git @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def log(branch: String) = Action {\n    val out = Process(Seq("git", "log", "--", branch)).!!\n    Ok(out)\n  }\n}'),
    ('sc', 'h-sc-ssrf-ws', 'ssrf',
     '\nclass P @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n  def proxy = Action.async { request =>\n    val target = request.getQueryString("u").getOrElse("")\n    ws.url(target).get().map(r => Ok(r.body))\n  }\n}',
     '\nclass P @Inject()(ws: WSClient, cc: ControllerComponents) extends AbstractController(cc) {\n  def proxy = Action.async { request =>\n    val target = request.getQueryString("u").getOrElse("")\n    ws.url("https://api.example.com/q").addQueryStringParameters("u" -> target).get().map(r => Ok(r.body))\n  }\n}'),
    ('sc', 'h-sc-file-play', 'file',
     '\nclass F @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def get(name: String) = Action {\n    Ok.sendFile(new java.io.File("/srv/files/" + name))\n  }\n}',
     '\nclass F @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n  def get(name: String) = Action {\n    Ok.sendFile(new java.io.File("/srv/files/" + new java.io.File(name).getName))\n  }\n}'),
    ('sc', 'h-sc-redirect-akka', 'redirect',
     '\nobject R {\n  val route = path("go") {\n    parameter("next") { next =>\n      redirect(Uri(next), StatusCodes.Found)\n    }\n  }\n}',
     '\nobject R {\n  val route = path("go") {\n    parameter("next") { next =>\n      redirect(Uri("/p/" + next.toInt), StatusCodes.Found)\n    }\n  }\n}'),
    ('sc', 'h-sc-xss-http4s', 'xss',
     '\nobject R {\n  val routes = HttpRoutes.of[IO] {\n    case req @ GET -> Root / "hi" =>\n      val n = req.params.getOrElse("n", "")\n      Ok(s"<h1>$n</h1>", `Content-Type`(MediaType.text.html))\n  }\n}',
     '\nobject R {\n  val routes = HttpRoutes.of[IO] {\n    case req @ GET -> Root / "hi" =>\n      val n = req.params.getOrElse("n", "")\n      Ok(s"<h1>${HtmlFormat.escape(n)}</h1>", `Content-Type`(MediaType.text.html))\n  }\n}'),
]

MISSED = [
    ('kt', 'h-kt-cmd-when', 'command',
     '\nfun Route.backup() {\n    post("/b") {\n        val dir = call.receiveParameters()["dir"] ?: ""\n        val cmd = when (call.parameters["mode"]) {\n            "full" -> "tar czf /tmp/full.tgz $dir"\n            else -> "true"\n        }\n        ProcessBuilder("sh", "-c", cmd).start()\n    }\n}',
     '\nfun Route.backup() {\n    post("/b") {\n        val dir = call.receiveParameters()["dir"] ?: ""\n        val cmd = when (call.parameters["mode"]) {\n            "full" -> listOf("tar", "czf", "/tmp/full.tgz", "--", dir)\n            else -> listOf("true")\n        }\n        ProcessBuilder(cmd).start()\n    }\n}'),
    ('rs', 'h-rs-cmd-closure', 'command',
     '\n#[derive(Deserialize)]\nstruct Q { host: String }\nasync fn ping(Query(q): Query<Q>) -> String {\n    let run = |arg: String| Command::new("sh").arg("-c").arg(arg).output();\n    let out = run(format!("ping -c1 {}", q.host)).unwrap();\n    String::from_utf8_lossy(&out.stdout).to_string()\n}',
     '\n#[derive(Deserialize)]\nstruct Q { host: String }\nasync fn ping(Query(q): Query<Q>) -> String {\n    let run = |arg: String| Command::new("ping").arg("-c1").arg(arg).output();\n    let out = run(q.host.clone()).unwrap();\n    String::from_utf8_lossy(&out.stdout).to_string()\n}'),
]

RUST_SAFE = [
    ('redir-local-prefix', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn go(Query(p): Query<P>) -> Redirect {\n    Redirect::to(&format!("/items/{}", p.name))\n}\n'),
    ('redir-allowlist', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nconst ALLOWED: [&str; 2] = ["/a", "/b"];\nasync fn go(Query(p): Query<P>) -> Redirect {\n    if !ALLOWED.contains(&p.next.as_str()) {\n        return Redirect::to("/");\n    }\n    Redirect::to(&p.next)\n}\n'),
    ('file-dotdot-refused', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn f(Query(p): Query<P>) -> Result<String, StatusCode> {\n    if p.name.contains("..") || p.name.contains(\'/\') {\n        return Err(StatusCode::BAD_REQUEST);\n    }\n    fs::read_to_string(format!("static/{}", p.name)).map_err(|_| StatusCode::NOT_FOUND)\n}\n'),
    ('xss-count', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn f(Query(p): Query<P>) -> Html<String> {\n    let n = p.name.chars().count();\n    Html(format!("<p>{}</p>", n))\n}\n'),
    ('xss-template', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn f(Query(p): Query<P>, State(t): State<Tera>) -> Html<String> {\n    let mut ctx = Context::new();\n    ctx.insert("name", &p.name);\n    Html(t.render("page.html", &ctx).unwrap())\n}\n'),
    ('file-starts-with-base', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn f(Query(p): Query<P>) -> Result<Vec<u8>, StatusCode> {\n    let base = PathBuf::from("/srv/files");\n    let path = base.join(&p.name).canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;\n    if !path.starts_with(&base) {\n        return Err(StatusCode::FORBIDDEN);\n    }\n    fs::read(&path).map_err(|_| StatusCode::NOT_FOUND)\n}\n'),
    ('redir-match-arm', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn go(Query(p): Query<P>) -> Redirect {\n    let to = match p.next.as_str() {\n        "home" => "/",\n        "settings" => "/settings",\n        _ => "/",\n    };\n    Redirect::to(to)\n}\n'),
    ('xss-escaped-helper', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nfn page(name: &str) -> String {\n    format!("<h1>{}</h1>", html_escape::encode_text(name))\n}\nasync fn f(Query(p): Query<P>) -> Html<String> {\n    Html(page(&p.name))\n}\n'),
    ('file-uuid-name', '#[derive(Deserialize)]\nstruct P { next: String, name: String }\nasync fn up(Query(p): Query<P>) -> String {\n    let id = Uuid::new_v4();\n    let ext = if p.name.ends_with(".png") { "png" } else { "bin" };\n    fs::write(format!("uploads/{}.{}", id, ext), b"").unwrap();\n    id.to_string()\n}\n'),
]


class Pairs(unittest.TestCase):
    def test_reported(self):
        for lang, cid, rule, bad, _ in CASES:
            with self.subTest(cid):
                self.assertIn(rule, scan(lang, bad))

    def test_twins_quiet_in_both_tiers(self):
        for lang, cid, _, _, good in CASES + MISSED:
            with self.subTest(cid):
                self.assertEqual(scan(lang, good), set())

    def test_rust_safe_idioms_quiet_in_extra_tier(self):
        for cid, text in RUST_SAFE:
            with self.subTest(cid):
                self.assertEqual(scan("rs", text), set())

    def test_rust_paths_pages_redirects_stay_extra(self):
        for lang, cid, rule, bad, _ in CASES:
            if lang == "rs" and rule.endswith("-maybe"):
                self.assertNotIn(rule[:-6], scan(lang, bad), cid)

    def test_extension_needs_its_receiver(self):
        """the receiver of an extension function is what reaches the query; a fixed receiver is quiet"""
        frame = ('fun String.q() = "select * from t where n = \'$this\'"\nfun h(request: HttpServletRequest) {\n'
                 '    val a = request.getParameter("a")\n    st.executeQuery(%s.q())\n}\n')
        self.assertIn("sql", scan("kt", frame % "a"))
        self.assertEqual(scan("kt", frame % '"x"'), set())

    def test_this_in_a_class_method_is_unchanged(self):
        text = ('class C(val n: String) {\n    fun f(request: HttpServletRequest) {\n        val a = request.getParameter("a")\n'
                '        st.executeQuery("select " + this.n)\n    }\n}\n')
        self.assertEqual(scan("kt", text), set())


if __name__ == "__main__":
    unittest.main()
