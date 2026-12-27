"""Rust, Swift, Scala and deeper Kotlin followers: traced input is reported, checked, bound or fixed values are not. Our own samples."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


KT, RS, SW, SC = (load("vorwatch-" + n) for n in ("ktflow", "rsflow", "swiftflow", "scalaflow"))
FAILED, COUNT = [], [0]


def check(name, ok, more=""):
    COUNT[0] += 1
    if not ok:
        FAILED.append(name)
        print("FAIL", name, more)


K = "fun h(request: HttpServletRequest) {\n    val a = request.getParameter(\"a\")\n"
KOTLIN = {
    "also with its body on more lines": ("sql", 5, K + "    a.trim().also { v ->\n        log.info(v)\n        st.executeQuery(\"select $v\")\n    }\n}"),
    "when used as a value": ("sql", 7, K + "    val q = when {\n        a == null -> \"select 1\"\n        else -> \"select $a\"\n    }\n    st.executeQuery(q)\n}"),
    "try used as a value": ("file", 4, K + "    val p = try { a.trim() } catch (e: Exception) { \"\" }\n    File(p).readText()\n}"),
    "chained lambdas": ("command", 3, K + "    a?.split(\",\")?.map { it.trim() }?.forEach { Runtime.getRuntime().exec(it) }\n}"),
    "destructured": ("sql", 4, K + "    val (x, y) = a.split(\":\")\n    st.executeQuery(\"select $y\")\n}"),
    "for loop": ("file", 4, K + "    for (p in a.split(\",\")) {\n        File(p).delete()\n    }\n}"),
    "string builder": ("sql", 5, K + "    val sb = StringBuilder(\"select \")\n    sb.append(a)\n    st.executeQuery(sb.toString())\n}"),
    "raw string": ("sql", 3, K + "    st.executeQuery(\"\"\"select \"x\"\n        from t where n = '$a'\"\"\")\n}"),
    "javalin": ("redirect", 2, "app.get(\"/x\") { ctx ->\n    ctx.redirect(ctx.queryParam(\"to\")!!)\n}"),
    "method of a typed field": ("sql", 9, "class C(private val store: Store) {\n    @GetMapping(\"/x\")\n    fun x(@RequestParam n: String) = store.find(n)\n}\n"
                                          "\nclass Store {\n    fun other() = 1\n    fun find(v: String) =\n        st.executeQuery(\"select $v\")\n}"),
    "named argument": ("file", 5, K + "    save(name = a, id = \"1\")\n}\nfun save(id: String, name: String) { File(name).delete() }"),
}
KOTLIN_GOOD = {
    "let to a number": K + "    val n = a?.let { it.toInt() } ?: 0\n    st.executeQuery(\"select $n\")\n}",
    "when over a fixed list": K + "    val col = when (a) {\n        \"name\" -> \"name\"\n        else -> \"id\"\n    }\n    st.executeQuery(\"select 1 order by $col\")\n}",
    "if test only": K + "    val col = if (a == \"x\") \"name\" else \"id\"\n    st.executeQuery(\"select 1 order by $col\")\n}",
    "a new name in a block": K + "    if (true) {\n        val a = \"users\"\n        st.executeQuery(\"select 1 from $a\")\n    }\n}",
    "fixed host": K + "    URL(\"https://api.example.com/u/$a\").readText()\n}",
    "own base address": K + "    client.get(\"$baseUrl/u/$a\")\n}",
    "local path": K + "    response.sendRedirect(\"/users/$a\")\n}",
    "looked up in a table": K + "    val t = TABLES_BY_NAME[a]\n    val u = tables[a]\n    st.executeQuery(\"select 1 from $t$u\")\n}",
    "what the database holds": K + "    val u = userRepository.findByName(a)\n    File(u.path).readText()\n}",
    "number field": "data class Q(val id: Long, val name: String)\nfun h(@RequestBody q: Q) {\n    st.executeQuery(\"select ${q.id}\")\n}",
    "dots refused": K + "    if (a.contains(\"..\")) {\n        throw IllegalArgumentException()\n    }\n    File(\"/srv\", a).readText()\n}",
    "resolved path": K + "    val f = File(base, a).canonicalFile\n    if (!f.startsWith(base)) return\n    File(f, \"x\").readText()\n}",
    "lambda name ends": K + "    a.let { v -> log.info(v) }\n    st.executeQuery(\"select $v\")\n}",
}
R = "async fn h(Query(p): Query<Params>, State(pool): State<PgPool>) -> Result<String> {\n"
RUST = {
    "actix extractor": ("file", 2, "async fn d(name: web::Path<String>) -> impl Responder {\n    NamedFile::open(format!(\"/srv/{}\", name))\n}"),
    "into_inner": ("command", 3, "async fn d(q: web::Query<P>) -> String {\n    let P { host, .. } = q.into_inner();\n    Command::new(\"sh\").arg(\"-c\").arg(format!(\"ping {host}\")).output();\n}"),
    "if let": ("sql", 3, R + "    if let Some(n) = p.name.as_ref() {\n        sqlx::query(&format!(\"select '{n}'\")).execute(&pool).await?;\n    }\n}"),
    "let else": ("file", 3, R + "    let Some(n) = p.name else { return Err(E) };\n    let t = fs::read_to_string(&n)?;\n}"),
    "match arms": ("ssrf", 3, R + "    match p.url.parse::<Url>() {\n        Ok(u) => reqwest::get(u).await?,\n        Err(_) => return Err(E),\n    };\n}"),
    "if as a value": ("sql", 7, R + "    let order = if p.desc {\n        format!(\"{} desc\", p.col)\n    } else {\n        \"id\".to_string()\n    };\n    conn.query(&format!(\"select 1 order by {order}\"), &[]);\n}"),
    "closure": ("sql", 3, R + "    web::block(move || {\n        conn.execute(&format!(\"delete from t where n = '{}'\", p.name), [])\n    }).await?;\n}"),
    "closure argument": ("file", 2, R + "    p.name.as_ref().map(|n| fs::remove_file(n));\n}"),
    "raw string": ("sql", 3, R + "    let q = format!(r#\"select \"a\" from t\n        where n = '{}'\"#, p.name);\n    diesel::sql_query(q).load(&mut c)?;\n}".replace("\n        where", " where")),
    "rocket route": ("file", 3, "#[get(\"/f/<name>\")]\nfn f(name: &str) -> Option<File> {\n    File::open(Path::new(\"/srv\").join(name)).ok()\n}"),
    "last expression returned": ("sql", 3, R + "    let q = build(&p.name);\n    sqlx::query(&q).fetch_all(&pool).await?;\n}\nfn build(n: &str) -> String {\n    let q = format!(\"select '{n}'\");\n    q\n}"),
    "method on a typed value": ("sql", 7, "async fn h(q: web::Query<P>, repo: web::Data<Repo>) -> String {\n    repo.find(&q.name)\n}\nstruct Repo;\nimpl Repo {\n    fn find(&self, n: &str) -> String {\n        self.conn.execute(&format!(\"select '{n}'\"), [])\n    }\n}"),
    "html answer": ("xss", 2, R + "    Ok(Html(format!(\"<p>{}</p>\", p.name)))\n}"),
    "location header": ("redirect", 2, "async fn r(q: web::Query<P>) -> HttpResponse {\n    HttpResponse::Found().append_header((\"Location\", q.to.clone())).finish()\n}"),
    "warp filter": ("sql", 4, "fn main() {\n    let r = warp::path::param().then(|n: String| async move {\n        let db = pool().await;\n        sqlx::query(&format!(\"select '{}'\", n)).fetch_one(&db).await;\n    });\n}"),
    "push_str": ("sql", 4, R + "    let mut q = String::from(\"select \");\n    q.push_str(&p.name);\n    sqlx::query(&q).execute(&pool).await?;\n}"),
}
RUST_GOOD = {
    "bound": R + "    sqlx::query(\"select $1\").bind(&p.name).execute(&pool).await?;\n}",
    "placeholders": R + "    conn.execute(\"insert into t values (?1)\", params![p.name])?;\n    stmt.query([&p.name])?;\n}",
    "typed number": R + "    let n: i64 = p.name.parse()?;\n    sqlx::query(&format!(\"select {n}\")).execute(&pool).await?;\n}",
    "number in the type": "async fn d(path: web::Path<(u32, Uuid)>) -> String {\n    let (a, b) = path.into_inner();\n    fs::read_to_string(format!(\"/srv/{a}/{b}\"))\n}",
    "one of two is text": "async fn d(Path((id, name)): Path<(u32, String)>) -> String {\n    fs::read_to_string(format!(\"/srv/{id}\"))\n}",
    "number field": "struct Params {\n    page: u32,\n    name: String,\n}\n" + R + "    sqlx::query(&format!(\"select 1 offset {}\", p.page)).execute(&pool).await?;\n}",
    "fixed list": R + "    if !ALLOWED.contains(&p.name.as_str()) {\n        return Err(E);\n    }\n    sqlx::query(&format!(\"select {}\", p.name)).execute(&pool).await?;\n}",
    "fixed host": R + "    let u = format!(\"https://api.example.com/{}\", p.name);\n    reqwest::get(&u).await?;\n}",
    "own base address": R + "    let r = client.get(format!(\"{}/u/{}\", self.base, p.name)).send().await?;\n}",
    "typed closure argument": "fn main() {\n    let r = warp::path::param().then(|n: u32| async move {\n        fs::read(format!(\"/srv/{n}\"))\n    });\n}",
    "program arguments": R + "    Command::new(\"ping\").arg(\"-c1\").arg(&p.name).output()?;\n}",
    "shadowed": R + "    let n = &p.name;\n    let n = \"users\";\n    sqlx::query(&format!(\"select 1 from {n}\")).execute(&pool).await?;\n}",
    "plain string with a hole": R + "    let name = &p.name;\n    let s = \"select {name}\";\n    sqlx::query(s).execute(&pool).await?;\n}",
    "tests module": "#[cfg(test)]\nmod tests {\n    async fn h(Path(p): Path<String>) -> String {\n        fs::read_to_string(p)\n    }\n}",
    "comment and lifetime": "/* a /* nested */ fs::read(req.uri()) */\nfn f<'a>(req: &'a HttpRequest) -> &'a str {\n    let c = '\"';\n    \"x\"\n}",
    "resolved path": R + "    let f = base.join(&p.name).canonicalize()?;\n    if !f.starts_with(&base) {\n        return Err(E);\n    }\n    fs::read(&f)?;\n}",
    "own containment check": R + "    let f = base.join(&p.name);\n    if !self.is_root_contained(&f).await {\n        return Err(E);\n    }\n    fs::read(&f)?;\n}",
    "a path is no extractor": "fn setup(dir: &Path) -> Result<()> {\n    fs::create_dir_all(dir)?;\n}",
    "checked in a function, error names it": "fn at(base: &Path, part: &str) -> Result<PathBuf> {\n    let p = base.join(part).clean();\n    if !p.starts_with(base) {\n        return Err(E::new(part));\n    }\n    Ok(p)\n}\n" + R + "    let f = at(&base, &p.name).map_err(|_| p.name)?;\n    fs::read(&f)?;\n}",
    "escaping template": R + "    HttpResponse::Ok().content_type(\"text/html\").body(Page { name: p.name }.render().unwrap())\n}",
    "chain over several lines": R + "    HttpResponse::Ok().content_type(\"text/html\").body(\n        Page { name: p.name }\n            .render()\n            .unwrap(),\n    )\n}",
    "file from the database": R + "    let u = sqlx::query_as(\"select $1\").bind(&p.name).fetch_one(&pool).await?;\n    fs::read(&u.path)?;\n}",
    "not a request": "fn f(name: &str) -> String {\n    fs::read_to_string(name)\n}",
}
S = "func h(req: Request) async throws -> Response {\n    guard let a = req.query[String.self, at: \"a\"] else { throw Abort(.badRequest) }\n"
SWIFT = {
    "guard let": ("sql", 3, S + "    try await db.raw(\"select '\\(raw: a)'\").run()\n}"),
    "if let": ("file", 3, "func h(req: Request) -> Data? {\n    if let f = req.parameters.get(\"f\") {\n        return FileManager.default.contents(atPath: \"/srv/\\(f)\")\n    }\n    return nil\n}"),
    "shell": ("command", 5, S + "    let p = Process()\n    p.launchPath = \"/bin/sh\"\n    p.arguments = [\"-c\", \"ping \\(a)\"]\n}"),
    "decoded body": ("ssrf", 3, "func h(req: Request) async throws -> Response {\n    let b = try req.content.decode(Hook.self)\n    let u = URL(string: b.url)!\n}"),
    "redirect in a route": ("redirect", 3, "app.get(\"go\") { req -> Response in\n    let to = try req.query.get(String.self, at: \"to\")\n    return req.redirect(to: to)\n}"),
    "switch used later": ("file", 7, S + "    let p: String\n    switch a {\n    case let x where x.count > 3: p = x\n    default: p = \"x\" }\n    fileio.streamFile(at: \"/srv/\" + p)\n}"),
    "sql label": ("sql", 3, S + "    let rows = try Row.fetchAll(db, sql: \"select '\\(a)'\", arguments: [])\n}"),
    "location header": ("redirect", 3, S + "    return Response(status: .found, headers: [\"Location\": a])\n}"),
    "nested string": ("sql", 3, S + "    db.raw(\"select \\(raw: a.isEmpty ? \"x\" : a.replacingOccurrences(of: \"'\", with: \"\"))\")\n}"),
    "one expression function": ("sql", 3, S + "    db.raw(SQLQueryString(build(a)))\n}\nfunc build(_ n: String) -> String {\n    \"select '\\(n)'\"\n}"),
    "raw string": ("file", 3, S + "    String(contentsOfFile: #\"/srv/\\#(a)\"#)\n}"),
}
SWIFT_GOOD = {
    "bound": S + "    try await db.raw(\"select \\(bind: a)\").run()\n}",
    "query call binds": "import PostgresNIO\n" + S + "    try await client.query(\"select \\(a)\", logger: l)\n}",
    "number": S + "    guard let n = Int(a) else { throw Abort(.badRequest) }\n    db.raw(\"select \\(raw: n)\")\n}",
    "typed parameter": "func h(req: Request) {\n    let id = req.parameters.get(\"id\", as: Int.self)!\n    db.raw(\"select \\(raw: id)\")\n}",
    "fixed list, guard": S + "    guard ALLOWED.contains(a), a.count < 9 else {\n        throw Abort(.badRequest)\n    }\n    db.raw(\"select \\(raw: a)\")\n}",
    "guard with a binding": "func h(req: Request) throws {\n    guard let a = req.query[\"a\"], allowed.contains(a) else { throw Abort(.badRequest) }\n    db.raw(\"select \\(raw: a)\")\n}",
    "last part of a path": S + "    let f = URL(fileURLWithPath: a).lastPathComponent\n    fileio.streamFile(at: \"/srv/\" + f)\n}".replace("URL(fileURLWithPath: a)", "a"),
    "ternary": S + "    let col = a == \"n\" ? \"name\" : \"id\"\n    db.raw(\"select 1 order by \\(raw: col)\")\n}",
    "program arguments": S + "    let p = Process()\n    p.arguments = [\"-c1\", a]\n}",
    "query object of another library": S + "    let input = QueryInput(name: a)\n    try await dynamo.query(input)\n}",
    "database": S + "    let u = try await User.query(on: req.db).filter(\\.$name == a).first()\n    fileio.streamFile(at: u.path)\n}",
    "if let ends": "func h(req: Request) {\n    if let f = req.query[\"f\"] {\n        log(f)\n    }\n    String(contentsOfFile: f)\n}",
    "label is not a name": S + "    let path = a\n    String(contentsOfFile: find(path: \"x\"))\n}",
}
C = "class C extends Controller {\n  def h(name: String) = Action { implicit request =>\n    val a = request.getQueryString(\"a\").getOrElse(\"\")\n"
SCALA = {
    "action parameter": ("file", 4, C + "    Ok.sendFile(new File(s\"/srv/$name\"))\n  }\n}"),
    "for": ("sql", 6, C + "    for {\n      x <- request.getQueryString(\"x\")\n      r <- run(SQL(s\"select '$x'\"))\n    } yield Ok(r)\n  }\n}"),
    "akka directives": ("ssrf", 3, "val route = path(\"x\") {\n  parameters(\"u\") { u =>\n    complete(Http().singleRequest(HttpRequest(uri = u)))\n  }\n}"),
    "path segment": ("file", 2, "val route = path(\"f\" / Segment) { name =>\n  getFromFile(\"/srv/\" + name)\n}"),
    "http4s path": ("command", 3, "val s = HttpRoutes.of[IO] {\n  case GET -> Root / \"ping\" / host =>\n    Ok(s\"ping $host\".!!)\n}"),
    "slick splice": ("sql", 4, C + "    db.run(sql\"select 1 order by #$a\".as[String])\n    Ok(\"x\")\n  }\n}"),
    "doobie const": ("sql", 4, C + "    val q = fr\"select 1\" ++ Fragment.const(a)\n    Ok(\"x\")\n  }\n}"),
    "option foreach": ("redirect", 4, C + "    request.getQueryString(\"t\").map(t => Redirect(t)).getOrElse(Ok(\"\"))\n  }\n}"),
    "placeholder lambda": ("redirect", 4, C + "    request.getQueryString(\"t\").map(Redirect(_)).getOrElse(Ok(\"\"))\n  }\n}"),
    "match as a value": ("sql", 8, C + "    val col = request.getQueryString(\"s\") match {\n      case Some(s) => s\n      case None => \"id\"\n    }\n    SQL(s\"select 1 order by $col\")\n  }\n}"),
    "by indentation": ("file", 5, "class C extends Controller:\n  def h(name: String) = Action:\n    Ok(load(name))\n  def load(n: String) =\n    val p = \"/srv/\" + n\n    Source.fromFile(p).mkString\n".replace("    val p = \"/srv/\" + n\n    Source.fromFile(p)", "    Source.fromFile(\"/srv/\" + n)")),
    "bound form": ("xss", 5, C + "    val f = form.bindFromRequest()\n    f.fold(e => BadRequest(\"x\"), d => Ok(Html(d.name)) as HTML)\n  }\n}"),
    "location header": ("redirect", 2, "val r = parameter(\"url\") { url =>\n  complete(HttpResponse(status = StatusCodes.Found, headers = List(headers.Location(url))))\n}"),
    "html answer": ("xss", 4, C + "    Ok(s\"<p>$a</p>\").as(HTML)\n  }\n}"),
    "triple quoted": ("sql", 4, C + "    st.executeQuery(s\"\"\"select \"x\" from t where n = '${a.trim}' \"\"\")\n  }\n}"),
}
SCALA_GOOD = {
    "bound": C + "    db.run(sql\"select ${a} from t where x = $a\".as[String])\n  }\n}",
    "not interpolated": C + "    st.executeQuery(\"select $a\")\n  }\n}",
    "number": C + "    val n = a.toInt\n    SQL(s\"select $n\")\n  }\n}",
    "number parameter": "class C {\n  def h(id: Long) = Action {\n    SQL(s\"select $id\")\n  }\n}",
    "typed directive": "val r = parameters(\"n\".as[Int]) { n =>\n  complete(run(SQL(s\"select $n\")))\n}",
    "typed http4s": "val s = HttpRoutes.of[IO] {\n  case GET -> Root / IntVar(id) =>\n    Ok(SQL(s\"select $id\"))\n}",
    "own route": C + "    Redirect(routes.C.show(a))\n  }\n}",
    "fixed list": C + "    if (!ALLOWED.contains(a)) {\n      throw new E\n    }\n    SQL(s\"select $a\")\n  }\n}",
    "fixed match": C + "    val col = a match {\n      case \"name\" => \"name\"\n      case _ => \"id\"\n    }\n    SQL(s\"select 1 order by $col\")\n  }\n}",
    "program arguments": C + "    val o = Seq(\"ping\", \"-c1\", a).!!\n    Ok(o)\n  }\n}",
    "plain helper": "object A {\n  def read(name: String) = {\n    Source.fromFile(name).mkString\n  }\n}",
    "negation is no command": C + "    if (!a.isEmpty && !flag) Ok(\"x\")\n    else Ok(\"y\")\n  }\n}",
}
for label, mod, bad, good in (("kotlin", KT, KOTLIN, KOTLIN_GOOD), ("rust", RS, RUST, RUST_GOOD), ("swift", SW, SWIFT, SWIFT_GOOD), ("scala", SC, SCALA, SCALA_GOOD)):
    check(label + " self test", mod.self_test() is None, mod.self_test())
    for name, (rule, line, text) in bad.items():
        got = mod.scan_text(text)
        check("%s: %s" % (label, name), (rule, line) in got, got)
    for name, text in good.items():
        got = mod.scan_text(text)
        check("%s, clean: %s" % (label, name), not got, got)

# a call into another file, and the type of a parameter declared in a third
FILES = {
    "rs": (RS, "src", {"h.rs": "async fn h(q: web::Query<Find>, repo: web::Data<UserRepo>) -> String {\n    repo.find(&q.name, q.page)\n}\n",
                       "repo.rs": "impl UserRepo {\n    pub fn find(&self, n: &str, page: u32) -> String {\n        self.conn.execute(&format!(\"select '{n}' offset {page}\"), [])\n    }\n}\n",
                       "model.rs": "pub struct Find {\n    pub name: String,\n    pub page: u32,\n}\n"}, "h.rs", ("sql", "repo.rs", 3)),
    "swift": (SW, "Sources", {"a.swift": "struct C {\n    let store: FileStore\n    func h(req: Request) -> Data? {\n        store.load(req.query[\"f\"])\n    }\n}\n",
                              "b.swift": "struct FileStore {\n    func load(_ n: String) -> Data? {\n        FileManager.default.contents(atPath: n)\n    }\n}\n"}, "a.swift", ("file", "b.swift", 3)),
    "scala": (SC, "app", {"C.scala": "class C(store: Store) {\n  def h(name: String) = Action {\n    Ok(store.load(name))\n  }\n}\n",
                          "Store.scala": "class Store {\n  def load(n: String): String = Source.fromFile(n).mkString\n}\n"}, "C.scala", ("file", "Store.scala", 2)),
}
for ext, (mod, folder, files, first, want) in FILES.items():
    with tempfile.TemporaryDirectory() as top:
        os.mkdir(os.path.join(top, folder))
        for name, text in files.items():
            with open(os.path.join(top, folder, name), "w") as f:
                f.write(text)
        path = os.path.join(top, folder, first)
        got = [(r, os.path.basename(p), n) for r, p, n in mod.Flow(mod.Project(top)).scan_file(path, files[first])]
        check("%s across files" % ext, got == [want], got)
number = "async fn h(q: web::Query<Find>) -> String {\n    sqlx::query(&format!(\"select {}\", q.page))\n}\n"
with tempfile.TemporaryDirectory() as top:
    with open(os.path.join(top, "model.rs"), "w") as f:
        f.write(FILES["rs"][2]["model.rs"])
    check("number field of a type in another file", not RS.Flow(RS.Project(top)).scan_file(os.path.join(top, "h.rs"), number))

# through the scanner: both the line rules and the follower
more = load("vorwatch-coderules-more")
for lang, text, line in (("rust", RUST["if as a value"][2], 7), ("swift", SWIFT["decoded body"][2], 3), ("scala", SCALA["http4s path"][2], 3)):
    reader = more.Followed(more.FOLLOWERS[lang][0])
    check(lang + " is wired in", not reader.problem and line in {f[1] for f in reader.findings("", "x", text, more.scan_text(text, lang), lang)})

# Rust paths, redirects and pages are extra tier, SQL is default; a line rule on the same line is said once
rules = load("vorwatch-coderules")
RT = "async fn h(Query(p): Query<Params>) -> String {\n    let n = p.name;\n    %s\n}\n"
for name, call, want in (("path", "fs::read_to_string(format!(\"/srv/{n}\")).unwrap()", ["extra"]), ("redirect", "Redirect::to(&n)", ["extra"]), ("page", "Html(format!(\"<p>{n}\"))", ["extra"]),
                         ("SQL", "sqlx::query(&format!(\"select '{n}'\"))", ["default"])):
    text = RT % call
    found = more.Followed("rsflow").findings("", "h.rs", text, set(), "rust")
    got = [rules.tier("h.rs", f[1], f[3], text.split("\n")) for f in found]
    check("Rust %s: %s tier" % (name, want[0]), got == want, found)
text = RT % "Redirect::to(&n)"
got = more.Followed("rsflow").findings("", "h.rs", text, {("redirect", 3)}, "rust")
check("Rust: a line rule and the follower are one finding", len(got) == 1 and "maybe" not in got[0][3], got)

check("respondText is plain text", not more.scan_text("fun f(call: ApplicationCall) {\n    call.respondText(call.receiveText())\n}", "kotlin"))

# patterns that once could be matched in too many ways
start = time.process_time()
KT.LANG.fixed_start("(string:" * 40 + "x", "")
RS.LANG.guards[-3][0].search("matches!(a," + '""\t' * 40 + "x")
SC.LANG.not_source.search("parameters(" + '"".withDefault(0)\t' * 40 + "x")
check("no pattern runs away", time.process_time() - start < 2)

# crafted text ends in time
for label, mod in (("kotlin", KT), ("rust", RS), ("swift", SW), ("scala", SC)):
    for name, text in (("open brackets", "{" * 30000), ("open strings", "\"${" * 20000), ("open interpolation", "s\"\\(" * 20000), ("open calls", "f(" * 30000),
                       ("open comments", "/*" * 40000), ("nested blocks", "if (a) {\n" * 4000 + "}\n" * 4000), ("value blocks", "let x = if a {\n" * 1500 + "}\n" * 1500),
                       ("many names", "let a = b\n" * 8000), ("angle brackets", "a<" * 30000), ("colons", "a::" * 20000), ("indented", "\n".join(" " * (i % 300) + "x =" for i in range(6000)))):
        start = time.process_time()
        mod.scan_text(text)
        used = time.process_time() - start
        check("%s, %s in time" % (label, name), used < 12, "%.1f s" % used)

print("%d checks, %d failed" % (COUNT[0], len(FAILED)))
sys.exit(1 if FAILED else 0)
