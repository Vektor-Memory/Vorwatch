"""Kotlin, Rust, Swift and Scala: shapes found by writing small sample apps, each with its safe twin."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    assert mod.self_test() is None, (name, mod.self_test())
    return mod


KT = 'fun h(ctx: Context) {\n    val a = ctx.queryParam("a")!!\n    %s\n}\n'
RS = 'async fn h(Query(p): Query<P>, State(c): State<Client>) {\n    %s\n}\n'
SW = 'func h(request: Request) {\n    let a = request.uri.queryParameters.get("a") ?? ""\n    %s\n}\n'
SC = 'class S {\n  val r = HttpRoutes.of[IO] {\n    case req @ GET -> Root / "x" =>\n      val a = req.params("a")\n      %s\n  }\n}\n'

# (frame, rule, reported, not reported)
CASES = {
    "ktflow": (
        (KT, "sql", 'exec("SELECT * FROM t WHERE n = \'$a\'")', 'exec("SELECT * FROM t WHERE n = ?", listOf(a))'),
        (KT, "sql", 'h.createUpdate("delete from t where n = \'$a\'").execute()', 'h.createUpdate("delete from t where n = :n").bind("n", a).execute()'),
        (KT, "xss", 'call.respondHtml { body { unsafe { +"<h1>$a</h1>" } } }', 'call.respondHtml { body { h1 { +"$a" } } }'),
        (KT, "xss", 'call.respondHtml { body { unsafe { raw("<b>$a</b>") } } }', 'call.respondHtml { body { unsafe { raw("<b>hi</b>") } } }'),
        (KT, "xss", 'call.respondText(contentType = ContentType.Text.Html) { "<b>$a</b>" }', 'call.respondText(contentType = ContentType.Text.Plain) { "<b>$a</b>" }'),
        (KT, "ssrf", 'restTemplate.getForObject(a, String::class.java)', 'restTemplate.getForObject("https://api.example.com/u/$a", String::class.java)'),
        (KT, "ssrf", 'client.get<String>(a)', 'client.get<String>("https://api.example.com/u/$a")'),
        (KT, "ssrf", 'val r = Request.Builder().url(a).build()', 'val r = Request.Builder().url("https://api.example.com/$a").build()'),
        (KT, "file", 'Files.readAllBytes(Paths.get("/x").resolve(a))', 'Files.readAllBytes(Paths.get("/x").resolve(a.toInt().toString()))'),
        (KT, "redirect", 'return "redirect:$a"', 'return "redirect:/users/$a"'),
        (KT, "redirect", 'return ModelAndView("redirect:" + a)', 'call.respondText("redirect:" + a)'),
        (KT, "redirect", 'return ResponseEntity.status(302).location(URI.create(a)).build()', 'return ResponseEntity.status(302).location(URI.create("/home")).build()'),
        (KT, "ssrf", 'HttpClient(CIO).get(a)', 'HttpClient(CIO).get("https://api.example.com/")'),
        (KT, "xss", 'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>$a</p>")', 'return ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).body("<p>$a</p>")'),
        (KT, "code", 'SpelExpressionParser().parseExpression(a).getValue()', 'SpelExpressionParser().parseExpression("1+1").getValue()'),
        (KT, "code", 'GroovyShell().evaluate(a)', 'GroovyShell().evaluate("1+1")'),
    ),
    "rsflow": (
        (RS, "sql", 'sqlx::query_as::<_, User>(&format!("select {}", p.n)).fetch_all(&db).await;',
         'sqlx::query_as::<_, User>("select $1").bind(&p.n).fetch_all(&db).await;'),
        (RS, "sql", 'sqlx::query_as::<_, (i64, String)>(&format!("select {}", p.n)).fetch_all(&db).await;',
         'sqlx::query_scalar::<_, i64>("select ?").bind(&p.n).fetch_one(&db).await;'),
        (RS, "ssrf", 'client.get_ref().get(&p.url).send().await;', 'client.get_ref().get("https://api.example.com").send().await;'),
        (RS, "ssrf", 'let r = c.get(&p.url).header("a", "b").send().await;', 'let v = cache.get(&p.url); let _ = tx.send(v);'),
        (RS, "file", 'while let Some(field) = m.next_field().await? {\n        let n = field.file_name().unwrap().to_string();\n        fs::write(format!("up/{}", n), b"");\n    }',
         'let n = Path::new(&p.n).file_name().unwrap();\n    fs::write(Path::new("up").join(n), b"");'),
    ),
    "swiftflow": (
        (SW, "redirect", 'return Response(status: .found, headers: [.location: a])', 'return Response(status: .found, headers: [.location: "/u/\\(a)"])'),
        (SW, "xss", 'return HTML(html: "<h1>\\(a)</h1>")', 'return HTML(html: "<h1>\\(a.htmlEscaped())</h1>")'),
        (SW, "xss", 'var h = HTTPFields()\n    h[.contentType] = "text/html"\n    return Response(status: .ok, headers: h, body: .init(string: a))',
         'var h = HTTPFields()\n    h[.contentType] = "text/plain"\n    return Response(status: .ok, headers: h, body: .init(string: a))'),
        (SW, "file", 'let d = try Data(contentsOf: URL(fileURLWithPath: "/srv").appendingPathComponent(a))',
         'let d = try Data(contentsOf: URL(fileURLWithPath: "/srv").appendingPathComponent(URL(fileURLWithPath: a).lastPathComponent))'),
        (SW, "command", 'let t = Process()\n    t.executableURL = URL(fileURLWithPath: "/bin/sh")\n    t.arguments = ["-c", "ping \\(a)"]',
         'let t = Process()\n    t.executableURL = URL(fileURLWithPath: "/sbin/ping")\n    t.arguments = ["-c", "1", a]'),
    ),
    "scalaflow": (
        (SC, "command", 'os.proc("sh", "-c", a).call()', 'os.proc("ping", a).call()'),
        (SC, "file", 'StaticFile.fromPath(Path("/srv/" + a))', 'StaticFile.fromPath(Path("/srv/index.html"))'),
        (SC, "ssrf", 'client.expect[String](a)', 'client.expect[String]("https://api.example.com/" + a)'),
        (SC, "command", 'req.as[Cmd].flatMap { c => Ok(Process(Seq("sh", "-c", c.line)).!!) }', 'req.as[Int].flatMap { n => Ok(Process(Seq("sh", "-c", s"sleep $n")).!!) }'),
    ),
}

failed, count = [], 0
for name, cases in CASES.items():
    mod = load(name)
    for frame, rule, bad, good in cases:
        count += 1
        if rule not in [r for r, _ in mod.scan_text(frame % bad)]:
            failed.append("%s missed %s: %s" % (name, rule, bad))
        got = mod.scan_text(frame % good)
        if got:
            failed.append("%s flagged %s: %s" % (name, got, good))
assert not failed, "\n".join(failed)
print("ok  r28 langs (%d positive, %d negative)" % (count, count))

# Rust paths, pages and redirects are extra tier; these read them through the extra-tier scan
_rs = load("rsflow")
_F = "async fn h(Path(name): Path<String>) -> impl IntoResponse {\n    %s\n}\n"
for bad, good in (
        ('Html(format!("<p>{name}</p>"))', 'Html(format!("<p>{}</p>", html_escape_string(&name)))'),
        ('Html(unescape(&name))', 'Html(my::encode_for_page(&name))'),
        ('fs::write(format!("p/{name}"), "x")', 'let id = slugify(&name);\n    fs::write(format!("p/{id}"), "x")'),
        ('if !is_valid_id(&name) {\n        log("x");\n    }\n    fs::read(format!("files/{name}"))',
         'if !is_valid_id(&name) {\n        return Err(E);\n    }\n    fs::read(format!("files/{name}"))')):
    assert _rs.fc.scan_text(_F % bad, _rs.LANG), "rsflow missed: " + bad
    assert not _rs.fc.scan_text(_F % good, _rs.LANG), "rsflow flagged: " + good
print("ok  rsflow extra tier (4 pairs)")
