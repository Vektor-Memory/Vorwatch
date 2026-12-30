"""G12, Kotlin, round 37: Ktor and Spring samples written before the change (h: first set, s: second). Each has a safe
twin. All are found with quiet twins now; a list built by buildList is still not followed. Also: the new rewrites are linear."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("k", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ktflow"))
k = importlib.util.module_from_spec(importlib.util.spec_from_loader("k", _l))
_l.exec_module(k)
assert k.self_test() is None, k.self_test()


def scan(text):
    d = tempfile.mkdtemp(prefix="vwr37")
    try:
        p = os.path.join(d, "a.kt")
        with open(p, "w") as f:
            f.write(text)
        return {r for r, _, _ in k.Flow(k.Project(d)).scan_file(p, text)}
    finally:
        shutil.rmtree(d)


CASES = (
    ('h-destructure', 'sql',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val (a, b) = q.split(",")\n        jdbc.execute("select $a")\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val (a, b) = "x,y".split(",")\n        jdbc.execute("select $a")\n    }\n}\n'),
    ('h-buildstring', 'sql',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = buildString {\n            append("select * from t where n=\'")\n            append(q)\n            append("\'")\n        }\n        jdbc.execute(s)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = buildString {\n            append("select * from t")\n        }\n        jdbc.execute(s)\n        log.info(q)\n    }\n}\n'),
    ('h-stringbuilder', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        val sb = StringBuilder("select * from t where n=")\n        sb.append(q)\n        jdbc.execute(sb.toString())\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        val sb = StringBuilder("select * from t where n=")\n        sb.append("?")\n        jdbc.queryForList(sb.toString(), q)\n    }\n}\n'),
    ('h-format', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val c = "ping -c1 %s".format(q)\n        ProcessBuilder("sh", "-c", c).start()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val c = "ping -c%d host".format(q.toInt())\n        ProcessBuilder("sh", "-c", c).start()\n    }\n}\n'),
    ('h-mapof', 'file',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val m = mapOf("p" to q)\n        File(m["p"]!!).readText()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val m = mapOf("a" to "/x", "b" to "/y")\n        File(m[q] ?: "/x").readText()\n    }\n}\n'),
    ('h-listloop', 'file',
     'fun Route.r() {\n    get("/a") {\n        val names = call.request.queryParameters.getAll("f") ?: emptyList()\n        for (n in names) {\n            File("/srv/" + n).delete()\n        }\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val names = listOf("a", "b")\n        for (n in names) {\n            File("/srv/" + n).delete()\n        }\n    }\n}\n'),
    ('h-foreach', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        q.split(" ").forEach { h ->\n            Runtime.getRuntime().exec("ping $h")\n        }\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        listOf("a").forEach { h ->\n            Runtime.getRuntime().exec("ping $h")\n        }\n    }\n}\n'),
    ('h-elvis-return', 'redirect',
     'fun Route.r() {\n    get("/a") {\n        val t = call.parameters["next"] ?: return@get call.respond(HttpStatusCode.BadRequest)\n        call.respondRedirect(t)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val t = call.parameters["next"] ?: return@get call.respond(HttpStatusCode.BadRequest)\n        if (!t.startsWith("/app/")) return@get call.respond(HttpStatusCode.BadRequest)\n        call.respondRedirect(t)\n    }\n}\n'),
    ('h-dataclass-body', 'sql',
     '@RestController\nclass C {\n    @PostMapping("/a")\n    fun h(@RequestBody f: Filter) {\n        jdbc.execute("select * from t order by ${f.sort}")\n    }\n}\ndata class Filter(val sort: String, val page: Int)\n',
     '@RestController\nclass C {\n    @PostMapping("/a")\n    fun h(@RequestBody f: Filter) {\n        jdbc.execute("select * from t limit ${f.page}")\n    }\n}\ndata class Filter(val sort: String, val page: Int)\n'),
    ('h-ktor-receive', 'command',
     'fun Route.r() {\n    post("/a") {\n        val job = call.receive<Job>()\n        ProcessBuilder("bash", "-c", "run ${job.name}").start()\n    }\n}\ndata class Job(val name: String, val n: Int)\n',
     'fun Route.r() {\n    post("/a") {\n        val job = call.receive<Job>()\n        ProcessBuilder("bash", "-c", "run ${job.n}").start()\n    }\n}\ndata class Job(val name: String, val n: Int)\n'),
    ('h-service-class', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    private val svc = Svc()\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        svc.find(q)\n    }\n}\nclass Svc {\n    fun find(n: String) = jdbc.queryForList("select * from t where n=\'$n\'")\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    private val svc = Svc()\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        svc.find(q)\n    }\n}\nclass Svc {\n    fun find(n: String) = jdbc.queryForList("select * from t where n=?", n)\n}\n'),
    ('h-object-helper-expr', 'file',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        Files.readString(Paths.get(Store.path(q)))\n    }\n}\nobject Store {\n    fun path(n: String): String = "/srv/$n"\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        Files.readString(Paths.get(Store.path(q)))\n    }\n}\nobject Store {\n    fun path(n: String): String = "/srv/fixed"\n}\n'),
    ('h-require', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        ProcessBuilder("sh", "-c", "id $q").start()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        require(q.matches(Regex("^[a-z]+$")))\n        ProcessBuilder("sh", "-c", "id $q").start()\n    }\n}\n'),
    ('h-check-all', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        if (q.isEmpty()) return@get\n        Runtime.getRuntime().exec("id $q")\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        if (!q.all { it.isLetterOrDigit() }) return@get\n        Runtime.getRuntime().exec("id $q")\n    }\n}\n'),
    ('h-when-allow', 'file',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val f = when (q) {\n            "a" -> q\n            else -> q\n        }\n        File("/srv/$f").readText()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val f = when (q) {\n            "a" -> "a.txt"\n            else -> "b.txt"\n        }\n        File("/srv/$f").readText()\n    }\n}\n'),
    ('h-replace-filter', 'file',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        File("/srv/" + q.replace("a", "b")).readText()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        File("/srv/" + q.replace(Regex("[^a-zA-Z0-9]"), "")).readText()\n    }\n}\n'),
    ('h-filter-chars', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = q.trim()\n        Runtime.getRuntime().exec("id $s")\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = q.filter { it.isDigit() }\n        Runtime.getRuntime().exec("id $s")\n    }\n}\n'),
    ('h-respondtext-named', 'xss',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        call.respondText(text = "<p>$q</p>", contentType = ContentType.Text.Html)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        call.respondText(text = "<p>${q.escapeHTML()}</p>", contentType = ContentType.Text.Html)\n    }\n}\n'),
    ('h-response-entity', 'xss',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<h1>$q</h1>")\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<h1>${HtmlUtils.htmlEscape(q)}</h1>")\n    }\n}\n'),
    ('h-webclient', 'ssrf',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        WebClient.create().get().uri(q).retrieve()\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        WebClient.create("http://api").get().uri("/v/{id}", q).retrieve()\n    }\n}\n'),
    ('h-webclient-var', 'ssrf',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        webClient.get()\n            .uri(q)\n            .retrieve()\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        webClient.get()\n            .uri("/items")\n            .header("x", q)\n            .retrieve()\n    }\n}\n'),
    ('h-ktor-client', 'ssrf',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val r = client.get(q)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val r = client.get("http://api/x") { parameter("q", q) }\n    }\n}\n'),
    ('h-ktor-urlstring', 'ssrf',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val r = client.get(urlString = "http://$q/x")\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val r = client.get(urlString = "http://api/x?q=$q")\n    }\n}\n'),
    ('h-pathvar-named', 'file',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@PathVariable("n") name: String) {\n        return FileSystemResource("/srv/" + name)\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@PathVariable("n") name: Int) {\n        return FileSystemResource("/srv/" + name)\n    }\n}\n'),
    ('h-request-header', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestHeader("User-Agent") agent: String) {\n        jdbc.update("delete from s where a=\'" + agent + "\'")\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestHeader("User-Agent") agent: String) {\n        jdbc.update("delete from s where a=?", agent)\n    }\n}\n'),
    ('h-nullable-default', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam(required = false) sort: String?) {\n        val o = sort ?: "id"\n        jdbc.queryForList("select * from t order by $o")\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam(required = false) sort: String?) {\n        val o = if (sort == "name") "name" else "id"\n        jdbc.queryForList("select * from t order by $o")\n    }\n}\n'),
    ('h-also-takeif', 'redirect',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val u = q.takeIf { it.isNotBlank() } ?: "/"\n        call.respondRedirect(u)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val u = q.takeIf { it in ALLOWED } ?: "/"\n        call.respondRedirect(u)\n    }\n}\n'),
    ('h-plus-assign', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        var s = "select * from t where 1=1"\n        if (q.isNotEmpty()) s += " and n=\'$q\'"\n        jdbc.queryForList(s)\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        var s = "select * from t where 1=1"\n        if (q.isNotEmpty()) s += " and n=?"\n        jdbc.queryForList(s, q)\n    }\n}\n'),
    ('h-jointostring', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam ids: List<String>) {\n        val inl = ids.joinToString(",") { "\'$it\'" }\n        jdbc.queryForList("select * from t where id in ($inl)")\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam ids: List<String>) {\n        val inl = ids.joinToString(",") { "?" }\n        jdbc.queryForList("select * from t where id in ($inl)", *ids.toTypedArray())\n    }\n}\n'),
    ('h-multipart', 'file',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam file: MultipartFile) {\n        file.transferTo(File("/up/" + file.originalFilename))\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam file: MultipartFile) {\n        file.transferTo(File("/up/" + UUID.randomUUID()))\n    }\n}\n'),
    ('h-ktor-formparams', 'sql',
     'fun Route.r() {\n    post("/a") {\n        val form = call.receiveParameters()\n        val n = form["n"]\n        transaction { exec("select * from t where n=\'$n\'") }\n    }\n}\n',
     'fun Route.r() {\n    post("/a") {\n        val form = call.receiveParameters()\n        val n = form["n"]?.toIntOrNull()\n        transaction { exec("select * from t where n=$n") }\n    }\n}\n'),
    ('h-typed-ktor', 'command',
     'fun Route.r() {\n    get("/a/{n}") {\n        val n by call.parameters\n        ProcessBuilder("sh", "-c", "x $n").start()\n    }\n}\n',
     'fun Route.r() {\n    get("/a/{n}") {\n        val n: Int by call.parameters\n        ProcessBuilder("sh", "-c", "x $n").start()\n    }\n}\n'),
    ('s-apply-sb', 'sql',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = StringBuilder().apply {\n            append("select " + q)\n        }.toString()\n        jdbc.execute(s)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val s = StringBuilder().apply {\n            append("select 1")\n        }.toString()\n        jdbc.execute(s)\n    }\n}\n'),
    ('s-require-not', 'file',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        check(q.isNotEmpty())\n        File("/srv/$q").readText()\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        require(!q.contains("..") && !q.contains("/"))\n        File("/srv/$q").readText()\n    }\n}\n'),
    ('s-webclient-chain', 'ssrf',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        val r = webClient.post().uri("http://$q/v").retrieve()\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        val r = webClient.post().uri("http://api/v/$q").retrieve()\n    }\n}\n'),
    ('s-regex-val', 'command',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        Runtime.getRuntime().exec("id $q")\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        if (!Regex("^[a-z0-9]+$").matches(q)) return@get\n        Runtime.getRuntime().exec("id $q")\n    }\n}\n'),
    ('s-enum', 'sql',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        jdbc.queryForList("select * from t order by $q")\n    }\n}\n',
     '@RestController\nclass C(private val jdbc: JdbcTemplate) {\n    @GetMapping("/a")\n    fun h(@RequestParam q: String) {\n        val c = Col.valueOf(q)\n        jdbc.queryForList("select * from t order by $c")\n    }\n}\n'),
    ('s-takeunless', 'redirect',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val u = q.ifBlank { "/" }\n        call.respondRedirect(u)\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        val q = call.request.queryParameters["q"] ?: ""\n        val u = if (q in setOf("/a", "/b")) q else "/"\n        call.respondRedirect(u)\n    }\n}\n'),
    ('s-let-chain', 'file',
     'fun Route.r() {\n    get("/a") {\n        call.parameters["f"]?.let { name ->\n            File("/srv", name).delete()\n        }\n    }\n}\n',
     'fun Route.r() {\n    get("/a") {\n        call.parameters["f"]?.toLongOrNull()?.let { id ->\n            File("/srv", "$id").delete()\n        }\n    }\n}\n'),
)
failed = ["missed " + n for n, r, bad, _ in CASES if r not in scan(bad)]
failed += ["flagged %s %s" % (n, scan(good)) for n, _, _, good in CASES if scan(good)]
assert not failed, failed
for line in ('val a = x.replace(Regex("[^a-z', "require(", "if (", "val s = buildString {", ".filter {      ", ".joinToString(\",\") {", "val n by call."):
    for text in ((line + "\n") * 3000, line * 3000, line + " " * 60000):
        start = time.time()
        k.idioms(text)
        assert time.time() - start < 3, (line, time.time() - start)
print("ok  r37 kotlin (%d cases with twins)" % len(CASES))
