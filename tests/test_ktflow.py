"""Kotlin follower: traced input is reported, checked or fixed values are not."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("k", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-ktflow"))
k = importlib.util.module_from_spec(importlib.util.spec_from_loader("k", _l))
_l.exec_module(k)
assert k.self_test() is None, k.self_test()

H = 'fun h(request: HttpServletRequest, response: HttpServletResponse) {\n    val a = request.getParameter("a")\n'
BAD = (
    ("sql", H + '    val sql = "select * from t where n = \'${a}\'"\n    db.createNativeQuery(sql)\n}'),
    ("sql", '@GetMapping("/u")\nfun u(@RequestParam name: String): String {\n    return jdbc.queryForObject("select 1 where n=\'$name\'", String::class.java)\n}'),
    ("command", 'get("/p") {\n    val host = call.parameters["host"]\n    ProcessBuilder("sh", "-c", "ping $host").start()\n}'),
    ("command", H + '    ProcessBuilder(listOf("bash", "-c", a)).start()\n}'),
    ("file", H + '    val f = File("/srv/files", a)\n    f.delete()\n}'),
    ("redirect", H + '    response.sendRedirect(a)\n}'),
    ("ssrf", H + '    URL(a).readText()\n}'),
    ("xss", H + '    response.writer.println("<p>$a</p>")\n}'),
    ("xss", 'get("/x") {\n    val q = call.request.queryParameters["q"]\n    call.respondText("<b>$q</b>", ContentType.Text.Html)\n}'),
    ("sql", H + '    st.executeQuery(wrap(a))\n}\nfun wrap(v: String) = "select " + v\n'),
    ("sql", H + '    a.let { v ->\n        st.executeQuery("select " + v)\n    }\n}'),
    ("sql", H + '    a?.let {\n        st.executeQuery("select " + it)\n    }\n}'),
    ("sql", H + '    a?.let { st.executeQuery("select " + it) }\n}'),
    ("sql", H + '    a.let { v -> st.executeQuery("select " + v) }\n}'),
)
GOOD = (
    H + '    a.let { log.info(it) }\n    listOf("x").forEach { st.executeQuery("select " + it) }\n}',
    H + '    val v = "users"\n    a.let { v ->\n        log.info(v)\n    }\n    st.executeQuery("select * from " + v)\n}',
    H + '    val s = db.prepareStatement("select * from t where n = ?")\n    s.setString(1, a)\n    s.executeQuery()\n}',
    H + '    val n = a.toInt()\n    st.executeQuery("select $n")\n}',
    '@GetMapping("/u")\nfun u(@PathVariable id: Long) {\n    st.executeQuery("select $id")\n}',
    H + '    if (a !in ALLOWED) return\n    Runtime.getRuntime().exec(a)\n}',
    H + '    if (!a.matches(Regex("[a-z0-9]+"))) {\n        throw IllegalArgumentException()\n    }\n    File("/srv", a).readText()\n}',
    H + '    response.writer.println(HtmlUtils.htmlEscape(a))\n}',
    'get("/x") {\n    val q = call.request.queryParameters["q"]\n    call.respondText("hello $q")\n}',
    H + '    // st.executeQuery("select $a")\n    log.info("select $a")\n}',
    'fun local() {\n    val t = "users"\n    st.executeQuery("select * from $t")\n}',
    H + '    st.executeQuery(wrap(a))\n}\nfun wrap(v: String) = "select 1"\n',
    H + '    val b = "users"\n    b.let { v ->\n        st.executeQuery("select * from " + v)\n    }\n}',
    H + '    val n = a.toInt()\n    n.let { v ->\n        st.executeQuery("select " + v)\n    }\n}',
    H + '    val b = "users"\n    b?.let { st.executeQuery("select * from " + it) }\n}',
    H + '    val n = a.toInt()\n    n?.let { st.executeQuery("select " + it) }\n}',
)
failed = ["missed %s:\n%s" % (r, t) for r, t in BAD if r not in [x for x, _ in k.scan_text(t)]]
failed += ["flagged %s:\n%s" % (k.scan_text(t), t) for t in GOOD if k.scan_text(t)]
assert not failed, "\n".join(failed)

with tempfile.TemporaryDirectory() as top:
    for name, text in (("A.kt", H + "    Store.save(a)\n}\n"), ("Store.kt", 'object Store {\n    fun save(v: String) {\n        st.execute("insert $v")\n    }\n}\n')):
        with open(os.path.join(top, name), "w") as f:
            f.write(text)
    with open(os.path.join(top, "A.kt")) as f:
        got = k.Flow(k.Project(top)).scan_file(os.path.join(top, "A.kt"), f.read())
    assert [(r, os.path.basename(p), n) for r, p, n in got] == [("sql", "Store.kt", 3)], got
print("ok  ktflow (%d positive, %d negative)" % (len(BAD), len(GOOD)))
