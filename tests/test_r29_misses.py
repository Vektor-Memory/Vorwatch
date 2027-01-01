"""Round 29: an http4s client under any name, and a startsWith check in another block that must not clear a File."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.environ.get("VW_BIN") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    assert mod.self_test() is None, (name, mod.self_test())
    return mod


KT = 'fun h(ctx: Context) {\n    val a = ctx.queryParam("a")!!\n%s}\n'
# the second block has its own f, and only that one is checked
KT_OTHER_BLOCK = """    run {
        val f = File(base, a)
        ctx.result(f.readText())
    }
    run {
        val f = File(base, "x").canonicalFile
        require(f.path.startsWith(base.path))
    }
"""
KT_SAME_BLOCK = """    run {
        val f = File(base, a).canonicalFile
        require(f.path.startsWith(base.path))
        ctx.result(f.readText())
    }
"""

SC = 'import org.http4s._\nclass S%s {\n  val r = HttpRoutes.of[IO] {\n    case req @ GET -> Root / "x" =>\n      val a = req.params("a")\n      %s\n  }\n}\n'


def test_check_in_another_block():
    kt = load("ktflow")
    assert "file" in [r for r, _ in kt.scan_text(KT % KT_OTHER_BLOCK)]
    assert "file" not in [r for r, _ in kt.scan_text(KT % KT_SAME_BLOCK)]


def test_http4s_client_under_any_name():
    sc = load("scalaflow")
    found = lambda text: "ssrf" in [r for r, _ in sc.scan_text(text)]
    assert found(SC % ("", "http.expect[Json](a)"))
    assert found(SC % ("", "backend.fetchAs[String](a)"))
    assert found(SC % ("(api: Client[IO])", "api.expect(a)"))
    assert found(SC % ("", "httpClient.expect[Json](a)"))
    assert not found(SC % ("(api: Client[IO])", 'api.expect[Json]("https://api.example.com/x")'))
    assert not found(SC % ("", "parser.expect(a)"))
    assert not found((SC % ("", "parser.expect[Int](a)")).replace("import org.http4s._\n", ""))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
