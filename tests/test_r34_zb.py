"""G12 part zb: Kotlin, Rust, Swift and Scala shapes, each with a safe twin that must stay quiet in both tiers."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_MODS = {}


def load(name):
    if name not in _MODS:
        loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, "vorwatch-" + name))
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
        loader.exec_module(mod)
        assert mod.self_test() is None, (name, mod.self_test())
        _MODS[name] = mod
    return _MODS[name]


def scan(name, files):
    mod, d = load(name), tempfile.mkdtemp(prefix="vwzb")
    try:
        for f, t in files.items():
            with open(os.path.join(d, f), "w") as h:
                h.write(t)
        out = set()
        for f, t in files.items():
            out |= {r for r, _, _ in mod.Flow(mod.Project(d)).scan_file(os.path.join(d, f), t)}
        return out
    finally:
        shutil.rmtree(d)


RS = 'struct P { id: u64, name: String, next: Option<String> }\n%s\n'
KT = 'package app\nval http = HttpClient(CIO)\nfun Route.r() {\n    get("/p") {\n        val a = call.request.queryParameters["a"]!!\n        %s\n    }\n}\n'
SW = 'import Vapor\nfunc routes(_ app: Application) throws {\n    app.get("n") { req -> String in\n        %s\n    }\n}\n'
SC = 'object R {\n  val routes = HttpRoutes.of[IO] {\n    case req @ GET -> Root / "x" =>\n      val a = req.params("a")\n      %s\n  }\n}\n'


class RustNoise(unittest.TestCase):
    """safe Rust idioms that the extra tier used to flag"""

    def quiet(self, text):
        self.assertEqual(scan("rsflow", {"m.rs": RS % text}), set(), text)

    def test_number_parsed_with_turbofish(self):
        self.quiet('async fn f(Path(s): Path<String>) -> String {\n    let id = s.parse::<u64>().unwrap();\n    fs::read_to_string(format!("/d/{}", id)).unwrap()\n}')
        self.assertIn("file-maybe", scan("rsflow", {"m.rs": RS % 'async fn f(Path(s): Path<String>) -> String {\n    let id = s.parse::<String>().unwrap();\n    fs::read_to_string(format!("/d/{}", id)).unwrap()\n}'}))

    def test_number_field_of_one_line_struct(self):
        self.quiet('async fn f(Query(p): Query<P>) -> String {\n    fs::read_to_string(format!("/d/{}", p.id)).unwrap()\n}')
        self.assertIn("file-maybe", scan("rsflow", {"m.rs": RS % 'async fn f(Query(p): Query<P>) -> String {\n    fs::read_to_string(format!("/d/{}", p.name)).unwrap()\n}'}))

    def test_redirect_checked_to_be_a_local_path(self):
        frame = 'async fn f(Query(p): Query<P>) -> Redirect {\n    let n = p.next.unwrap_or_default();\n    if %s {\n        %s\n    }\n    Redirect::to(&n)\n}'
        for cond in ('!n.starts_with(\'/\') || n.starts_with("//")', 'n.starts_with("//") || !n.starts_with("/")'):
            self.quiet(frame % (cond, 'return Redirect::to("/");'))
            self.assertIn("redirect-maybe", scan("rsflow", {"m.rs": RS % (frame % (cond, 'log::warn!("x");'))}), cond)
        for half in ('n.starts_with("//")', '!n.starts_with(\'/\')'):        # one half alone lets //evil or https://evil through
            self.assertIn("redirect-maybe", scan("rsflow", {"m.rs": RS % (frame % (half, 'return Redirect::to("/");'))}), half)

    def test_rocket_pathbuf_segments(self):
        self.quiet('#[get("/f/<file..>")]\nasync fn f(file: PathBuf) -> Option<NamedFile> {\n    NamedFile::open(Path::new("static/").join(file)).await.ok()\n}')
        self.assertIn("file-maybe", scan("rsflow", {"m.rs": RS % '#[get("/f/<file>")]\nasync fn f(file: String) -> Option<String> {\n    fs::read_to_string(Path::new("static/").join(file)).ok()\n}'}))
        got = scan("rsflow", {"m.rs": RS % '#[get("/f/<file..>")]\nasync fn f(file: PathBuf) {\n    let s = file.to_str().unwrap().to_string();\n    Command::new("sh").arg("-c").arg(format!("cat {}", s)).output().ok();\n}'})
        self.assertIn("command", got)       # only paths are made safe by Rocket's check


class Others(unittest.TestCase):
    def pair(self, name, frame, rule, bad, good):
        self.assertIn(rule, scan(name, frame(bad)), bad)
        self.assertEqual(scan(name, frame(good)), set(), good)

    def test_kotlin_named_ktor_client(self):
        f = lambda b: {"R.kt": KT % b}
        self.pair("ktflow", f, "ssrf", 'call.respondText(http.get(a).bodyAsText())', 'call.respondText(http.get("https://api.example.com/x").bodyAsText())')
        self.assertEqual(scan("ktflow", {"R.kt": KT.replace("val http = HttpClient(CIO)", "val http = Cache()") % 'http.get(a)'}), set())

    def test_kotlin_location_header(self):
        f = lambda b: {"R.kt": KT % b}
        self.pair("ktflow", f, "redirect", 'ResponseEntity.status(302).header(HttpHeaders.LOCATION, a).build<Void>()',
                  'ResponseEntity.status(302).header(HttpHeaders.LOCATION, "/home").build<Void>()')
        self.pair("ktflow", f, "redirect", 'resp.header("Location", a)', 'resp.header("X-Trace", a)')

    def test_swift_number_typed_query(self):
        f = lambda b: {"R.swift": SW % b}
        self.pair("swiftflow", f, "file", 'let n = try req.query.get(String.self, at: "n")\n        return try String(contentsOfFile: "/notes/" + n)',
                  'let n = try req.query.get(Int.self, at: "n")\n        return try String(contentsOfFile: "/notes/" + String(n))')

    def test_scala_process_of_a_list(self):
        f = lambda b: {"R.scala": SC % b}
        self.pair("scalaflow", f, "command", 'Ok(Process(Seq("bash", "-c", a)).!!)', 'Ok(Process(Seq("echo", a)).!!)')
        self.assertIn("command", scan("scalaflow", f('Ok(Process(Seq(a)).!!)')))


if __name__ == "__main__":
    unittest.main()
