"""vorwatch-callgraph for Go, Rust, Ruby and Java through vorwatch-reach. Invented packages, no network, no compiler."""
import gc
import importlib.machinery
import importlib.util
import os
import struct
import sys
import tempfile
import time
import zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vw_reach", os.path.join(BIN, "vorwatch-reach"))
reach = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(reach)
bad = []


def class_file(name, methods, up="java/lang/Object", faces=(), flags=0x21):
    """a compiled class; methods: {name + descriptor: (flags, [(instruction, class, name, descriptor)] or None)}"""
    pool, seen = [], {}

    def add(key, data):
        if key not in seen:
            pool.append(data)
            seen[key] = len(pool)
        return seen[key]

    def text(s):
        return add(s, b"\x01" + struct.pack(">H", len(s.encode())) + s.encode())

    def cls(s):
        return add(("c", s), b"\x07" + struct.pack(">H", text(s)))

    def ref(tag, c, n, d):
        both = add(("n", n, d), b"\x0c" + struct.pack(">HH", text(n), text(d)))
        return add((tag, c, n, d), bytes([tag]) + struct.pack(">HH", cls(c), both))
    out = b""
    for head, (mode, calls) in methods.items():
        n, _, d = head.partition("(")
        attrs = b""
        if calls is not None:
            code = b""
            for op, c, m, desc in calls:
                if op == "new":
                    code += b"\xbb" + struct.pack(">H", cls(c))
                else:
                    index = ref(11 if op == "interface" else 10, c, m, desc)
                    code += {"static": b"\xb8", "virtual": b"\xb6", "special": b"\xb7", "interface": b"\xb9"}[op] + struct.pack(">H", index)
                    code += b"\x01\x00" if op == "interface" else b""
            code += b"\xb1"
            body = struct.pack(">HHI", 4, 4, len(code)) + code + struct.pack(">HH", 0, 0)
            attrs = struct.pack(">HI", text("Code"), len(body)) + body
        out += struct.pack(">HHHH", mode, text(n), text("(" + d), 1 if attrs else 0) + attrs
    top = struct.pack(">HHHH", flags, cls(name), cls(up), len(faces)) + b"".join(struct.pack(">H", cls(f)) for f in faces)
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, len(pool) + 1) + b"".join(pool) + top
            + struct.pack(">H", 0) + struct.pack(">H", len(methods)) + out + struct.pack(">H", 0))


def put(root, files):
    for name, data in files.items():
        path = os.path.join(root, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())


def jar(classes):
    import io
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in classes.items():
            z.writestr(name + ".class", data)
    return out.getvalue()


HOME = tempfile.TemporaryDirectory()
os.environ.update(HOME=HOME.name, USERPROFILE=HOME.name, CARGO_HOME=HOME.name, GOMODCACHE=HOME.name, GOPATH="", GEM_HOME="", GEM_PATH="",
                  VORWATCH_CLOUD_CONF=os.path.join(HOME.name, "no.conf"))
POM = ("<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies><dependency>"
       "<groupId>org.zorb</groupId><artifactId>zorblib</artifactId><version>1.0.0</version></dependency></dependencies></project>")
LOCK = '[[package]]\nname = "a"\nversion = "0.1.0"\ndependencies = ["zorblib"]\n\n[[package]]\nname = "zorblib"\nversion = "1.0.0"\n'
GEMLOCK = "GEM\n  remote: https://rubygems.org/\n  specs:\n    zorblib (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  zorblib\n"
KINDS = {"Go": ("zorb.dev/zorblib", {"go.mod": "module a.test/a\n\ngo 1.18\n\nrequire zorb.dev/zorblib v1.0.0\n"}, "p/vendor/zorb.dev/zorblib/"),
         "crates.io": ("zorblib", {"Cargo.lock": LOCK, "Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nzorblib = "1"\n'},
                       "p/vendor/zorblib/"),
         "RubyGems": ("zorblib", {"Gemfile.lock": GEMLOCK, "Gemfile": 'source "https://rubygems.org"\ngem "zorblib"\n'}, "p/vendor/bundle/ruby/3.2.0/gems/zorblib-1.0.0/"),
         "Maven": ("org.zorb:zorblib", {"pom.xml": POM}, "repo/org/zorb/zorblib/1.0.0/")}


def run(eco, app, lib, symbols=(), patch=None):
    """(label, detail) for the invented library"""
    name, manifest, where = KINDS[eco]
    with tempfile.TemporaryDirectory() as root:
        root = os.path.realpath(root)
        put(root, {"p/" + k: v for k, v in dict(manifest, **app).items()})
        put(root, {where + k: v for k, v in lib.items()})
        if eco == "crates.io":
            put(root, {where + "Cargo.toml": '[package]\nname = "zorblib"\nversion = "1.0.0"\nedition = "2021"\n'})
        os.environ.update(VORWATCH_FIX_DIR=os.path.join(root, "fixes"), VORWATCH_MAVEN_REPOS=os.path.join(root, "repo"))
        listed = {"Go": {"imports": [{"path": name, "symbols": list(symbols)}]}, "crates.io": {"affects": {"functions": list(symbols)}}}.get(
            eco, {"affected_functions": list(symbols)})
        adv = {"affected": [{"package": {"name": name, "ecosystem": eco}, "ecosystem_specific": listed if symbols else {}}], "references": []}
        if patch:
            adv["references"] = [{"type": "WEB", "url": "https://github.com/zorb/zorblib/commit/abcdef1234567"}]
            put(root, {"fixes/zorb-zorblib-abcdef1234567.patch": patch})
        at = os.path.join(root, "p", next(iter(manifest)))
        got = reach.label([(eco, name, "1.0.0" if eco != "Go" else "v1.0.0", "X", at)], {"X": adv}, {}, reach.call_graphs())[0][4:]
        gc.collect()            # the jars are closed before the folder goes
        return got


def check(what, got, label, *parts):
    """label: called, possible, none or unknown"""
    kind = "called" if got[0] == "called" else "possible" if "possible call path" in got[1] else "none" if got[1].startswith("no call path found") else "unknown"
    if kind != label or any(p not in got[1] for p in parts):
        bad.append("%s: %r" % (what, got))


# ---------------------------------------------------------------- Go
GO = {"lib.go": "package zorblib\n\ntype Box struct{ in *inner }\ntype inner struct{}\ntype Opener interface{ Start() error }\ntype plain struct{}\n\n"
                "func Load(s string) error { return step(s) }\nfunc step(s string) error { boom(s); return nil }\nfunc boom(s string) {}\n"
                "func Fine(s string) string { return s }\nfunc New() (*Box, error) { return &Box{in: &inner{}}, nil }\n"
                "func (b *Box) Fetch(p []byte) int { return b.in.pull(p) }\nfunc (b *Box) Size() int { return 1 }\n"
                "func (i *inner) pull(p []byte) int { boom(\"\"); return 0 }\nfunc (p plain) Start() error { boom(\"\"); return nil }\nfunc Get() Opener { return plain{} }\n",
      "win_windows.go": "package zorblib\n\nfunc Only() { boom(\"\") }\n"}


def G(body, symbols=("boom",), lib=GO, **more):
    return run("Go", {"main.go": 'package main\n\nimport "zorb.dev/zorblib"\n\nfunc use(b []byte, s string) {\n%s\n}\n' % body}, lib, symbols, **more)


check("go through two functions", G("zorblib.Load(s)"), "called", "main.go:use > ", "Load > ", "boom")
check("go not called", G("zorblib.Fine(s)"), "none")
check("go method of the first of two results", G("r, err := zorblib.New()\n_ = err\nr.Fetch(b)"), "called", "Box.Fetch > ", "inner.pull > ")
check("go other method of the same type", G("r, _ := zorblib.New()\nr.Size()"), "none")
check("go interface is only possible", G("zorblib.Get().Start()"), "possible")
check("go word in a comment or string", G("// zorblib.Load(s)\nzorblib.Fine(\"zorblib.Load(s)\")"), "none")
check("go handed around", G("f := zorblib.Load\n_ = f"), "possible")
SEEN = {"lib.go": GO["lib.go"].replace("Fetch(", "Read(")}
check("go method that the standard library calls", G("io.Copy(nil, nil)\nzorblib.Fine(s)", lib=SEEN), "possible")
check("go listed name is gone", G("zorblib.Fine(s)", ("boom", "Gone")), "unknown", "not in this version")
check("go no function known", G("zorblib.Load(s)", ()), "unknown", "names no function and no fix commit")
check("go library not here", G("zorblib.Load(s)", lib={}), "unknown", "not in the Go module cache")
GOFIX = ("diff --git a/lib.go b/lib.go\n--- a/lib.go\n+++ b/lib.go\n@@ -9,1 +9,1 @@ type plain struct{}\n-func step(s string) error { boom(s); return nil }\n"
         "+func step(s string) error { return nil }\n")
check("go fix commit", G("zorblib.Load(s)", (), patch=GOFIX), "called", "changed by the fix commit")
check("go fix commit, not called", G("zorblib.Fine(s)", (), patch=GOFIX), "none")
# the fix adds a function callers have to use instead: silence is not a "no"
check("go fix adds a public function", G("zorblib.Fine(s)", (), patch=GOFIX.replace("+9,1 @@", "+9,2 @@") + "+func SafeLoad(s string) error { return nil }\n"),
      "unknown", "adds a public function")

# ---------------------------------------------------------------- Rust
RS = {"src/lib.rs": "pub mod deep;\npub use deep::load;\npub struct Bag { n: u8 }\nimpl Bag {\n    pub fn new() -> Self { Bag { n: 1 } }\n    pub fn read(&self) -> u8 { deep::boom() }\n"
                    "    pub fn size(&self) -> u8 { self.n }\n}\npub fn fine() {}\n#[cfg(windows)]\npub fn only() { deep::boom(); }\n#[macro_export]\nmacro_rules! go { () => { $crate::load() } }\n"
                    "pub trait Act { fn act(&self); }\nimpl Act for Bag { fn act(&self) { deep::boom(); } }\n"
                    "pub struct Wrap<C> { pub conn: C }\nimpl<C> Wrap<C> where C: core::ops::DerefMut<Target = Bag> { pub fn all(&mut self) { self.conn.read(); } }\n",
      "src/deep.rs": "pub fn load() -> u8 { boom() }\npub fn boom() -> u8 { 1 }\n/* outer /* inner */ pub fn hidden() { boom() } */\n"}


def R(body, symbols=("zorblib::deep::boom",), **more):
    return run("crates.io", {"src/main.rs": "use zorblib::{Bag, Act};\nfn main() {\n%s\n}\n" % body}, RS, symbols, **more)


check("rust through a re-export", R("zorblib::load();"), "called", "src/main.rs:main > ", "load > ", "boom")
check("rust not called", R("zorblib::fine();"), "none")
check("rust method", R("let b = Bag::new(); b.read();"), "called", "Bag.read")
check("rust other method", R("let b = Bag::new(); b.size();"), "none")
check("rust macro", R("zorblib::go!();"), "called")
check("rust trait of an unknown type is only possible", R("}\nfn f(a: &dyn Act) { a.act();"), "possible")
check("rust method behind DerefMut", R("}\nfn f(mut w: zorblib::Wrap<&mut Bag>) { w.all();"), "possible")
check("rust method behind mem::take", R("}\nfn f(b: &mut Bag) { std::mem::replace(b, Bag::new()).read();"), "possible")
check("rust io has no such method", R("use std::io; zorblib::fine(); io::stdout().read();"), "none")
check("rust listed method", R("let b = Bag::new(); b.read();", ("zorblib::Bag::read",)), "called")
check("rust listed name is gone", R("zorblib::fine();", ("zorblib::deep::boom", "zorblib::gone")), "unknown", "not in this version")

# ---------------------------------------------------------------- Ruby
RB = {"lib/zorblib.rb": 'require "zorblib/deep"\nmodule Zorb\n  def self.load(x)\n    Deep.new.step(x)\n  end\n  def self.fine(x)\n    x\n  end\n  def self.pick(x)\n    x.boom\n  end\nend\n',
      "lib/zorblib/deep.rb": 'module Zorb\n  class Deep\n    def step(x)\n      boom(x)\n    end\n    def boom(x)\n      y = x\n      y\n    end\n    def calm\n      <<~T\n        boom(1)\n      T\n    end\n  end\nend\n'}
RBFIX = ("diff --git a/lib/zorblib/deep.rb b/lib/zorblib/deep.rb\n--- a/lib/zorblib/deep.rb\n+++ b/lib/zorblib/deep.rb\n@@ -6,4 +6,4 @@ def step(x)\n     def boom(x)\n"
         "-      y = x\n+      y = x.to_s\n       y\n     end\n")


def B(body, symbols=("Zorb::Deep#boom",), **more):
    return run("RubyGems", {"app.rb": 'require "zorblib"\nclass App\n  def run(x)\n    %s\n  end\nend\n' % body}, RB, symbols, **more)


check("ruby fix commit", B("Zorb.load(x)", (), patch=RBFIX), "called", "app.rb:App.run > ", "changed by the fix commit")
check("ruby fix commit, not called", B("Zorb.fine(x)", (), patch=RBFIX), "none")
check("ruby word in a heredoc is no call", B("Zorb::Deep.new.calm", (), patch=RBFIX), "none")
check("ruby unknown receiver is only possible", B("Zorb.pick(x)", (), patch=RBFIX), "possible")
check("ruby name picked at run time", B("Zorb.fine(x)\n    x.send(x)", (), patch=RBFIX), "unknown", "picked at run time")
check("ruby no function known", B("Zorb.load(x)", ()), "unknown", "names no function and no fix commit")

# ---------------------------------------------------------------- Java
V = "()V"
OBJ = ("special", "java/lang/Object", "<init>", V)
CLASSES = {
    "org/zorb/Lib": class_file("org/zorb/Lib", {"<init>()V": (1, [OBJ]), "load()V": (9, [("static", "org/zorb/Lib", "step", V)]),
                                                "step()V": (9, [("static", "org/zorb/Deep", "boom", V)]), "fine()V": (9, []),
                                                "make()Lorg/zorb/Face;": (9, [("new", "org/zorb/Impl", "", ""), ("special", "org/zorb/Impl", "<init>", V)])}),
    "org/zorb/Deep": class_file("org/zorb/Deep", {"boom()V": (9, [])}),
    "org/zorb/Face": class_file("org/zorb/Face", {"act()V": (0x401, None)}, flags=0x601),
    "org/zorb/Impl": class_file("org/zorb/Impl", {"<init>()V": (1, [OBJ]), "act()V": (1, [("static", "org/zorb/Deep", "boom", V)])}, faces=("org/zorb/Face",))}


def J(body, symbols=("org.zorb.Deep.boom",), classes=CLASSES, raw=None, **more):
    lib = {"zorblib-1.0.0.pom": POM.replace("<artifactId>a<", "<artifactId>zorblib<").split("<dependencies>")[0] + "</project>",
           "zorblib-1.0.0.jar": raw if raw is not None else jar(classes)}
    return run("Maven", {"src/main/java/a/App.java": "package a;\nimport org.zorb.*;\npublic class App {\n  public void run() {\n    %s\n  }\n}\n" % body}, lib, symbols, **more)


check("java through compiled classes", J("Lib.load();"), "called", "run > org.zorb.Lib.load > org.zorb.Lib.step > org.zorb.Deep.boom")
check("java not called", J("Lib.fine();"), "none")
check("java interface is only possible", J("Lib.make().act();"), "possible")
JFIX = ("diff --git a/src/main/java/org/zorb/Deep.java b/src/main/java/org/zorb/Deep.java\n--- a/src/main/java/org/zorb/Deep.java\n+++ b/src/main/java/org/zorb/Deep.java\n"
        "@@ -3,4 +3,4 @@ public class Deep {\n   public static void boom() {\n-    int x = 1;\n+    int x = 2;\n   }\n }\n")
check("java fix commit", J("Lib.load();", (), patch=JFIX), "called", "changed by the fix commit")
check("java fix commit, not called", J("Lib.fine();", (), patch=JFIX), "none")
check("java fix adds a public method", J("Lib.fine();", (), patch=JFIX.replace("+3,4 @@", "+3,5 @@").replace("   }\n }", "   }\n+  public static Deep safe() { return null; }\n }")),
      "unknown", "adds a public function")
got = J("Lib.load();", raw=b"PK\x03\x04 not a jar")
if got[0] == "called" or got[1].startswith("no call path found"):
    bad.append("java damaged jar: %r" % (got,))
got = J("Lib.fine();", classes=dict(CLASSES, **{"org/zorb/Bad": CLASSES["org/zorb/Lib"][:60]}))
if got[0] == "called":
    bad.append("java cut class: %r" % (got,))

# ---------------------------------------------------------------- hostile and large input ends in time, with an answer
P = "zorblib::fine();"
HOSTILE = [("go brackets", lambda: G("zorblib.Fine(s)\n" + "(" * 50000)), ("go chain", lambda: G("zorblib.Fine(s)\nx" + ".b()" * 20000)),
           ("go open string", lambda: G("zorblib.Fine(s)\nx := `" + "a\n" * 50000)), ("go type circle", lambda: G("zorblib.Fine(s)\n}\ntype A B\ntype B A\nfunc f(a A) { a.x().y()")),
           ("go pointers", lambda: G("var x " + "*" * 20000 + "int")), ("go many", lambda: G("}\n" + "".join("func f%d(x T) { f%d(x).a.b.c(x) }\n" % (i, i + 1) for i in range(4000)) + "func z() {")),
           ("rust brackets", lambda: R(P + "(" * 50000)), ("rust angles", lambda: R(P + "let x: " + "A<" * 20000)), ("rust chain", lambda: R(P + "x" + ".b()" * 20000)),
           ("rust use circle", lambda: R("}\nmod a { pub use super::b::*; }\nmod b { pub use super::a::*; }\nfn f() { a::x(); zorblib::fine();")),
           ("rust use tree", lambda: R("}\nuse " + "a::{" * 5000 + "fn f() {")), ("rust comment", lambda: R(P + "/*" * 50000)),
           ("ruby ends", lambda: B("Zorb.fine(x)\n" + "end\n" * 50000)), ("ruby brackets", lambda: B("Zorb.fine(x)\n" + "[" * 50000)),
           ("ruby chain", lambda: B("Zorb.fine(x)\nx" + ".b" * 20000)), ("ruby heredoc", lambda: B("Zorb.fine(x)\ny = <<A\n" + "z\n" * 50000)),
           ("ruby strings", lambda: B("Zorb.fine(x)\n" + '"#{' * 20000)), ("ruby class circle", lambda: B("Zorb.fine(x)\n  end\nend\nclass C < D\nend\nclass D < C\n  def f\n    self.g.h")),
           ("java brackets", lambda: J("Lib.fine();" + "(" * 20000)),
           ("java class circle", lambda: J("Lib.fine(); new A().x();", classes=dict(CLASSES, **{
               "org/zorb/A": class_file("org/zorb/A", {"<init>()V": (1, [])}, up="org/zorb/B"), "org/zorb/B": class_file("org/zorb/B", {"<init>()V": (1, [])}, up="org/zorb/A")})))]
for what, ask in HOSTILE:
    start = time.time()
    got = ask()
    if got[0] == "called" or "failed" in got[1] or time.time() - start > 20:
        bad.append("%s: %r in %.1fs" % (what, (got[0], got[1][:200]), time.time() - start))

print("\n".join(bad) or "call graph, more languages: all passed")
sys.exit(1 if bad else 0)
