"""Calls that only the class of an object leads to, across files: which method runs is read from annotations, constructor
calls, return types, fields, base classes and interfaces. Each dangerous sample has a clean twin of the same shape.
python3 tests/test_typeflow.py [LANGUAGE ...]"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
FLOWS = {"java": "javaflow", "cs": "csflow", "go": "goflow", "php": "phpflow", "rb": "rbflow", "kt": "ktflow"}
SINK_FILES = ("m.", "Repo.", "repo.", "Store.")     # the file that holds the risky call; the request is read in another file


def load(name):
    loader = importlib.machinery.SourceFileLoader("tf_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


taint, js, more = load("vorwatch-taint"), load("vorwatch-jsflow"), load("vorwatch-coderules-more")


# ---------------------------------------------------------------- Python

PS = "import os\nclass Repo:\n    def go(self, c):\n        os.system('ls ' + c)\n"
FL = "from flask import request\n"
py = {
"A func": {"m.py": "import os\ndef go(c):\n    os.system('ls '+c)\n", "a.py": FL + "from m import go\ndef v():\n    go(request.args['c'])\n"},
"B local": {"m.py": PS, "a.py": FL + "from m import Repo\ndef v():\n    r = Repo()\n    r.go(request.args['c'])\n"},
"C annotated": {"m.py": PS, "a.py": FL + "from m import Repo\ndef v(r: Repo):\n    r.go(request.args['c'])\n"},
"C2 optional ann": {"m.py": PS, "a.py": FL + "from typing import Optional\nfrom m import Repo\ndef v(r: Optional['Repo'] = None):\n    r.go(request.args['c'])\n"},
"D factory": {"m.py": PS, "f.py": "from m import Repo\ndef make():\n    return Repo()\n", "a.py": FL + "from f import make\ndef v():\n    make().go(request.args['c'])\n"},
"D2 factory ann": {"m.py": PS, "f.py": "from m import Repo\ndef make() -> Repo:\n    return registry.get('x')\n", "a.py": FL + "from f import make\ndef v():\n    r = make()\n    r.go(request.args['c'])\n"},
"E field": {"m.py": PS, "s.py": "from m import Repo\nclass Svc:\n    def __init__(self):\n        self.repo = Repo()\n    def do(self, x):\n        self.repo.go(x)\n", "a.py": FL + "from s import Svc\ndef v():\n    Svc().do(request.args['c'])\n"},
"E2 field own": {"m.py": PS, "a.py": FL + "from m import Repo\nclass V:\n    def __init__(self):\n        self.repo = Repo()\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"E3 class field": {"m.py": PS, "a.py": FL + "from m import Repo\nclass V:\n    repo = Repo()\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"E4 ann field": {"m.py": PS, "a.py": FL + "from m import Repo\nclass V:\n    repo: Repo\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"F injected": {"m.py": PS, "a.py": FL + "from m import Repo\nclass V:\n    def __init__(self, repo: Repo):\n        self.repo = repo\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"G inherited": {"m.py": PS, "b.py": "from m import Repo\nclass Sub(Repo):\n    pass\n", "a.py": FL + "from b import Sub\ndef v():\n    Sub().go(request.args['c'])\n"},
"G2 inh field": {"m.py": PS, "b.py": "from m import Repo\nclass Base:\n    def __init__(self):\n        self.repo = Repo()\n", "a.py": FL + "from b import Base\nclass V(Base):\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"H abstract": {"i.py": "from abc import ABC\nclass IRepo(ABC):\n    def go(self, c):\n        raise NotImplementedError\n", "m.py": PS.replace("class Repo:", "from i import IRepo\nclass Repo(IRepo):"), "a.py": FL + "from i import IRepo\ndef v(r: IRepo):\n    r.go(request.args['c'])\n"},
"I chain": {"m.py": PS, "s.py": "from m import Repo\nclass Svc:\n    def __init__(self):\n        self.repo = Repo()\n", "a.py": FL + "from s import Svc\ndef v():\n    s = Svc()\n    s.repo.go(request.args['c'])\n"},
"J single": {"m.py": PS + "repo = Repo()\n", "a.py": FL + "from m import repo\ndef v():\n    repo.go(request.args['c'])\n"},
"J2 mod.single": {"m.py": PS + "repo = Repo()\n", "a.py": FL + "import m\ndef v():\n    m.repo.go(request.args['c'])\n"},
"L super": {"m.py": PS, "a.py": FL + "from m import Repo\nclass V(Repo):\n    def go(self):\n        super().go(request.args['c'])\n"},
}

OTHER = "class Other:\n    def go(self, c):\n        return len(c)\n"
py_clean = {
"another class": {"m.py": PS, "o.py": OTHER, "a.py": FL + "from o import Other\nfrom m import Repo\nclass V:\n    def __init__(self):\n        self.repo = Other()\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"same class name, other file": {"m.py": PS, "o.py": OTHER.replace("Other", "Repo"), "a.py": FL + "from o import Repo\ndef v(r: Repo):\n    r.go(request.args['c'])\n"},
"two classes in one field": {"m.py": PS, "o.py": OTHER, "a.py": FL + "from o import Other\nfrom m import Repo\nclass V:\n    def __init__(self, x):\n        self.repo = Repo()\n    def swap(self):\n        self.repo = Other()\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
"abstract, not its class": {"i.py": "class IRepo:\n    def go(self, c):\n        raise NotImplementedError\n", "j.py": "class IRepo:\n    def go(self, c):\n        raise NotImplementedError\n",
    "m.py": PS.replace("class Repo:", "from j import IRepo\nclass Repo(IRepo):"), "a.py": FL + "from i import IRepo\ndef v(r: IRepo):\n    r.go(request.args['c'])\n"},
"fixed value": {"m.py": PS, "a.py": FL + "from m import Repo\ndef v(r: Repo):\n    request.args['c']\n    r.go('x')\n"},
"a list of them": {"m.py": PS, "a.py": FL + "from typing import List\nfrom m import Repo\ndef v(r: List[Repo]):\n    r.go(request.args['c'])\n"},
"class that holds itself": {"m.py": PS, "a.py": FL + "class V:\n    def __init__(self):\n        self.repo = self.make()\n    def make(self):\n        return self.repo\n    def get(self):\n        self.repo.go(request.args['c'])\n"},
}


# ---------------------------------------------------------------- JavaScript and TypeScript

JS_ = "const cp=require('child_process');\nclass Repo { go(c){ fetch(c); } }\nmodule.exports = { Repo };\n"
TS = "import * as cp from 'child_process';\nexport class Repo {\n  go(c: string) {\n    fetch(c);\n  }\n}\n"
EX = "import express from 'express';\nconst app = express();\n"
rt = lambda b: "app.get('/x', (req, res) => {\n  %s\n});\n" % b
jt = {
"A func": {"m.ts": "import * as cp from 'child_process';\nexport function go(c: string) {\n  fetch(c);\n}\n", "a.ts": EX + "import { go } from './m';\n" + rt("go(req.query.c);")},
"B local": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\n" + rt("const r = new Repo();\n  r.go(req.query.c);")},
"C annotated": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\nexport function h(req, res, r: Repo) {\n  r.go(req.query.c);\n}\n"},
"D factory": {"m.ts": TS, "f.ts": "import { Repo } from './m';\nexport function make() {\n  return new Repo();\n}\n", "a.ts": EX + "import { make } from './f';\n" + rt("const r = make();\n  r.go(req.query.c);")},
"D2 factory direct": {"m.ts": TS, "f.ts": "import { Repo } from './m';\nexport const make = (): Repo => container.get('x');\n", "a.ts": EX + "import { make } from './f';\n" + rt("make().go(req.query.c);")},
"D3 new direct": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\n" + rt("new Repo().go(req.query.c);")},
"E field": {"m.ts": TS, "s.ts": "import { Repo } from './m';\nexport class Svc {\n  private repo = new Repo();\n  run(x: string) {\n    this.repo.go(x);\n  }\n}\n", "a.ts": EX + "import { Svc } from './s';\nconst s = new Svc();\n" + rt("s.run(req.query.c);")},
"E2 ctor field": {"m.ts": TS, "s.ts": "import { Repo } from './m';\nexport class Svc {\n  constructor() {\n    this.repo = new Repo();\n  }\n  run(x) {\n    this.repo.go(x);\n  }\n}\n", "a.ts": EX + "import { Svc } from './s';\nconst s = new Svc();\n" + rt("s.run(req.query.c);")},
"F injected": {"m.ts": TS, "s.ts": "import { Repo } from './m';\nexport class Svc {\n  constructor(private readonly repo: Repo) {}\n  run(x: string) {\n    this.repo.go(x);\n  }\n}\n", "a.ts": EX + "import { Svc } from './s';\nexport class C {\n  constructor(private readonly svc: Svc) {}\n  h(req, res) {\n    this.svc.run(req.query.c);\n  }\n}\n"},
"G inherited": {"m.ts": TS, "b.ts": "import { Repo } from './m';\nexport class Sub extends Repo {\n}\n", "a.ts": EX + "import { Sub } from './b';\n" + rt("const r = new Sub();\n  r.go(req.query.c);")},
"H interface": {"i.ts": "export interface IRepo {\n  go(c: string): void;\n}\n", "m.ts": TS.replace("class Repo", "class Repo implements IRepo").replace("import *", "import { IRepo } from './i';\nimport *", 1), "a.ts": EX + "import { IRepo } from './i';\nexport function h(req, res, r: IRepo) {\n  r.go(req.query.c);\n}\n"},
"I chain": {"m.ts": TS, "s.ts": "import { Repo } from './m';\nexport class Svc {\n  repo = new Repo();\n}\n", "a.ts": EX + "import { Svc } from './s';\nconst s = new Svc();\n" + rt("s.repo.go(req.query.c);")},
"J single": {"m.ts": TS + "export const repo = new Repo();\n", "a.ts": EX + "import { repo } from './m';\n" + rt("repo.go(req.query.c);")},
"J2 default single": {"m.js": JS_.replace("module.exports = { Repo };", "module.exports = new Repo();"), "a.js": "const express=require('express');const app=express();\nconst repo = require('./m');\n" + rt("repo.go(req.query.c);")},
"L super": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\nexport class V extends Repo {\n  h(req, res) {\n    super.go(req.query.c);\n  }\n}\n"},
"L2 this inherited": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\nexport class V extends Repo {\n  h(req, res) {\n    this.go(req.query.c);\n  }\n}\n"},
"M two classes 1 name": {"m.ts": TS, "n.ts": "export class Other {\n  go(c: string) {\n    return c.length;\n  }\n}\n", "a.ts": EX + "import { Repo } from './m';\nimport { Other } from './n';\nexport function g(req, res) {\n  const r = new Other();\n  r.go(req.query.c);\n}\nexport function h(req, res) {\n  const r = new Repo();\n  r.go(req.query.c);\n}\n"},
}

OT = "export class Other {\n  go(c: string) {\n    return c.length;\n  }\n}\n"
jt.update({
"N barrel": {"m.ts": TS, "index.ts": "export * from './m';\n", "a.ts": EX + "import { Repo } from './index';\nexport function h(req, res, r: Repo) {\n  r.go(req.query.c);\n}\n"},
"N2 default class": {"m.ts": TS.replace("export class", "export default class"), "a.ts": EX + "import Store from './m';\n" + rt("new Store().go(req.query.c);")},
"N3 container": {"m.ts": TS, "c.ts": "import { Repo } from './m';\nexport const repo = new Repo();\n", "a.ts": EX + "import { repo } from './c';\n" + rt("repo.go(req.query.c);")},
"N4 awaited": {"m.ts": TS, "f.ts": "import { Repo } from './m';\nexport async function make(): Promise<Repo> {\n  return box.get('x');\n}\n", "a.ts": EX + "import { make } from './f';\napp.get('/x', async (req, res) => {\n  const r = await make();\n  r.go(req.query.c);\n});\n"},
"N5 abstract": {"i.ts": "export abstract class Base {\n  abstract go(c: string): void;\n}\n", "m.ts": "import { Base } from './i';\n" + TS.replace("class Repo", "class Repo extends Base"), "a.ts": EX + "import { Base } from './i';\nexport function h(req, res, r: Base) {\n  r.go(req.query.c);\n}\n"},
"N6 inherited field": {"m.ts": TS, "b.ts": "import { Repo } from './m';\nexport class Base {\n  protected repo = new Repo();\n}\n", "a.ts": EX + "import { Base } from './b';\nexport class V extends Base {\n  h(req, res) {\n    this.repo.go(req.query.c);\n  }\n}\n"},
})
js_clean = {
"another class": {"m.ts": TS, "o.ts": OT, "a.ts": EX + "import { Other } from './o';\nimport { Repo } from './m';\n" + rt("new Other().go(req.query.c);")},
"factory of another class": {"m.ts": TS, "o.ts": OT, "f.ts": "import { Other } from './o';\nimport { Repo } from './m';\nexport function make() {\n  return new Other();\n}\n", "a.ts": EX + "import { make } from './f';\n" + rt("make().go(req.query.c);")},
"interface of the same name": {"i.ts": "export interface IRepo {\n  go(c: string): void;\n}\n", "j.ts": "export interface IRepo {\n  go(c: string): void;\n}\n",
    "m.ts": "import { IRepo } from './j';\n" + TS.replace("class Repo", "class Repo implements IRepo"), "a.ts": EX + "import { IRepo } from './i';\nexport function h(req, res, r: IRepo) {\n  r.go(req.query.c);\n}\n"},
"fixed value": {"m.ts": TS, "a.ts": EX + "import { Repo } from './m';\n" + rt("new Repo().go('x');")},
"overridden": {"m.ts": TS, "s.ts": "import { Repo } from './m';\nexport class Sub extends Repo {\n  go(c: string) {\n    return c.length;\n  }\n}\n", "a.ts": EX + "import { Sub } from './s';\n" + rt("new Sub().go(req.query.c);")},
}


# ---------------------------------------------------------------- Java and C#

J = "package p;\nimport java.io.*;\npublic class Repo {\n  public void go(String c) throws IOException {\n    Runtime.getRuntime().exec(\"sh -c \" + c);\n  }\n}\n"
def jc(field, body, extra=""):
    return "package p;\nimport javax.servlet.http.*;\npublic class A extends HttpServlet {\n  %s\n  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {\n    %s\n  }\n%s}\n" % (field, body, extra)
G_ = 'request.getParameter("c")'
ja = {
"B local": {"p/Repo.java": J, "p/A.java": jc("", "Repo r = new Repo(); r.go(%s);" % G_)},
"C annotated": {"p/Repo.java": J, "p/A.java": jc("@Autowired private Repo r;", "r.go(%s);" % G_)},
"D factory": {"p/Repo.java": J, "p/F.java": "package p;\npublic class F {\n  public static Repo make() {\n    return new Repo();\n  }\n}\n", "p/A.java": jc("", "F.make().go(%s);" % G_)},
"E field": {"p/Repo.java": J, "p/S.java": "package p;\npublic class S {\n  private Repo repo = new Repo();\n  public void run(String x) throws java.io.IOException {\n    repo.go(x);\n  }\n}\n", "p/A.java": jc("private S s = new S();", "s.run(%s);" % G_)},
"G inherited": {"p/Repo.java": J, "p/Sub.java": "package p;\npublic class Sub extends Repo {\n}\n", "p/A.java": jc("", "Sub r = new Sub(); r.go(%s);" % G_)},
"H interface": {"p/IRepo.java": "package p;\npublic interface IRepo {\n  void go(String c) throws java.io.IOException;\n}\n", "p/Repo.java": J.replace("class Repo", "class Repo implements IRepo"), "p/A.java": jc("private IRepo r;", "r.go(%s);" % G_)},
}
ja["H2 other folder"] = {"p/IRepo.java": ja["H interface"]["p/IRepo.java"], "p/impl/Store.java": J.replace("package p;", "package p.impl;\nimport p.IRepo;").replace("class Repo", "class Store implements IRepo"),
    "p/A.java": ja["H interface"]["p/A.java"]}
java_clean = {
"interface of the same name": {"p/IRepo.java": ja["H interface"]["p/IRepo.java"], "q/IRepo.java": ja["H interface"]["p/IRepo.java"].replace("package p", "package q"),
    "q/Repo.java": ja["H interface"]["p/Repo.java"].replace("package p", "package q"), "p/A.java": ja["H interface"]["p/A.java"]},
"another class": {"p/Repo.java": J, "p/Other.java": "package p;\npublic class Other {\n  public int go(String c) {\n    return c.length();\n  }\n}\n", "p/A.java": jc("private Other r;", "r.go(%s);" % G_)},
}
CS = "using System.Diagnostics;\nnamespace P {\n public class Repo {\n  public void Go(string c) {\n    Process.Start(\"sh\", \"-c \" + c);\n  }\n }\n}\n"
def cc(field, body): return "using Microsoft.AspNetCore.Mvc;\nnamespace P {\n public class A : Controller {\n  %s\n  public IActionResult Get() {\n    %s\n    return Ok();\n  }\n }\n}\n" % (field, body)
Q = 'Request.Query["c"]'
cs = {
"B local": {"Repo.cs": CS, "A.cs": cc("", "var r = new Repo(); r.Go(%s);" % Q)},
"C field type": {"Repo.cs": CS, "A.cs": cc("private readonly Repo r;\n  public A(Repo x) { r = x; }", "r.Go(%s);" % Q)},
"D factory": {"Repo.cs": CS, "F.cs": "namespace P {\n public class F {\n  public static Repo Make() {\n    return new Repo();\n  }\n }\n}\n", "A.cs": cc("", "F.Make().Go(%s);" % Q)},
"G inherited": {"Repo.cs": CS, "Sub.cs": "namespace P {\n public class Sub : Repo {\n }\n}\n", "A.cs": cc("", "var r = new Sub(); r.Go(%s);" % Q)},
"H interface": {"I.cs": "namespace P {\n public interface IRepo {\n  void Go(string c);\n }\n}\n", "Repo.cs": CS.replace("class Repo", "class Repo : IRepo"), "A.cs": cc("private readonly IRepo r;", "r.Go(%s);" % Q)},
}
cs_clean = {
"another class": {"Repo.cs": CS, "Other.cs": "namespace P {\n public class Other {\n  public int Go(string c) {\n    return c.Length;\n  }\n }\n}\n", "A.cs": cc("private readonly Other r;", "r.Go(%s);" % Q)},
}


# ---------------------------------------------------------------- PHP, Go, Ruby and Kotlin: a harmless class has a method of the same name

PR = "<?php\nnamespace App;\nclass Repo implements IRepo {\n  public function find($c) {\n    system('ls ' . $c);\n  }\n}\n"
PO = "<?php\nnamespace App;\nclass Other {\n  public function find($c) {\n    return strlen($c);\n  }\n}\n"
PI = "<?php\nnamespace App;\ninterface IRepo {\n  public function find($c);\n}\n"
def P(body, more={}):
    return dict({"m.php": PR, "o.php": PO, "i.php": PI, "a.php": "<?php\nnamespace App;\n" + body}, **more)
php2 = {
 "new var": P("$r = new Repo();\n$r->find($_GET['c']);\n"),
 "typed param": P("function h(Repo $r) {\n  $r->find($_GET['c']);\n}\n"),
 "promoted": P("class A {\n  public function __construct(private Repo $repo) {}\n  public function h() {\n    $this->repo->find($_GET['c']);\n  }\n}\n"),
 "typed prop": P("class A {\n  private Repo $repo;\n  public function h() {\n    $this->repo->find($_GET['c']);\n  }\n}\n"),
 "ctor new": P("class A {\n  private $repo;\n  public function __construct() {\n    $this->repo = new Repo();\n  }\n  public function h() {\n    $this->repo->find($_GET['c']);\n  }\n}\n"),
 "ctor inject": P("class A {\n  private $repo;\n  public function __construct(Repo $r) {\n    $this->repo = $r;\n  }\n  public function h() {\n    $this->repo->find($_GET['c']);\n  }\n}\n"),
 "interface": P("function h(IRepo $r) {\n  $r->find($_GET['c']);\n}\n"),
 "inherited": P("$r = new Sub();\n$r->find($_GET['c']);\n", {"s.php": "<?php\nnamespace App;\nclass Sub extends Repo {\n}\n"}),
 "factory": P("$r = make();\n$r->find($_GET['c']);\n", {"f.php": "<?php\nnamespace App;\nfunction make(): Repo {\n  return new Repo();\n}\n"}),
 "NEG other": P("$r = new Other();\n$r->find($_GET['c']);\n"),
}
GM = "package main\nimport \"os/exec\"\ntype Repo struct{}\nfunc (r *Repo) Find(c string) {\n\texec.Command(\"sh\", \"-c\", c).Run()\n}\n"
GO_ = "package main\ntype Other struct{}\nfunc (r *Other) Find(c string) int {\n\treturn len(c)\n}\n"
GI = "package main\ntype Finder interface {\n\tFind(c string)\n}\n"
A = 'r.URL.Query().Get("c")'
def Gg(body, more={}, m=GM, o=GO_): return dict({"m.go": m, "o.go": o, "i.go": GI, "a.go": "package main\nimport \"net/http\"\n" + body}, **more)
H = "func h(w http.ResponseWriter, r *http.Request) {\n\t%s\n}\n"
go2 = {
 "literal": Gg(H % ("x := &Repo{}\n\tx.Find(%s)" % A)),
 "var": Gg(H % ("var x Repo\n\tx.Find(%s)" % A)),
 "field": Gg("type S struct {\n\trepo *Repo\n}\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\n\ts.repo.Find(%s)\n}\n" % A),
 "ctor": Gg("func NewRepo() *Repo {\n\treturn &Repo{}\n}\n" + H % ("x := NewRepo()\n\tx.Find(%s)" % A)),
 "param": Gg("func h(x *Repo, r *http.Request) {\n\tx.Find(%s)\n}\n" % A),
 "interface": Gg("type S struct {\n\trepo Finder\n}\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\n\ts.repo.Find(%s)\n}\n" % A),
 "other pkg": {"store/m.go": GM.replace("package main", "package store"), "store/o.go": GO_.replace("package main", "package store"), "web/a.go": "package web\nimport (\n\t\"net/http\"\n\t\"x/store\"\n)\ntype S struct {\n\trepo *store.Repo\n}\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\n\ts.repo.Find(%s)\n}\n" % A},
 "NEG other": Gg(H % ("x := &Other{}\n\tx.Find(%s)" % A)),
}
RM = "class Repo\n  def find(c)\n    system('ls ' + c)\n  end\nend\n"
RO = "class Other\n  def find(c)\n    c.length\n  end\nend\n"
def R(body, more={}): return dict({"repo.rb": RM, "o.rb": RO, "a.rb": "class AController < ApplicationController\n" + body + "end\n"}, **more)
rb2 = {
 "local": R("  def show\n    r = Repo.new\n    r.find(params[:c])\n  end\n"),
 "ivar": R("  def initialize\n    @repo = Repo.new\n  end\n  def show\n    @repo.find(params[:c])\n  end\n"),
 "helper": R("  def show\n    repo.find(params[:c])\n  end\n  def repo\n    @repo ||= Repo.new\n  end\n"),
 "inherited": R("  def show\n    Sub.new.find(params[:c])\n  end\n", {"s.rb": "class Sub < Repo\nend\n"}),
 "NEG other": R("  def show\n    r = Other.new\n    r.find(params[:c])\n  end\n"),
}
KM = "package p\nclass Repo : IRepo {\n  override fun find(c: String) {\n    Runtime.getRuntime().exec(\"sh -c \" + c)\n  }\n}\n"
KO = "package p\nclass Other {\n  fun find(c: String): Int {\n    return c.length\n  }\n}\n"
KI = "package p\ninterface IRepo {\n  fun find(c: String)\n}\n"
def K(head, body, more={}): return dict({"m.kt": KM, "o.kt": KO, "i.kt": KI, "a.kt": "package p\n@RestController\nclass A%s {\n  @GetMapping(\"/x\")\n  fun h(@RequestParam c: String) {\n    %s\n  }\n}\n" % (head, body)}, **more)
kt2 = {
 "ctor val": K("(private val r: Repo)", "r.find(c)"),
 "local": K("", "val r = Repo()\n    r.find(c)"),
 "direct": K("", "Repo().find(c)"),
 "field": K("", "r.find(c)\n  }\n  private val r = Repo()\n  fun z() {"),
 "lateinit": K("", "r.find(c)\n  }\n  @Autowired\n  lateinit var r: Repo\n  fun z() {"),
 "interface": K("(private val r: IRepo)", "r.find(c)"),
 "inherited": K("", "val r = Sub()\n    r.find(c)", {"s.kt": "package p\nclass Sub : Repo() {\n}\n"}),
 "NEG other": K("(private val r: Other)", "r.find(c)"),
}

php2["NEG namespace"] = {"Bad/m.php": PR.replace("App;", "App\\Bad;"), "Good/Repo.php": PO.replace("App;", "App\\Good;").replace("Other", "Repo"),
    "a.php": "<?php\nnamespace App;\nuse App\\Good\\Repo;\nfunction h(Repo $r) {\n  $r->find($_GET['c']);\n}\n"}
php2["NEG upload's own path"] = P("class S {\n  public function h(Request $request) {\n    (new Store())->keep($request->file('x'));\n  }\n}\n",
    {"m.php": "<?php\nnamespace App;\nclass Store {\n  public function keep(UploadedFile $f) {\n    return file_get_contents($f->getRealPath());\n  }\n}\n"})
php2["upload's sent name"] = P("class S {\n  public function h(Request $request) {\n    (new Store())->keep($request->file('x'));\n  }\n}\n",
    {"m.php": "<?php\nnamespace App;\nclass Store {\n  public function keep(UploadedFile $f) {\n    return file_get_contents('/srv/' . $f->getClientOriginalName());\n  }\n}\n"})
go2["package function"] = {"store/m.go": GM.replace("package main", "package store").replace("func (r *Repo) Find", "func Search"),
    "web/a.go": "package web\nimport (\n\t\"net/http\"\n\t\"x/store\"\n)\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tstore.Search(%s)\n}\n" % A}
go2["NEG standard library name"] = {"m.go": GM.replace("Find", "Contains"), "a.go": "package main\nimport (\n\t\"net/http\"\n\t\"strings\"\n)\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tstrings.Contains(%s, \"x\")\n}\n" % A}
go2["NEG interface needs more"] = Gg("type Both interface {\n\tFind(c string)\n\tDrop()\n}\nfunc h(x Both, r *http.Request) {\n\tx.Find(%s)\n}\n" % A)
SAMPLES = {"py": (py, py_clean), "js": (jt, js_clean), "java": (ja, java_clean), "cs": (cs, cs_clean)}
for _name, _cases in (("php", php2), ("go", go2), ("rb", rb2), ("kt", kt2)):
    SAMPLES[_name] = ({k: v for k, v in _cases.items() if not k.startswith("NEG")}, {k: v for k, v in _cases.items() if k.startswith("NEG")})


# C++: the class is declared in a header, its methods are written in one other file
CH = "class Repo {\npublic:\n  void go(const char *c);\n};\nclass Other {\npublic:\n  void go(const char *c);\n};\n"
CM = "#include \"repo.h\"\n#include <stdlib.h>\nvoid Repo::go(const char *c) {\n  system(c);\n}\n"
CO = "#include \"repo.h\"\n#include <string.h>\nvoid Other::go(const char *c) {\n  strlen(c);\n}\n"


def C(body):
    return {"repo.h": CH, "m.cpp": CM, "o.cpp": CO,
            "a.cpp": "#include \"repo.h\"\n#include <stdlib.h>\nint main(int argc, char **argv) {\n  char *v = getenv(\"X\");\n  %s\n  return 0;\n}\n" % body}


SAMPLES["cpp"] = ({"local": C("Repo r;\n  r.go(v);"), "pointer": C("Repo *r = new Repo();\n  r->go(v);")},
                  {"another class": C("Other r;\n  r.go(v);"), "fixed value": C("Repo r;\n  r.go(\"ls\");")})
FLOWS["cpp"] = "cflow"


# ---------------------------------------------------------------- Swift
SM = "import Foundation\nfinal class Repo: Store {\n  func lookup(_ c: String) {\n    system(\"ls \" + c)\n  }\n}\n"
SO = "import Foundation\nfinal class Other {\n  func lookup(_ c: String) -> Int {\n    return c.count\n  }\n}\n"
SI = "protocol Store {\n  func lookup(_ c: String)\n}\n"


def S(body, field="", more={}):
    return dict({"Repo.swift": SM, "Other.swift": SO, "Store.swift": SI,
                 "A.swift": "import Vapor\nstruct A {\n%s  func h(req: Request) throws -> String {\n    let c = req.query[\"c\"] ?? \"\"\n    %s\n    return \"ok\"\n  }\n}\n" % (field, body)}, **more)


SF = "enum Make {\n  static func repo() -> Repo {\n    return Repo()\n  }\n  static func other() -> Other {\n    return Other()\n  }\n}\n"
SS = "final class Box {\n  let repo = Repo()\n  let other = Other()\n  static let shared = Box()\n}\n"
SAMPLES["swift"] = ({
    "local": S("let r = Repo()\n    r.lookup(c)"),
    "made and called": S("Repo().lookup(c)"),
    "factory": S("let r = Make.repo()\n    r.lookup(c)", more={"F.swift": SF}),
    "factory chain": S("Make.repo().lookup(c)", more={"F.swift": SF}),
    "field with no type written": S("repo.lookup(c)", "  let repo = Repo()\n"),
    "self field": S("self.repo.lookup(c)", "  var repo: Repo?\n"),
    "property of another object": S("let b = Box()\n    b.repo.lookup(c)", more={"B.swift": SS}),
    "shared instance": S("Box.shared.repo.lookup(c)", more={"B.swift": SS}),
    "inherited": S("let r = Sub()\n    r.lookup(c)", more={"Sub.swift": "final class Sub: Repo {\n}\n"}),
    "extension in another file": S("let r = Make.tool()\n    r.lookup(c)", more={"F.swift": "struct Tool {}\nenum Make {\n  static func tool() -> Tool {\n    return Tool()\n  }\n}\n",
                                   "Repo+Tool.swift": "extension Tool {\n  func lookup(_ c: String) {\n    system(\"ls \" + c)\n  }\n}\n"}),
    "protocol": S("store.lookup(c)", "  let store: any Store\n"),
}, {
    "local of the other class": S("let r = Other()\n    _ = r.lookup(c)"),
    "factory of the other class": S("let r = Make.other()\n    _ = r.lookup(c)", more={"F.swift": SF}),
    "field of the other class": S("_ = other.lookup(c)", "  let other = Other()\n"),
    "property of the other class": S("let b = Box()\n    _ = b.other.lookup(c)", more={"B.swift": SS}),
    "shared, the other class": S("_ = Box.shared.other.lookup(c)", more={"B.swift": SS}),
    "no such method on that class": S("let r = Make.plain()\n    r.lookup(c)", more={"F.swift": "struct Plain {}\nenum Make {\n  static func plain() -> Plain {\n    return Plain()\n  }\n}\n"}),
    "two types of one name": S("let r = make()\n    r.lookup(c)", more={"F.swift": "func make() -> Kind {\n  return Kind()\n}\n",
                               "x/K.swift": "struct Kind {\n  func lookup(_ c: String) {\n    system(\"ls \" + c)\n  }\n}\n",
                               "y/K.swift": "struct Kind {\n  func lookup(_ c: String) -> Int {\n    return c.count\n  }\n}\n"}),
    "fixed value": S("let r = Repo()\n    r.lookup(\"/tmp\")"),
})
SG = "func build() -> Repo? {\n  return Repo()\n}\nfunc list() -> [Repo] {\n  return []\n}\nfunc plain() -> Other {\n  return Other()\n}\n"
SAMPLES["swift"][0].update({
    "guard let": S("guard let r = build() else { return \"\" }\n    r.lookup(c)", more={"F.swift": SG}),
    "if let": S("if let r = build() {\n      r.lookup(c)\n    }", more={"F.swift": SG}),
    "written return of an optional": S("let r = build()\n    r?.lookup(c)", more={"F.swift": SG}),
    "conformance in an extension": S("store.lookup(c)", "  let store: Store\n", more={
        "Repo.swift": "final class Repo {\n}\nextension Repo: Store {\n  func lookup(_ c: String) {\n    system(\"ls \" + c)\n  }\n}\n"}),
})
SAMPLES["swift"][1].update({
    "a list of them": S("let r = list()\n    r.lookup(c)", more={"F.swift": SG}),
    "guard let of the other": S("guard let r = Optional(plain()) else { return \"\" }\n    _ = r.lookup(c)", more={"F.swift": SG}),
    "if let of the other": S("if let r = plain() {\n      _ = r.lookup(c)\n    }", more={"F.swift": SG}),
    "local hides the field": S("let repo = Other()\n    _ = repo.lookup(c)", "  let repo = Repo()\n"),
    "two local types in one function": S("if c.isEmpty {\n      let r = Repo()\n      r.lookup(\"/tmp\")\n    }\n    let r = Other()\n    _ = r.lookup(c)"),
})
FLOWS["swift"] = "swiftflow"
SINK_FILES += ("Repo+",)


def findings(lang, files):
    """{file name} with a finding of the default tier"""
    with tempfile.TemporaryDirectory(prefix="typeflow-") as d:
        d = os.path.realpath(d)
        for name, text in files.items():
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        paths = [os.path.join(d, n) for n in sorted(files)]
        if lang == "py":
            return {os.path.basename(p) for p, *_ in taint.scan(d, seconds=60)[0]}
        if lang == "js":
            return {os.path.basename(where) for p in paths for rule, detail, _, where in js.check_project(p, files[os.path.relpath(p, d)], js.Linked(p, d))
                    if not detail.endswith("?") and rule != "partial"}
        reader = more.Followed(FLOWS[lang])
        return {os.path.basename(where) for p in paths for where, _, rule, followed in reader.raw(d, p, files[os.path.relpath(p, d).replace(os.sep, "/")], set())
                if followed and not rule.endswith("-maybe")}


class TypeFlow(unittest.TestCase):
    def check(self, lang):
        bad, clean = SAMPLES[lang]
        for want, cases in ((True, bad), (False, clean)):
            for name, files in cases.items():
                with self.subTest(lang=lang, sample=name):
                    got = findings(lang, files)
                    self.assertEqual(any(n.startswith(SINK_FILES) for n in got), want, sorted(got))


for _lang in SAMPLES:
    setattr(TypeFlow, "test_" + _lang, lambda self, lang=_lang: self.check(lang))


if __name__ == "__main__":
    unittest.main()
