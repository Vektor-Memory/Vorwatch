"""python tests/test_langgap.py  - added Ruby, Go and C checks, each with a safe twin."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
FAILED = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", ""), os.path.join(BIN, "vorwatch-" + name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def check(name, ok):
    if not ok:
        FAILED.append(name)
        print("FAIL " + name.replace("\n", " / "))


BAD=['User.find(:all, :order => params[:o])','User.all(group: params[:g])','User.count(:conditions => "a=#{params[:a]}")','User.order(:a, params[:s])',
 'exec(["sh", "-c", params[:c]])','spawn(["/bin/bash", params[:c]])','exec([params[:p], "x"])','system("bash", "-c", params[:c])',
 'ftp = Net::FTP.new(h)\n ftp.getbinaryfile(params[:f])','Net::FTP.open(h) do |f|\n f.put(params[:f])\n end','link_to "site", params[:url]','x = params[:u]\n link_to("s", x)','params[:m].to_sym.to_proc','send_data File.x(Rails.root.join("p", params[:f]))']
OK=['User.find_by(order: params[:o])','User.where(group: params[:g])','User.find(:all, :order => "name")','User.order(:a, :b)','exec(["ping", params[:h]])',
 'exec(["sh", "-c", "ls"])','link_to "s", user_path(params[:id])','link_to params[:name], "/x"','cache.get(params[:k])','system("ping", params[:h])']
GH="func h(w http.ResponseWriter, r *http.Request) {\n"
GO=((1,'ch := make(chan string)\nch <- r.FormValue("a")\nv := <-ch\nos.Open(v)'),(1,'os.MkdirAll(r.FormValue("d"), 0755)'),(1,'http.DefaultClient.Get(r.FormValue("u"))'),
  (1,'template.New("x").Parse(r.FormValue("t"))'),(0,'ch <- "a"\nv := <-ch\nos.Open(v)'),(0,'x := <-ch\nos.Open(filepath.Base(r.FormValue("a")))'),(0,'template.New("x").Parse("hi")'))
CH="#include <stdlib.h>\n#include <string.h>\n#include <stdio.h>\n"
CP=[("memleak","void f(){ char *p = malloc(10); strcpy(p,\"a\"); puts(p); }"),(None,"char *f(){ char *p = malloc(10); return p; }"),(None,"void f(struct s *o){ char *p = malloc(10); o->x = p; }"),(None,"void f(){ char *p = malloc(10); keep(p); }"),
("moved-free","void f(){ char *p = malloc(10); p++; free(p); }"),(None,"void f(){ char *p = malloc(10); p[0]++; free(p); }"),
("unchecked","void f(){ int *p = malloc(4); if (p < 0) return; free(p); }"),("unchecked","void f(){ char b[8]; if (fgets(b,8,stdin) < 0) return; }"),(None,"void f(){ char b[8]; if (fgets(b,8,stdin) == NULL) return; }"),
("recursion","void f(int n){ f(n+1); }"),(None,"void f(int n){ if (n) f(n-1); }"),
("loop","void f(){ int i=0; int s=0; while (i < 10) { s += 1; } }"),(None,"void f(){ int i=0; while (i < 10) { i++; } }"),
("buffer","void f(int s){ char big[100]; char small[10]; int n = recv(s,big,100,0); memcpy(small,big,n); }"),
(None,"void f(int s){ char big[100]; int n = recv(s,big,99,0); if (n>0) big[n]=0; }")]

ruby, go, cflow = load("rbflow"), load("goflow"), load("cflow")
for want, cases in ((True, BAD), (False, OK)):
    for code in cases:
        check(code, bool(ruby.scan_text("def a\n " + code + "\nend")) == want)
for want, code in GO:
    check(code, bool(go.scan_text(GH + code + "\n}")) == bool(want))
for code, want in (("def a(x)\n open x do |f|\n end\nend", True), ("def a(x)\n open(x, 'wb')\nend", True), ("def a(x)\n File.open(x)\nend", False),
                   ("def a(x)\n open(\"/srv/#{x}\")\nend", False), ("def open(x)\nend\ndef b(x)\n open(x)\nend", False)):
    check(code, any(r.startswith("command") for r, _ in ruby.scan_text(code)) == want)
with tempfile.TemporaryDirectory() as d:
    for want, code in CP:
        got = {r for r, _, _ in cflow.scan_file(os.path.join(d, "a.c"), d, CH + code) or ()}
        check(code, want in got if want else not got)
print("%d failed" % len(FAILED))
sys.exit(1 if FAILED else 0)
