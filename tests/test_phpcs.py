"""PHP LDAP and XPath injection, C# file path sinks: what is reported and what is left alone"""
import importlib.machinery, importlib.util, os, sys, tempfile
sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
def load(n):
    l = importlib.machinery.SourceFileLoader(n, os.path.join(BIN, "vorwatch-" + n))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(n, l)); l.exec_module(m); return m
ph, cs = load("phpflow"), load("csflow")
def php(src): return {r for r, _ in ph.scan_text("<?php " + src)}
def csf(body):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "A.cs")
        open(p, "w").write("using System.IO;\nclass A : Controller { public void F(HttpRequest req, HttpResponse resp) {\n" + body + "\n} }")
        return {f[0] for f in cs.Flow(cs.Project(d)).scan_file(p)}
P = [("ldapi", "$u=$_POST['u']; $f=\"(&(uid=$u)(o=x))\"; ldap_search($c,'dc=a',$f);"),
     ("ldapi", "ldap_list($c, 'ou='.$_GET['o'].',dc=a', '(cn=*)');"),
     ("ldapi", "function f($c){ $n=$_COOKIE['n']; return ldap_read($c,'dc=a',sprintf('(cn=%s)',$n)); }"),
     ("xpathi", "$d=new DOMXPath($doc); $q=$_GET['q']; $d->query(\"//a[@id='$q']\");"),
     ("xpathi", "$xpath->evaluate('//a[.=\"'.$_POST['q'].'\"]');"),
     ("xpathi", "$r=$xml->xpath('//user[name=\"'.$_REQUEST['n'].'\"]');")]
N = [("ldapi", "ldap_search($c,'dc=a','(uid=admin)');"),
     ("ldapi", "$u=ldap_escape($_POST['u'],'',LDAP_ESCAPE_FILTER); ldap_search($c,'dc=a',\"(uid=$u)\");"),
     ("ldapi", "$u=intval($_GET['u']); ldap_search($c,'dc=a',\"(uid=$u)\");"),
     ("ldapi", "$a=$_GET['a']; if(!in_array($a,['x','y'])) die(); ldap_search($c,'dc=a',\"(cn=$a)\");"),
     ("xpathi", "$d=new DOMXPath($doc); $d->query('//a');"),
     ("xpathi", "$n=(int)$_GET['n']; $xml->xpath(\"//a[$n]\");"),
     ("xpathi", "$db->query('select 1 where a='.$_GET['a']);"),
     ("sql", "$xpath->query('//a[@id=\"'.$_GET['q'].'\"]');")]
CP = ['string d=req.QueryString["n"]; if (File.Exists("/h/"+d)) {}', 'string d=req.QueryString["n"]; var b=Directory.Exists(d);',
      'string d=req.Form["n"]; resp.TransmitFile("/h/"+d);', 'string d=req.QueryString["n"]; resp.WriteFile(d);',
      'string d=req.QueryString["n"]; var r=PhysicalFile("/h/"+d, "text/plain");', 'string d=req.QueryString["n"]; File.SetAttributes(d, FileAttributes.Hidden);']
CN = ['string d=Path.GetFileName(req.QueryString["n"]); if (File.Exists("/h/"+d)) {}', 'if (File.Exists("/h/a.txt")) {}',
      'int d=int.Parse(req.QueryString["n"]); resp.TransmitFile("/h/"+d);', 'string d=Path.GetFileName(req.QueryString["n"]); var r=PhysicalFile("/h/"+d, "text/plain");',
      'string d=req.QueryString["n"]; cache.Exists(d);', 'string d=req.QueryString["n"]; resp.TransmitFile("/h/a", d);']
bad = [("php miss", r, s, php(s)) for r, s in P if r not in php(s)] + [("php false", r, s, php(s)) for r, s in N if r in php(s)]
bad += [("cs miss", s) for s in CP if "pathtraver" not in csf(s)] + [("cs false", s) for s in CN if "pathtraver" in csf(s)]
print(len(P), len(N), len(CP), len(CN), "self", ph.self_test(), cs.self_test())
for b in bad: print(b)
sys.exit(1 if bad else 0)
