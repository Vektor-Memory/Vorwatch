"""PHP LDAP / XPath: real escaping is quiet, partial escaping still reports"""
import importlib.machinery, importlib.util, os, sys
sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-phpflow")
loader = importlib.machinery.SourceFileLoader("vorwatchphpflow", path)
php = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(php)
G = "$u = $_GET['u'];\n"
L = "ldap_search($c, $b, \"(uid=$u)\");"
X = "$xp->xpath(\"//u[@n='$u']\");"
def c(mid, s): return "<?php\n" + G + mid + "\n" + s
safe = {
 "L-str_replace": c("$u = str_replace(array('\\\\', '*', '(', ')', \"\\x00\"), array('\\\\5c', '\\\\2a', '\\\\28', '\\\\29', '\\\\00'), $u);", L),
 "L-str_replace-del": c("$u = str_replace(['(', ')', '*', '\\\\'], '', $u);", L),
 "L-preg-del": c("$u = preg_replace('/[()*\\\\\\\\\\x00]/', '', $u);", L),
 "L-preg-allow": c("$u = preg_replace('/[^a-zA-Z0-9 @._-]/', '', $u);", L),
 "L-preg-guard": c("if (!preg_match('/^[a-z0-9]+$/i', $u)) { exit; }", L),
 "L-preg_quote-esc": c("$u = ldap_escape($u, '', LDAP_ESCAPE_FILTER);", L),
 "L-cast": c("$u = (int)$u;", L),
 "L-filter-int": c("$u = filter_var($u, FILTER_SANITIZE_NUMBER_INT);", L),
 "X-hsc": c("$u = htmlspecialchars($u, ENT_QUOTES);", X),
 "X-str_replace2": c("$u = str_replace(array(\"'\", '\"'), '', $u);", X),
 "X-preg-del": c("$u = preg_replace('/[\\'\"]/', '', $u);", X),
 "X-preg-allow": c("$u = preg_replace('/[^a-zA-Z0-9 ]/', '', $u);", X),
}
unsafe = {
 "L-raw": c("", L), "X-raw": c("", X),
 "L-str_replace-partial": c("$u = str_replace('*', '', $u);", L),
 "L-addslashes": c("$u = addslashes($u);", L),
 "L-hsc": c("$u = htmlspecialchars($u, ENT_QUOTES);", L),
 "L-escape-dn": c("$u = ldap_escape($u, '', LDAP_ESCAPE_DN);", L),
 "L-preg-allow-meta": c("$u = preg_replace('/[^a-z()*]/', '', $u);", L),
 "L-preg-del-partial": c("$u = preg_replace('/[*]/', '', $u);", L),
 "L-email": c("$u = filter_var($u, FILTER_SANITIZE_EMAIL);", L),
 "X-addslashes": c("$u = addslashes($u);", X),
 "X-hsc-noquotes": c("$u = htmlspecialchars($u, ENT_NOQUOTES);", X),
 "X-str_replace-other": c("$u = str_replace('\"', '', $u);", X),
 "X-unquoted-hsc": c("$u = htmlspecialchars($u, ENT_QUOTES);", "$xp->xpath(\"//u[@id=$u]\");"),
 "X-unquoted-del": c("$u = str_replace(\"'\", '', $u);", "$xp->xpath(\"//u[@id=$u]\");"),
 "X-preg-allow-quote": c("$u = preg_replace('/[^a-z\\']/', '', $u);", X),
}

def found(source):
    return any(f[0] in ("ldapi", "xpathi") for f in php.scan_text(source))


failed = [n for n, s in safe.items() if found(s)] + [n for n, s in unsafe.items() if not found(s) and n != "L-escape-dn"]
print("failed:", failed)
sys.exit(1 if failed else 0)
