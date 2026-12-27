"""Round 11, part 2: false alarms judged on a Rails application and a PHP application, each quiet shape with a risky
twin that must still be reported. Planted values are built here from pieces; none is real."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok, got=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)))
    if not ok:
        failed.append(name)


rb, php, go, s2 = [load("vorwatch-" + n) for n in ("rbflow", "phpflow", "goflow", "secrets2")]


def ruby(text):
    return {r for r, _ in rb.scan_text(text)}


def pphp(text):
    return {r for r, _ in php.scan_text("<?php\n" + text)}


def pair(name, rule, scan, clean, risky):
    got = scan(clean)
    report(name + ": quiet", rule not in got, got)
    got = scan(risky)
    report(name + ": risky twin reported", rule in got, got)


# ---- Ruby: redirects to the site's own routes and records
C = "class HatsController < ApplicationController\n  def a\n%s\n  end\nend\n"
pair("redirect_to a route helper", "redirect", ruby,
     C % "    @hat = Hat.find_by(short_id: params[:id])\n    redirect_to edit_hat_path(@hat)",
     C % "    redirect_to params[:to]")
pair("redirect_to Routes.x_path without brackets", "redirect", ruby,
     C % "    @story = Story.where(short_id: params[:id]).first!\n    redirect_to Routes.title_path @story",
     C % "    to = params[:return_to]\n    redirect_to to")
pair("redirect_to a url helper given its own host", "redirect", ruby,
     C % "    redirect_to user_url(params[:id])",
     C % "    redirect_to user_url(params[:id], host: params[:h])")
pair("redirect_to a route helper's result held in a name", "redirect", ruby,
     C % "    url = Routes.comment_target_path(Comment.find(params[:id]), true)\n    redirect_to url",
     C % "    url = params[:next]\n    redirect_to url")
pair("redirect_to a record found from input", "redirect", ruby,
     C % "    @hat = Hat.find_by(short_id: params[:id])\n    redirect_to @hat.user",
     C % "    @hat = Hat.find_by(short_id: params[:id])\n    redirect_to @hat.url")
pair("redirect_to an instance variable that holds input, not a record", "redirect", ruby,
     C % "    @m = Message.inbox(@user).or(Message.outbox(@user)).find_by(short_id: params[:id])\n    redirect_to @m, notice: \"ok\"",
     C % "    @m = params[:m]\n    redirect_to @m, notice: \"ok\"")
pair("redirect_to a hash of route parts", "redirect", ruby,
     C % "    redirect_to username: params[:u]",
     C % "    redirect_to params[:u], allow_other_host: true")
pair("redirect after checking the host", "redirect", ruby,
     C % "    ru = URI.parse(params[:referer])\n    if ru.host == Rails.application.domain\n      return redirect_to ru.to_s\n    end",
     C % "    ru = URI.parse(params[:referer])\n    if ru.path == \"/x\"\n      return redirect_to ru.to_s\n    end")

# ---- Ruby: SQL text built only from the program's own state is not traced to anyone
M = "class Topic\n  def recalc\n%s\n  end\nend\n"
got = ruby(M % "    newest = \"(SELECT max(updated_at) FROM t WHERE id IN (#{stories.select(:id).to_sql}))\"\n"
               "    ReadRibbon.where(story: x).where(\"updated_at < #{newest}\").update_all(\"updated_at = #{newest}\")")
report("a query built from the program's own text: not in the default tier", "sql" not in got, got)
got = ruby("class T\n  def f(name)\n    User.where(\"name = '#{name}'\")\n  end\nend\n")
report("a query built from a caller's text: listed in the extra tier", "sql-maybe" in got and "sql" not in got, got)
got = ruby(C % "    User.where(\"name = '#{params[:n]}'\")")
report("a query built from request input: still reported", "sql" in got, got)

# a crafted long line holds no stall in the record finder
t = time.time()
ruby("def a\n  @x = " + "a." * 20000 + "zz\n  @y = " + "a(b)." * 5000 + "q\n  redirect_to @x\nend\n")
report("a long chained assignment is read quickly", time.time() - t < 10, time.time() - t)

# ---- PHP
pair("SQL built from a property and a method's result", "sql", pphp,
     "class A {\n\tfunction f(bool $r, int $n) {\n\t\t$idx = $this->pdo->dbType() === 'mysql' ? 'USE INDEX (i)' : '';\n"
     "\t\t$sql = \"SELECT 1 FROM t {$idx} WHERE n = \" . $this->limit;\n\t\t$stm = $this->pdo->prepare($sql);\n\t}\n}\n",
     "class A {\n\tfunction f() {\n\t\t$sql = \"SELECT 1 FROM t WHERE name = '\" . $_GET['name'] . \"'\";\n\t\t$stm = $this->pdo->prepare($sql);\n\t}\n}\n")
pair("count() is PHP's count, not a method of the class", "sql", pphp,
     "class A {\n\tpublic function count(): int { return $_GET['n']; }\n\tfunction f(array $ids) {\n"
     "\t\t$p = str_repeat('?,', count($ids) - 1) . '?';\n\t\t$sql = \"UPDATE t SET a=1 WHERE id IN ({$p})\";\n\t\t$stm = $this->pdo->prepare($sql);\n\t}\n}\n",
     "class A {\n\tpublic function cnt(): string {\n\t\treturn $_GET['n'];\n\t}\n\tfunction f(array $ids) {\n"
     "\t\t$p = $this->cnt();\n\t\t$sql = \"UPDATE t SET a=1 WHERE id IN ({$p})\";\n\t\t$stm = $this->pdo->prepare($sql);\n\t}\n}\n")
pair("an order word picked from a list", "sql", pphp,
     "function f() {\n\t$o = $_GET['o'];\n\t$o = in_array($o, ['ASC', 'DESC'], true) ? $o : 'DESC';\n\t$db->query(\"SELECT 1 ORDER BY id {$o}\");\n}\n",
     "function f() {\n\t$o = $_GET['o'];\n\t$o = in_array($o, ['ASC', 'DESC'], true) ? $_GET['p'] : 'DESC';\n\t$db->query(\"SELECT 1 ORDER BY id {$o}\");\n}\n")
pair("parent::prepare inside a driver's own prepare()", "sql", pphp,
     "class P extends PDO {\n\tpublic function prepare(string $query, array $options = []) {\n\t\treturn parent::prepare('/* a */ ' . $query, $options);\n\t}\n}\n",
     "class P extends PDO {\n\tpublic function other(string $q) {\n\t\treturn parent::query('SELECT ' . $_GET['q']);\n\t}\n}\n")
got = pphp("class U {\n\tfunction f() {\n\t\t$this->pdo->prepare(\"SELECT 1 FROM t WHERE a = '\" . $_GET['a'] . \"'\");\n\t}\n}\n")
report("a wrapper's caller with request input: still reported", "sql" in got, got)
pair("a name checked by an anchored pattern and reset when it fails", "file", pphp,
     "$id = $_GET['id'];\nif (!is_string($id) || preg_match('/\\\\A[A-Za-z0-9_-]{1,11}\\\\z/', $id) !== 1) {\n\t$id = '0';\n}\nreadfile('/d/' . $id . '.ico');\n",
     "$id = $_GET['id'];\nif (preg_match('/\\\\A[A-Za-z0-9_-]{1,11}\\\\z/', $id) !== 1) {\n\t$other = '0';\n}\nreadfile('/d/' . $id . '.ico');\n")
got = pphp("$id = $_GET['id'];\nif (preg_match('/[a-z]/', $id) !== 1) {\n\t$id = '0';\n}\nreadfile('/d/' . $id . '.ico');\n")
report("an unanchored pattern does not make a path safe", "file" in got, got)
pair("an upload's temporary name", "file", pphp,
     "$f = $_FILES['file'];\necho strlen(file_get_contents($f['tmp_name']));\n",
     "$f = $_FILES['file'];\necho strlen(file_get_contents($f['name']));\n")
pair("print_r that hands its text back", "xss", pphp,
     "function f() {\n\t$s = print_r($_GET['a'], true);\n\treturn strlen($s);\n}\n",
     "function f() {\n\tprint_r($_GET['a']);\n}\n")

# ---- Go keeps its query builder rule: a caller's text in a field is still reported
B = ("package a\ntype q struct {\n\tdb *sql.DB\n\tconditions []string\n}\n"
     "func (b *q) Raw(c string) {\n\tb.conditions = append(b.conditions, c)\n}\n"
     "func (b *q) Run() {\n\ts := fmt.Sprintf(\"SELECT 1 FROM t WHERE %s\", strings.Join(b.conditions, \" AND \"))\n\tb.db.Query(s)\n}\n")
got = {r for r, _ in go.scan_text(B)}
report("Go: a caller's text kept in a field reaches a query: listed in the extra tier", "sql-maybe" in got, got)

# ---- secrets: example files, translations written in code, a database's stock password
PW = "Zq7" + "pL2" + "vX9" + "w"
got = s2.find("Docker/app/example.env", "ADMIN_PASSWORD=" + PW + "\n")
got_real = s2.find("Docker/app/prod.env", "ADMIN_PASSWORD=" + PW + "\n")
report("a password guess in a production env file: found", bool(got_real), got_real)
rows = ["<?php", "return array("] + ["\t'k%d' => 'Lorem ipsum dolor %d'," % (i, i) for i in range(30)] + ["\t'password' => 'HTTP-salasana',", ");"]
got = s2.find("app/i18n/fi/sub.php", "\n".join(rows) + "\n")
report("the label of a password field in a PHP translation file: quiet", not got, got)
got = s2.find("app/Models/x.php", "<?php\n$password = '" + PW + "';\n")
report("a password written in ordinary PHP code: found", bool(got), got)
got = s2.find(".github/workflows/t.yml", "env:\n  POSTGRES_PASSWORD: postgres\n")
report("a database's stock password in a test service: quiet", not got, got)
got = s2.find(".github/workflows/t.yml", "env:\n  POSTGRES_PASSWORD: " + PW + "\n")
report("a random password in a workflow: found", bool(got), got)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
