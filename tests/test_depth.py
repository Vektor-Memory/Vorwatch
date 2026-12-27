"""python test_depth.py [BIN] [-v] - follower depth cases for Ruby, PHP, Go, JavaScript and TypeScript.

Written from CWE descriptions and framework documentation habits. A case is (name, {file: source}, expected), where
expected is a set of "file:category" or "category" (any file); an empty set means nothing may be reported.
Only findings of the default tier count: input traced to the call."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")

RB_C = "class ThingsController < ApplicationController\n"


def rb(body):
    return {"app/controllers/things_controller.rb": RB_C + body + "\nend\n"}


RUBY = [
    ("strong params helper", rb("""  def index
    Thing.where("name LIKE '%#{filter_params[:q]}%'")
  end

  private

  def filter_params
    params.permit(:q)
  end"""), {"sql"}),
    ("reader method without parens", rb("""  def show
    send_file path
  end

  private

  def path
    Rails.root.join('files', params[:name])
  end"""), {"file"}),
    ("before_action instance variable", rb("""  before_action :load_term

  def index
    @rows = Thing.order("#{@term} ASC")
  end

  def load_term
    @term = params[:sort]
  end"""), {"sql"}),
    ("service object in another file", dict(rb("""  def create
    Archiver.new(params[:dir]).call
  end"""), **{"app/services/archiver.rb": """class Archiver
  def initialize(dir)
    @dir = dir
  end

  def call
    system("tar czf out.tgz #{@dir}")
  end
end
"""}), {"command"}),
    ("class method in model", dict(rb("""  def index
    @things = Thing.search(params[:q])
  end"""), **{"app/models/thing.rb": """class Thing < ApplicationRecord
  def self.search(term)
    where("title = '#{term}'")
  end
end
"""}), {"app/models/thing.rb:sql"}),
    ("lib helper module", dict(rb("""  def preview
    Fetcher.get_body(params[:url])
  end"""), **{"lib/fetcher.rb": """module Fetcher
  def self.get_body(address)
    Net::HTTP.get(URI.parse(address))
  end
end
"""}), {"ssrf"}),
    ("helper that sanitises", dict(rb("""  def index
    Thing.order(SortColumn.clean(params[:sort]))
  end"""), **{"app/lib/sort_column.rb": """class SortColumn
  ALLOWED = %w[name created_at].freeze
  def self.clean(value)
    ALLOWED.include?(value) ? value : 'name'
  end
end
"""}), set()),
    ("fixed value through helper", dict(rb("""  def index
    Report.run("daily")
    @q = params[:q]
  end"""), **{"app/lib/report.rb": """class Report
  def self.run(kind)
    system("report --kind #{kind}")
  end
end
"""}), set()),
    ("include guard exits", rb("""  def index
    col = params[:sort]
    return head(:bad_request) unless %w[name age].include?(col)
    Thing.order("#{col} desc")
  end"""), set()),
    ("include guard block", rb("""  def show
    fmt = params[:fmt]
    if FORMATS.include?(fmt)
      system("convert in.png out.#{fmt}")
    end
  end"""), set()),
    ("guard does not cover after block", rb("""  def show
    fmt = params[:fmt]
    if FORMATS.include?(fmt)
      logger.info("known")
    end
    system("convert in.png out.#{fmt}")
  end"""), {"command"}),
    ("anchored regex guard", rb("""  def show
    host = params[:host]
    raise ArgumentError unless host.match?(/\\A[a-z0-9.-]+\\z/)
    `ping -c1 #{host}`
  end"""), set()),
    ("unanchored regex is no guard", rb("""  def show
    host = params[:host]
    raise ArgumentError unless host =~ /[a-z]+/
    `ping -c1 #{host}`
  end"""), {"command"}),
    ("constant table lookup", rb("""  SORTS = { 'new' => 'created_at desc' }.freeze
  def index
    Thing.order(SORTS.fetch(params[:sort], 'id'))
  end"""), set()),
    ("scrubbed characters", rb("""  def show
    name = params[:name].gsub(/[^a-zA-Z0-9_]/, '')
    File.read("docs/#{name}")
  end"""), set()),
    ("basename helper", rb("""  def show
    send_file safe_path(params[:f])
  end

  def safe_path(n)
    File.join('uploads', File.basename(n))
  end"""), set()),
    ("helper keeps danger", rb("""  def show
    send_file full_path(params[:f])
  end

  def full_path(n)
    File.join('uploads', n)
  end"""), {"file"}),
    ("shellescape method", rb("""  def show
    system("grep #{params[:q].shellescape} log")
  end"""), set()),
    ("multiline heredoc sql", rb("""  def index
    sql = <<~SQL
      SELECT * FROM things WHERE owner = '#{params[:owner]}'
    SQL
    ActiveRecord::Base.connection.select_all(sql)
  end"""), {"sql"}),
    ("sanitize_sql_array", rb("""  def index
    sql = ActiveRecord::Base.sanitize_sql_array(['SELECT * FROM t WHERE a = ?', params[:a]])
    ActiveRecord::Base.connection.execute(sql)
  end"""), set()),
    ("Arel.sql", rb("""  def index
    Thing.order(Arel.sql(params[:order]))
  end"""), {"sql"}),
    ("find_by interpolation", rb("""  def index
    token = request.headers['X-Token']
    User.find_by("token = '#{token}'")
  end"""), {"sql"}),
    ("find_by hash", rb("""  def index
    User.find_by(token: params[:token])
  end"""), set()),
    ("yaml load of upload", rb("""  def create
    data = params[:file].read
    YAML.load(data)
  end"""), {"unsafe-load"}),
    ("constantize", rb("""  def create
    klass = params[:type].classify.constantize
  end"""), {"code"}),
    ("redirect return_to", rb("""  def create
    back = params[:return_to] || root_path
    redirect_to back
  end"""), {"redirect"}),
    ("redirect checked local", rb("""  def create
    back = params[:return_to]
    back = root_path unless back.to_s.start_with?('/') && !back.to_s.start_with?('//')
    redirect_to root_path
  end"""), set()),
    ("render html_safe", rb("""  def show
    greeting = "<h1>#{params[:name]}</h1>"
    render html: greeting.html_safe
  end"""), {"xss"}),
    ("escaped then html_safe", rb("""  def show
    greeting = "<h1>#{ERB::Util.html_escape(params[:name])}</h1>"
    render html: greeting.html_safe
  end"""), set()),
    ("sinatra block", {"app.rb": """require 'sinatra'
get '/dl' do
  file = params['file']
  File.read(File.join('public', file))
end
"""}, {"file"}),
    ("job fed by controller", dict(rb("""  def create
    ExportJob.perform_later(params[:table])
  end"""), **{"app/jobs/export_job.rb": """class ExportJob < ApplicationJob
  def perform(table)
    ActiveRecord::Base.connection.execute("SELECT * FROM #{table}")
  end
end
"""}), {"sql"}),
    ("object variable then method", dict(rb("""  def create
    runner = Runner.new
    runner.ping(params[:host])
  end"""), **{"app/lib/runner.rb": """class Runner
  def ping(host)
    system("ping #{host}")
  end
end
"""}), {"command"}),
    ("keyword arguments", rb("""  def index
    find(owner: params[:owner])
  end

  def find(owner:, limit: 10)
    Thing.where("owner = '#{owner}' limit #{limit}")
  end"""), {"sql"}),
    ("integer conversion in helper", rb("""  def index
    Thing.where("id = #{number(params[:id])}")
  end

  def number(v)
    Integer(v)
  end"""), set()),
]


def php(body, **more):
    out = {"public/index.php": "<?php\n" + body + "\n"}
    out.update({k.replace("__", "/") + ".php": "<?php\n" + v + "\n" for k, v in more.items()})
    return out


PHP = [
    ("function in another file", php("require 'lib.php';\nfind_user($_GET['name']);", lib="""function find_user($n) {
    global $db;
    return $db->query("SELECT * FROM users WHERE name = '$n'");
}"""), {"sql"}),
    ("static method in class", php("Shell::ping($_POST['host']);", src__Shell="""class Shell {
    public static function ping($host) {
        return shell_exec('ping -c1 ' . $host);
    }
}"""), {"command"}),
    ("repository object", php("$repo = new UserRepo($pdo);\n$repo->byEmail($_GET['email']);", src__UserRepo="""class UserRepo {
    public function __construct($pdo) { $this->pdo = $pdo; }
    public function byEmail($email) {
        return $this->pdo->query("select * from users where email = '" . $email . "'");
    }
}"""), {"sql"}),
    ("constructor keeps value", php("$v = new View($_GET['tpl']);\n$v->show();", src__View="""class View {
    private $tpl;
    public function __construct($tpl) {
        $this->tpl = $tpl;
    }
    public function show() {
        include $this->tpl . '.php';
    }
}"""), {"include"}),
    ("laravel private helper", php("""class C {
    public function index(Request $request) {
        return DB::select($this->buildQuery($request));
    }
    private function buildQuery(Request $request) {
        $q = $request->input('q');
        return "select * from t where a = '{$q}'";
    }
}"""), {"sql"}),
    ("sanitising helper", php("require 'h.php';\necho clean($_GET['x']);", h="""function clean($v) {
    return htmlspecialchars(trim($v), ENT_QUOTES, 'UTF-8');
}"""), set()),
    ("passthrough helper", php("require 'h.php';\necho clean($_GET['x']);", h="""function clean($v) {
    return trim($v);
}"""), {"xss"}),
    ("in_array guard", php("""$t = $_GET['table'];
if (!in_array($t, ['a', 'b'], true)) {
    die('no');
}
$db->query("select * from $t");"""), set()),
    ("in_array block", php("""$p = $_GET['page'];
if (in_array($p, ['home', 'about'])) {
    include $p . '.php';
}"""), set()),
    ("guard only logs", php("""$p = $_GET['page'];
if (!in_array($p, ['home', 'about'])) {
    error_log('odd page');
}
include $p . '.php';"""), {"include"}),
    ("anchored preg_match", php("""$h = $_GET['h'];
if (!preg_match('/^[a-z0-9.]+$/', $h)) {
    exit;
}
system("host $h");"""), set()),
    ("preg_replace scrub", php("""$h = preg_replace('/[^a-z0-9]/i', '', $_GET['h']);
system("host " . $h);"""), set()),
    ("filter_var int", php("""$id = filter_var($_GET['id'], FILTER_VALIDATE_INT);
$db->query("select * from t where id = $id");"""), set()),
    ("whitelist map", php("""$cols = ['n' => 'name', 'd' => 'date'];
$col = $cols[$_GET['s']] ?? 'name';
$db->query("select * from t order by $col");"""), set()),
    ("match expression", php("""$dir = match ($_GET['d']) { 'up' => 'asc', default => 'desc' };
$db->query("select * from t order by id $dir");"""), set()),
    ("prepared", php("""$s = $db->prepare('select * from t where a = ?');
$s->execute([$_GET['a']]);"""), set()),
    ("heredoc sql", php("""$a = $_POST['a'];
$sql = <<<SQL
SELECT * FROM t WHERE a = '$a'
SQL;
$mysqli->query($sql);"""), {"sql"}),
    ("unserialize cookie", php("$o = unserialize(base64_decode($_COOKIE['cart']));"), {"unsafe-load"}),
    ("symfony response", php("""class C {
    public function hi(Request $request): Response {
        $name = $request->query->get('name');
        return new Response('<h1>' . $name . '</h1>');
    }
}"""), {"xss"}),
    ("laravel redirect", php("""class C {
    public function go(Request $request) {
        return redirect($request->input('next'));
    }
}"""), {"redirect"}),
    ("guzzle fetch", php("""$client = new \\GuzzleHttp\\Client();
$res = $client->request('GET', $_GET['url']);"""), {"ssrf"}),
    ("realpath check", php("""$f = realpath('/srv/files/' . $_GET['f']);
if ($f === false || strpos($f, '/srv/files/') !== 0) {
    exit;
}
readfile($f);"""), set()),
    ("upload name", php("""$name = $_FILES['up']['name'];
move_uploaded_file($_FILES['up']['tmp_name'], 'uploads/' . $name);"""), {"file"}),
    ("escapeshellarg in helper", php("require 'h.php';\nrun($_GET['f']);", h="""function run($f) {
    exec('wc -l ' . escapeshellarg($f));
}"""), set()),
    ("compact to array", php("""$data = ['cmd' => $_GET['c']];
system($data['cmd']);"""), {"command"}),
]

GO_HEAD = 'package main\n\nimport (\n    "net/http"\n    "database/sql"\n    "os"\n    "os/exec"\n    "fmt"\n%s)\n\n'


def go(body, imports="", **more):
    out = {"main.go": GO_HEAD % imports + body + "\n"}
    out.update({k.replace("__", "/") + ".go": v + "\n" for k, v in more.items()})
    return out


H = "func h(w http.ResponseWriter, r *http.Request) {\n"

GO = [
    ("same package other file", go(H + '    find(r.FormValue("n"))\n}', db='package main\n\nfunc find(n string) {\n    db.Query("select * from u where n = \'" + n + "\'")\n}'), {"sql"}),
    ("other package", go(H + '    store.Find(r.FormValue("n"))\n}', '    "example.com/app/store"\n',
                         store__store='package store\n\nfunc Find(n string) {\n    db.Query(fmt.Sprintf("select * from u where n = %s", n))\n}'), {"sql"}),
    ("method on struct", go('type S struct{ db *sql.DB }\n\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\n    s.lookup(r.URL.Query().Get("id"))\n}\n\nfunc (s *S) lookup(id string) {\n    s.db.QueryRow("select * from t where id = " + id)\n}'), {"sql"}),
    ("decoded json body", go('type Req struct{ Host string }\n\n' + H + '    var in Req\n    json.NewDecoder(r.Body).Decode(&in)\n    exec.Command("sh", "-c", "ping "+in.Host).Run()\n}', '    "encoding/json"\n'), {"command"}),
    ("gin bind", {"main.go": 'package main\n\nimport "github.com/gin-gonic/gin"\n\nfunc h(c *gin.Context) {\n    var q Query\n    if err := c.ShouldBindJSON(&q); err != nil {\n        return\n    }\n    os.ReadFile(q.Path)\n}\n'}, {"file"}),
    ("atoi through helper", go(H + '    id := num(r.FormValue("id"))\n    db.Query(fmt.Sprintf("select %d", id))\n}\n\nfunc num(s string) int {\n    n, _ := strconv.Atoi(s)\n    return n\n}', '    "strconv"\n'), set()),
    ("allow map guard", go(H + '    col := r.FormValue("sort")\n    if !allowed[col] {\n        http.Error(w, "no", 400)\n        return\n    }\n    db.Query("select * from t order by " + col)\n}'), set()),
    ("comma ok guard", go(H + '    name := r.FormValue("n")\n    if _, ok := cmds[name]; !ok {\n        return\n    }\n    exec.Command("sh", "-c", name).Run()\n}'), set()),
    ("regexp guard", go('var hostRe = regexp.MustCompile(`^[a-z0-9.]+$`)\n\n' + H + '    host := r.FormValue("h")\n    if !hostRe.MatchString(host) {\n        return\n    }\n    exec.Command("sh", "-c", "ping "+host).Run()\n}', '    "regexp"\n'), set()),
    ("guard only logs", go(H + '    host := r.FormValue("h")\n    if !allowed[host] {\n        log.Println("odd")\n    }\n    exec.Command("sh", "-c", "ping "+host).Run()\n}'), {"command"}),
    ("clean is not enough", go(H + '    p := filepath.Clean(r.FormValue("p"))\n    os.Open("/srv/" + p)\n}', '    "path/filepath"\n'), {"file"}),
    ("prefix check", go(H + '    p := filepath.Join("/srv", r.FormValue("p"))\n    if !strings.HasPrefix(p, "/srv/") {\n        return\n    }\n    os.Open(p)\n}', '    "strings"\n    "path/filepath"\n'), set()),
    ("placeholders", go(H + '    db.Query("select * from t where a = $1", r.FormValue("a"))\n}'), set()),
    ("builder loop", go(H + '    q := "select * from t where 1=1"\n    for k, v := range r.URL.Query() {\n        q += " and " + k + " = \'" + v[0] + "\'"\n    }\n    db.Query(q)\n}'), {"sql"}),
    ("strings builder", go(H + '    var b strings.Builder\n    b.WriteString("select * from t where a = ")\n    b.WriteString(r.FormValue("a"))\n    db.Query(b.String())\n}', '    "strings"\n'), {"sql"}),
    ("redirect helper other file", go(H + '    bounce(w, r, r.FormValue("to"))\n}', web='package main\n\nimport "net/http"\n\nfunc bounce(w http.ResponseWriter, r *http.Request, to string) {\n    http.Redirect(w, r, to, 302)\n}'), {"redirect"}),
    ("fixed through helper", go(H + '    run("status")\n    _ = r.FormValue("x")\n}\n\nfunc run(c string) {\n    exec.Command("sh", "-c", "svc "+c).Run()\n}'), set()),
    ("html write", go(H + '    name := r.URL.Query().Get("name")\n    page := "<h1>" + name + "</h1>"\n    w.Write([]byte(page))\n}'), {"xss"}),
    ("url fetch", go(H + '    u := r.Header.Get("X-Callback")\n    req, _ := http.NewRequest("GET", u, nil)\n    http.DefaultClient.Do(req)\n}'), {"ssrf"}),
    ("echo handler", {"main.go": 'package main\n\nimport "github.com/labstack/echo/v4"\n\nfunc h(e echo.Context) error {\n    f := e.QueryParam("f")\n    return e.File("static/" + f)\n}\n'}, {"file"}),
]

EX = "const express = require('express')\nconst app = express()\n"


def js(body, **more):
    out = {"server.js": EX + body + "\n"}
    out.update({k.replace("__", "/"): v + "\n" for k, v in more.items()})
    return out


JS = [
    ("required helper", js("const { find } = require('./db')\napp.get('/u', (req, res) => { find(req.query.n).then(r => res.json(r)) })",
                           **{"db.js": "exports.find = function (n) {\n  return pool.query(\"select * from u where n = '\" + n + \"'\")\n}"}), {"sql"}),
    ("module exports object", js("const git = require('./lib/git')\napp.post('/c', (req, res) => { git.clone(req.body.url); res.end() })",
                                 **{"lib__git.js": "const { exec } = require('child_process')\nfunction clone (u) { exec(`git clone ${u}`) }\nmodule.exports = { clone }"}), {"command"}),
    ("es import", {"src/routes.ts": "import express from 'express'\nimport { readReport } from './files'\nconst r = express.Router()\nr.get('/r', (req, res) => res.send(readReport(req.query.name as string)))\n",
                   "src/files.ts": "import fs from 'fs'\nexport function readReport (name: string): string {\n  return fs.readFileSync('/data/' + name, 'utf8')\n}\n"}, {"file"}),
    ("default export class", {"src/c.ts": "import Users from './users'\nimport express from 'express'\nconst app = express()\napp.get('/x', async (req, res) => {\n  const users = new Users()\n  res.json(await users.byName(req.query.q))\n})\n",
                              "src/users.ts": "export default class Users {\n  byName (q: any) {\n    return db.query(`select * from users where name = '${q}'`)\n  }\n}\n"}, {"sql"}),
    ("sanitising import", js("const esc = require('./esc')\napp.get('/h', (req, res) => res.send('<b>' + esc(req.query.n) + '</b>'))",
                             **{"esc.js": "const he = require('he')\nmodule.exports = function esc (s) { return he.encode(String(s)) }"}), set()),
    ("fixed argument import", js("const run = require('./run')\napp.get('/h', (req, res) => { run('uptime'); res.send('ok') })",
                                 **{"run.js": "const cp = require('child_process')\nmodule.exports = (c) => cp.execSync(c)"}), set()),
    ("allow list guard", js("app.get('/s', (req, res) => {\n  const col = req.query.col\n  if (!['a', 'b'].includes(col)) return res.status(400).end()\n  db.query(`select * from t order by ${col}`)\n})"), set()),
    ("regex guard", js("const { exec } = require('child_process')\napp.get('/p', (req, res) => {\n  const h = req.query.h\n  if (!/^[a-z0-9.]+$/.test(h)) { throw new Error('bad') }\n  exec('ping ' + h)\n})"), set()),
    ("unanchored guard", js("const { exec } = require('child_process')\napp.get('/p', (req, res) => {\n  const h = req.query.h\n  if (!/[a-z]+/.test(h)) return\n  exec('ping ' + h)\n})"), {"command"}),
    ("table lookup", js("const SORT = { n: 'name' }\napp.get('/s', (req, res) => db.query(`select * from t order by ${SORT[req.query.s] || 'id'}`))"), set()),
    ("replace scrub", js("const fs = require('fs')\napp.get('/f', (req, res) => {\n  const n = req.query.n.replace(/[^a-z0-9]/gi, '')\n  fs.readFile('d/' + n, () => {})\n})"), set()),
    ("middleware sets value", js("app.use((req, res, next) => { res.locals.who = req.query.who; next() })\napp.get('/w', (req, res) => res.send('<p>' + res.locals.who + '</p>'))"), {"xss"}),
    ("router controller file", {"routes.js": "const router = require('express').Router()\nconst ctrl = require('./controllers/item')\nrouter.get('/i/:id', ctrl.show)\n",
                                "controllers/item.js": "exports.show = async (req, res) => {\n  const rows = await db.query('select * from i where id = ' + req.params.id)\n  res.json(rows)\n}\n"}, {"sql"}),
]

# second batch: other idioms for the same weaknesses
RUBY += [
    ("concern mixed in", dict(rb("""  include Searchable
  def index
    run_search(params[:term])
  end"""), **{"app/controllers/concerns/searchable.rb": """module Searchable
  def run_search(term)
    Thing.where("name = '#{term}'")
  end
end
"""}), {"sql"}),
    ("inherited helper", dict(rb("""  def show
    stream_file(params[:path])
  end"""), **{"app/controllers/application_controller.rb": """class ApplicationController < ActionController::Base
  def stream_file(p)
    send_file p
  end
end
"""}), {"file"}),
    ("memoised reader", rb("""  def show
    system("convert #{source} out.png")
  end

  private

  def source
    @source ||= params[:source]
  end"""), {"command"}),
    ("query object chain", dict(rb("""  def index
    ThingQuery.new(params).results
  end"""), **{"app/queries/thing_query.rb": """class ThingQuery
  def initialize(params)
    @params = params
  end

  def results
    Thing.order("#{sort_column} asc")
  end

  private

  def sort_column
    @params[:sort] || 'id'
  end
end
"""}), {"sql"}),
    ("attr_reader on service", dict(rb("""  def create
    Pinger.new(host: params[:host]).call
  end"""), **{"app/services/pinger.rb": """class Pinger
  attr_reader :host

  def initialize(host:)
    @host = host
  end

  def call
    `ping -c1 #{host}`
  end
end
"""}), {"command"}),
    ("case allow list", rb("""  def index
    order = case params[:sort]
            when 'name' then 'name'
            else 'id'
            end
    Thing.order("#{order}")
  end"""), set()),
    ("presence in", rb("""  def index
    dir = params[:dir].presence_in(%w[asc desc]) || 'asc'
    Thing.order("id #{dir}")
  end"""), set()),
    ("hash fetch local", rb("""  def index
    columns = { 'a' => 'name' }
    Thing.order("#{columns[params[:c]] || 'id'}")
  end"""), set()),
    ("to_i in chain", rb("""  def index
    page = params.fetch(:page, 1).to_i
    Thing.where("id > #{page * 10}")
  end"""), set()),
    ("safe command array", rb("""  def show
    args = ['ping', '-c1', params[:host]]
    system(*args)
  end"""), set()),
    ("open uri of param", rb("""  def show
    URI.parse(params[:feed]).open.read
  end"""), {"ssrf"}),
    ("host allow list", rb("""  def show
    uri = URI.parse(params[:feed])
    return head(403) unless ALLOWED_HOSTS.include?(uri.host)
    Net::HTTP.get(uri)
  end"""), set()),
    ("validated by method", rb("""  def show
    name = params[:name]
    return head(400) unless valid_name?(name)
    File.read("docs/#{name}")
  end

  def valid_name?(n)
    n.match?(/\\A\\w+\\z/)
  end"""), set()),
    ("Marshal from cookie", rb("""  def show
    blob = Base64.decode64(cookies[:prefs])
    Marshal.load(blob)
  end"""), {"unsafe-load"}),
    ("expand_path then prefix", rb("""  def show
    full = File.expand_path(params[:f], BASE)
    raise 'no' unless full.start_with?(BASE + '/')
    send_file full
  end"""), set()),
]
PHP += [
    ("trait method", php("class C {\n    use Queries;\n    public function a() { $this->findBy($_GET['n']); }\n}", src__Queries="""trait Queries {
    public function findBy($n) {
        mysqli_query($this->db, "select * from t where n = '$n'");
    }
}"""), {"sql"}),     # round 14: the call on the same line as the method's "{" is now read, so the trait is followed
    ("namespaced class", php("use App\\Util\\Runner;\n(new Runner())->go($_GET['c']);\n$r = new Runner();\n$r->go($_GET['c']);", src__Runner="""namespace App\\Util;
class Runner {
    public function go(string $c): void {
        passthru($c);
    }
}"""), {"command"}),
    ("getter of request", php("""class C {
    private function name() {
        return $_POST['name'] ?? '';
    }
    public function show() {
        echo '<p>' . $this->name() . '</p>';
    }
}"""), {"xss"}),
    ("property array", php("""class Form {
    private $data;
    public function __construct() { $this->data = $_POST; }
    public function save($db) {
        $db->exec("insert into t values ('{$this->data['a']}')");
    }
}"""), {"sql"}),
    ("validator method", php("""function valid($s) { return preg_match('/^[a-z]+$/', $s); }
$p = $_GET['p'];
if (!valid($p)) { exit; }
include "pages/$p.php";"""), set()),
    ("ternary allow list", php("""$o = $_GET['o'];
$o = in_array($o, ['asc', 'desc']) ? $o : 'asc';
$db->query("select * from t order by id $o");"""), set()),
    ("switch allow list", php("""switch ($_GET['t']) {
    case 'a': $table = 'alpha'; break;
    default: $table = 'beta';
}
$db->query("select * from $table");"""), set()),
    ("sprintf integer", php("""$q = sprintf("select * from t where id = %d", $_GET['id']);
$db->query($q);"""), set()),
    ("sprintf string", php("""$q = sprintf("select * from t where n = '%s'", $_GET['n']);
$db->query($q);"""), {"sql"}),
    ("laravel validated int", php("""class C {
    public function show(Request $request) {
        $id = $request->integer('id');
        return DB::select("select * from t where id = $id");
    }
}"""), set()),
]
GO += [
    ("generic query helper", go(H + '    rows := search(r, "users")\n    _ = rows\n}\n\nfunc search(r *http.Request, table string) *sql.Rows {\n    term := r.URL.Query().Get("q")\n    rows, _ := db.Query("select * from " + table + " where n like \'%" + term + "%\'")\n    return rows\n}'), {"sql"}),
    ("returned from helper", go(H + '    os.ReadFile(target(r))\n}\n\nfunc target(r *http.Request) string {\n    return "/data/" + r.URL.Query().Get("f")\n}'), {"file"}),
    ("constructor and method", go(H + '    repo := NewRepo(db)\n    repo.ByName(r.FormValue("n"))\n}', repo='package main\n\ntype Repo struct{ db *sql.DB }\n\nfunc NewRepo(db *sql.DB) *Repo { return &Repo{db} }\n\nfunc (p *Repo) ByName(n string) {\n    p.db.Query("select * from u where n = \'" + n + "\'")\n}'), {"sql"}),
    ("switch allow list", go(H + '    col := "id"\n    switch r.FormValue("s") {\n    case "n":\n        col = "name"\n    }\n    db.Query("select * from t order by " + col)\n}'), set()),
    ("map value", go(H + '    col := columns[r.FormValue("s")]\n    db.Query("select * from t order by " + col)\n}'), set()),
    ("uuid parse", go(H + '    id, err := uuid.Parse(r.FormValue("id"))\n    if err != nil {\n        return\n    }\n    db.Query("select * from t where id = \'" + id.String() + "\'")\n}'), set()),
    ("goroutine closure", go(H + '    cmd := r.FormValue("c")\n    go func() {\n        exec.Command("bash", "-c", cmd).Run()\n    }()\n}'), {"command"}),
]
JS += [
    ("class service in other file", {"src/app.js": "const express = require('express')\nconst Store = require('./store')\nconst app = express()\nconst store = new Store()\napp.get('/q', (req, res) => { store.search(req.query.t); res.end() })\n",
                                     "src/store.js": "class Store {\n  search (t) {\n    this.db.query('select * from s where t = ' + t)\n  }\n}\nmodule.exports = Store\n"}, {"sql"}),
    ("namespace import", {"a.ts": "import express from 'express'\nimport * as shell from './shell'\nconst app = express()\napp.post('/r', (req, res) => { shell.run(req.body.cmd); res.end() })\n",
                          "shell.ts": "import { execSync } from 'child_process'\nexport const run = (c: string) => execSync('sh -c ' + c)\n"}, {"command"}),
    ("two hops", js("const a = require('./a')\napp.get('/z', (req, res) => { a.first(req.query.u); res.end() })",
                    **{"a.js": "const b = require('./b')\nexports.first = (u) => b.second(u)", "b.js": "exports.second = (u) => fetch(u)"}), {"ssrf"}),
]

SETS = {"ruby": RUBY, "php": PHP, "go": GO, "javascript": JS}
FOLLOW = {".rb": "rbflow", ".php": "phpflow", ".go": "goflow"}
JSCAT = {"injection": "command", "cmdi": "command", "sqli": "sql", "nosql": "sql", "pathtraver": "file", "codeinj": "code", "deserialization": "unsafe-load"}


def load(bin_dir, name):
    loader = importlib.machinery.SourceFileLoader("d" + name, os.path.join(bin_dir, "vorwatch-" + name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def run_case(mods, files):
    """set of "file:category" reported in the default tier"""
    out = set()
    with tempfile.TemporaryDirectory() as root:
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        flows = {}
        for rel, text in sorted(files.items()):
            path = os.path.join(root, rel)
            ext = os.path.splitext(rel)[1]
            if ext in FOLLOW:
                mod = mods[FOLLOW[ext]]
                flow = flows.get(ext) or flows.setdefault(ext, mod.Flow(mod.Project(root)))
                for rule, where, _ in flow.scan_file(path, text):
                    if not rule.endswith("-maybe"):
                        out.add(os.path.relpath(where, root).replace("\\", "/") + ":" + rule)
            else:
                mod = mods["jsflow"]
                if hasattr(mod, "check_project"):
                    found = [(r, d, w) for r, d, _, w in mod.check_project(path, text)]
                else:                                   # an older follower: one file at a time
                    found = [(r, d, path) for r, d, _ in mod.check_file(path, text)]
                for rule, detail, where in found:
                    if not detail.endswith("?"):
                        out.add(os.path.relpath(where, root).replace("\\", "/") + ":" + JSCAT.get(rule, rule))
    return out


def judge(expected, got):
    if not expected:
        return not got
    return all(any(g == e or g.split(":")[1] == e for g in got) for e in expected) and len({g.split(":")[1] for g in got} - {e.split(":")[-1] for e in expected}) == 0


def score(bin_dir, verbose=False):
    mods = {n: load(bin_dir, n) for n in ("rbflow", "phpflow", "goflow", "jsflow")}
    result = {}
    for lang, cases in SETS.items():
        failed = []
        for name, files, expected in cases:
            got = run_case(mods, files)
            if not judge(expected, got):
                failed.append((name, sorted(expected), sorted(got)))
        result[lang] = (len(cases) - len(failed), len(cases), failed)
    return result


class Depth(unittest.TestCase):
    def test_cases(self):
        for lang, (good, total, failed) in score(BIN).items():
            with self.subTest(lang=lang):
                self.assertEqual(failed, [], "%s: %d of %d" % (lang, good, total))


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        for lang, (good, total, failed) in score(sys.argv[1]).items():
            print(lang, "%d/%d" % (good, total))
            if "-v" in sys.argv:
                for x in failed:
                    print("   ", x)
    else:
        unittest.main()
