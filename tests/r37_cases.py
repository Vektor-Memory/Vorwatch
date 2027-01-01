"""Synthetic cases for tests/test_r37_g10.py (Ruby, Go, C#). HELD was written before any engine change of round 37 and frozen;
DEV is what the changes were made from. (lang, name, rule, flawed, safe)."""


def rb(body, extra=""):
    return "class C < ApplicationController\n  def show\n" + body + "\n  end\n" + extra + "end\n"


def go(body, extra="", imports=""):
    return ("package main\nimport (\n\"net/http\"\n\"os\"\n\"os/exec\"\n\"fmt\"\n\"strings\"\n\"path/filepath\"\n" + imports + ")\n"
            "func h(w http.ResponseWriter, r *http.Request) {\n" + body + "\n}\n" + extra)


def cs(body, extra="", attr="[HttpGet]", params="string q"):
    return ("using Microsoft.AspNetCore.Mvc;\nusing System.IO;\nusing System.Diagnostics;\nusing System.Data.SqlClient;\n"
            "public class C : ControllerBase {\n  private AppDb db;\n  " + attr + "\n  public IActionResult Get(" + params + ") {\n"
            + body + "\n    return Ok();\n  }\n" + extra + "}\n")


DEV = [
 # ---- Ruby
 ("rb", "helper sql", "sql", rb("    User.where(clause(params[:n]))", "  private\n  def clause(v)\n    \"name = '#{v}'\"\n  end\n"),
  rb("    User.where(clause, params[:n])", "  private\n  def clause\n    'name = ?'\n  end\n")),
 ("rb", "attr reader via private method", "command", rb("    system(\"ping #{host}\")", "  private\n  def host\n    params[:host]\n  end\n"),
  rb("    system(\"ping\", host)", "  private\n  def host\n    params[:host]\n  end\n")),
 ("rb", "strong params order", "sql", rb("    User.order(search_params[:sort])", "  private\n  def search_params\n    params.require(:q).permit(:sort)\n  end\n"),
  rb("    User.order(created_at: :desc).where(search_params)", "  private\n  def search_params\n    params.require(:q).permit(:sort)\n  end\n")),
 ("rb", "array join cmd", "command", rb("    parts = ['ls']\n    parts << params[:d]\n    system(parts.join(' '))"),
  rb("    parts = ['ls']\n    parts << params[:d]\n    system(*parts)")),
 ("rb", "instance var before_action", "file", "class C < ApplicationController\n  before_action :load_name\n  def show\n    File.read(\"/srv/#{@name}\")\n  end\n  private\n  def load_name\n    @name = params[:name]\n  end\nend\n",
  "class C < ApplicationController\n  before_action :load_name\n  def show\n    File.read(\"/srv/#{@name}\")\n  end\n  private\n  def load_name\n    @name = File.basename(params[:name])\n  end\nend\n"),
 ("rb", "open3", "command", rb("    out, = Open3.capture2(\"git log #{params[:ref]}\")"), rb("    out, = Open3.capture2('git', 'log', params[:ref])")),
 ("rb", "html_safe concat", "xss", rb("    @t = ('<b>' + params[:t] + '</b>').html_safe"), rb("    @t = ('<b>' + ERB::Util.html_escape(params[:t]) + '</b>').html_safe")),
 ("rb", "each over params", "command", rb("    params[:hosts].split(',').each do |h|\n      `ping -c1 #{h}`\n    end"),
  rb("    params[:hosts].split(',').each do |h|\n      system('ping', '-c1', h)\n    end")),
 ("rb", "net http uri", "ssrf", rb("    uri = URI.parse(params[:url])\n    Net::HTTP.get_response(uri)"),
  rb("    uri = URI.parse(params[:url])\n    return head(400) unless %w[a.example b.example].include?(uri.host)\n    Net::HTTP.get_response(uri)")),
 ("rb", "service object", "sql", rb("    Finder.new(params[:q]).call", "") + "class Finder\n  def initialize(q)\n    @q = q\n  end\n  def call\n    User.where(\"name like '%#{@q}%'\")\n  end\nend\n",
  rb("    Finder.new(params[:q]).call", "") + "class Finder\n  def initialize(q)\n    @q = q\n  end\n  def call\n    User.where('name like ?', \"%#{@q}%\")\n  end\nend\n"),
 # ---- Go
 ("go", "struct decode sql", "sql", go("var in struct{ Name string }\njson.NewDecoder(r.Body).Decode(&in)\ndb.Query(\"select * from u where n='\" + in.Name + \"'\")", imports="\"encoding/json\"\n"),
  go("var in struct{ Name string }\njson.NewDecoder(r.Body).Decode(&in)\ndb.Query(\"select * from u where n=?\", in.Name)", imports="\"encoding/json\"\n")),
 ("go", "builder sql", "sql", go("var b strings.Builder\nb.WriteString(\"select * from t order by \")\nb.WriteString(r.FormValue(\"s\"))\ndb.Query(b.String())"),
  go("var b strings.Builder\nb.WriteString(\"select * from t order by \")\nb.WriteString(\"name\")\ndb.Query(b.String(), r.FormValue(\"s\"))")),
 ("go", "method on struct", "file", "package main\nimport (\n\"net/http\"\n\"os\"\n\"path/filepath\"\n)\ntype S struct{ root string }\nfunc (s *S) read(n string) {\nos.ReadFile(s.root + \"/\" + n)\n}\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\ns.read(r.URL.Query().Get(\"f\"))\n}\n",
  "package main\nimport (\n\"net/http\"\n\"os\"\n\"path/filepath\"\n)\ntype S struct{ root string }\nfunc (s *S) read(n string) {\nos.ReadFile(s.root + \"/\" + filepath.Base(n))\n}\nfunc (s *S) h(w http.ResponseWriter, r *http.Request) {\ns.read(r.URL.Query().Get(\"f\"))\n}\n"),
 ("go", "goroutine closure", "command", go("name := r.FormValue(\"n\")\ngo func() {\nexec.Command(\"sh\", \"-c\", \"echo \"+name).Run()\n}()"),
  go("name := r.FormValue(\"n\")\ngo func() {\nexec.Command(\"echo\", name).Run()\n}()")),
 ("go", "range query values", "command", go("for _, h := range r.URL.Query()[\"host\"] {\nexec.Command(\"sh\", \"-c\", \"ping \"+h).Run()\n}"),
  go("for _, h := range r.URL.Query()[\"host\"] {\nexec.Command(\"ping\", \"--\", h).Run()\n}")),
 ("go", "readall ssrf", "ssrf", go("b, _ := io.ReadAll(r.Body)\nhttp.Get(string(b))", imports="\"io\"\n"),
  go("b, _ := io.ReadAll(r.Body)\nif string(b) != \"https://a.example/\" {\nreturn\n}\nhttp.Get(string(b))", imports="\"io\"\n")),
 ("go", "clean not enough", "file", go("p := filepath.Clean(r.FormValue(\"p\"))\nos.Open(filepath.Join(\"/srv\", p))"),
  go("p := filepath.Clean(\"/\" + r.FormValue(\"p\"))\nos.Open(filepath.Join(\"/srv\", p))")),
 ("go", "template HTML", "xss", go("v := template.HTML(\"<i>\" + r.FormValue(\"v\") + \"</i>\")\ntpl.Execute(w, v)", imports="\"html/template\"\n"),
  go("v := r.FormValue(\"v\")\ntpl.Execute(w, v)", imports="\"html/template\"\n")),
 ("go", "map store", "sql", go("m := map[string]string{}\nm[\"id\"] = r.FormValue(\"id\")\ndb.Exec(fmt.Sprintf(\"delete from t where id=%s\", m[\"id\"]))"),
  go("m := map[string]string{}\nm[\"id\"] = r.FormValue(\"id\")\ndb.Exec(\"delete from t where id=?\", m[\"id\"])")),
 ("go", "multi return helper", "redirect", go("to, err := target(r)\nif err != nil {\nreturn\n}\nhttp.Redirect(w, r, to, 302)", "func target(r *http.Request) (string, error) {\nreturn r.FormValue(\"to\"), nil\n}\n"),
  go("to, err := target(r)\nif err != nil {\nreturn\n}\nhttp.Redirect(w, r, to, 302)", "func target(r *http.Request) (string, error) {\nreturn \"/home\", nil\n}\n")),
 # ---- C#
 ("cs", "from query sql", "sql", cs("    var cmd = new SqlCommand(\"select * from u where n='\" + q + \"'\");"),
  cs("    var cmd = new SqlCommand(\"select * from u where n=@n\");\n    cmd.Parameters.AddWithValue(\"@n\", q);")),
 ("cs", "ef raw", "sql", cs("    var x = db.Users.FromSqlRaw($\"select * from u where n='{q}'\").ToList();"),
  cs("    var x = db.Users.FromSqlInterpolated($\"select * from u where n={q}\").ToList();")),
 ("cs", "dto body", "command", cs("    Process.Start(\"cmd.exe\", \"/c ping \" + m.Host);", "  public class M { public string Host { get; set; } }\n", "[HttpPost]", "[FromBody] M m"),
  cs("    Process.Start(\"ping\", \"localhost\");", "  public class M { public string Host { get; set; } }\n", "[HttpPost]", "[FromBody] M m")),
 ("cs", "psi", "command", cs("    var psi = new ProcessStartInfo { FileName = \"/bin/sh\", Arguments = $\"-c \\\"ls {q}\\\"\" };\n    Process.Start(psi);"),
  cs("    var psi = new ProcessStartInfo { FileName = \"ls\" };\n    psi.ArgumentList.Add(q);\n    Process.Start(psi);")),
 ("cs", "expression helper", "file", cs("    var t = System.IO.File.ReadAllText(PathFor(q));", "  private string PathFor(string n) => Path.Combine(\"/srv\", n);\n"),
  cs("    var t = System.IO.File.ReadAllText(PathFor(q));", "  private string PathFor(string n) => Path.Combine(\"/srv\", Path.GetFileName(n));\n")),
 ("cs", "stringbuilder", "sql", cs("    var sb = new StringBuilder(\"select * from t order by \");\n    sb.Append(q);\n    var c = new SqlCommand(sb.ToString());"),
  cs("    var sb = new StringBuilder(\"select * from t order by \");\n    sb.Append(\"name\");\n    var c = new SqlCommand(sb.ToString());")),
 ("cs", "linq select", "command", cs("    foreach (var h in q.Split(',').Select(x => x.Trim())) {\n      Process.Start(\"sh\", \"-c \" + h);\n    }"),
  cs("    foreach (var h in q.Split(',').Select(x => int.Parse(x))) {\n      Process.Start(\"sh\", \"-c \" + h);\n    }")),
 ("cs", "content html", "xss", cs("    return Content(\"<h1>\" + q + \"</h1>\", \"text/html\");"),
  cs("    return Content(\"<h1>\" + System.Net.WebUtility.HtmlEncode(q) + \"</h1>\", \"text/html\");")),
 ("cs", "redirect", "redirect", cs("    return Redirect(q);"), cs("    if (!Url.IsLocalUrl(q)) q = \"/\";\n    return Redirect(q);")),
 ("cs", "minimal api", "file", "var app = WebApplication.Create();\napp.MapGet(\"/f\", (string name) => System.IO.File.ReadAllText(\"/srv/\" + name));\napp.Run();\n",
  "var app = WebApplication.Create();\napp.MapGet(\"/f\", (int id) => System.IO.File.ReadAllText(\"/srv/\" + id));\napp.Run();\n"),
]

HELD = [
 ("rb", "sinatra route", "command", "require 'sinatra'\nget '/d' do\n  who = params['who']\n  `whois #{who}`\nend\n",
  "require 'sinatra'\nrequire 'shellwords'\nget '/d' do\n  who = params['who']\n  `whois #{Shellwords.escape(who)}`\nend\n"),
 ("rb", "hash option sql", "sql", rb("    opts = { col: params[:col] }\n    User.order(\"#{opts[:col]} asc\")"),
  rb("    opts = { col: params[:col] }\n    col = %w[name age].include?(opts[:col]) ? opts[:col] : 'name'\n    User.order(\"#{col} asc\")")),
 ("rb", "class method", "file", rb("    Store.fetch(params[:key])") + "class Store\n  def self.fetch(k)\n    File.open(File.join('/data', k)).read\n  end\nend\n",
  rb("    Store.fetch(params[:key])") + "class Store\n  def self.fetch(k)\n    File.open(File.join('/data', File.basename(k))).read\n  end\nend\n"),
 ("rb", "request header redirect", "redirect", rb("    back = request.headers['X-Back'] || '/'\n    redirect_to back"),
  rb("    back = request.headers['X-Back'] == 'home' ? '/home' : '/'\n    redirect_to back")),
 ("rb", "cookies marshal", "unsafe-load", rb("    Marshal.load(Base64.decode64(cookies[:s]))"), rb("    JSON.parse(Base64.decode64(cookies[:s]))")),
 ("rb", "map then sql", "sql", rb("    ids = params[:ids].split(',').map { |i| i.strip }\n    User.where(\"id in (#{ids.join(',')})\")"),
  rb("    ids = params[:ids].split(',').map { |i| i.to_i }\n    User.where(\"id in (#{ids.join(',')})\")")),
 ("go", "gin bind", "sql", "package main\nimport \"github.com/gin-gonic/gin\"\ntype Q struct{ Name string }\nfunc h(c *gin.Context) {\nvar q Q\nif err := c.ShouldBindJSON(&q); err != nil {\nreturn\n}\ndb.Raw(\"select * from u where n='\" + q.Name + \"'\")\n}\n",
  "package main\nimport \"github.com/gin-gonic/gin\"\ntype Q struct{ Name string }\nfunc h(c *gin.Context) {\nvar q Q\nif err := c.ShouldBindJSON(&q); err != nil {\nreturn\n}\ndb.Raw(\"select * from u where n=?\", q.Name)\n}\n"),
 ("go", "func literal route", "file", "package main\nimport (\n\"net/http\"\n\"os\"\n)\nfunc main() {\nhttp.HandleFunc(\"/x\", func(w http.ResponseWriter, req *http.Request) {\nos.Remove(\"/tmp/\" + req.FormValue(\"f\"))\n})\n}\n",
  "package main\nimport (\n\"net/http\"\n\"os\"\n\"strconv\"\n)\nfunc main() {\nhttp.HandleFunc(\"/x\", func(w http.ResponseWriter, req *http.Request) {\nn, _ := strconv.Atoi(req.FormValue(\"f\"))\nos.Remove(\"/tmp/\" + strconv.Itoa(n))\n})\n}\n"),
 ("go", "switch assign", "command", go("var cmd string\nswitch r.FormValue(\"a\") {\ncase \"x\":\ncmd = \"ls \" + r.FormValue(\"d\")\ndefault:\ncmd = \"ls\"\n}\nexec.Command(\"bash\", \"-c\", cmd).Run()"),
  go("var cmd string\nswitch r.FormValue(\"a\") {\ncase \"x\":\ncmd = \"ls -l\"\ndefault:\ncmd = \"ls\"\n}\nexec.Command(\"bash\", \"-c\", cmd).Run()")),
 ("go", "header page", "xss", go("ua := r.Header.Get(\"User-Agent\")\nw.Write([]byte(\"<p>\" + ua + \"</p>\"))"),
  go("ua := r.Header.Get(\"User-Agent\")\nw.Header().Set(\"Content-Type\", \"text/plain\")\nw.Write([]byte(ua))")),
 ("go", "newrequest ssrf", "ssrf", go("u := \"http://\" + r.FormValue(\"host\") + \"/s\"\nreq, _ := http.NewRequest(\"GET\", u, nil)\nhttp.DefaultClient.Do(req)"),
  go("u := \"http://api.example/s?h=\" + url.QueryEscape(r.FormValue(\"host\"))\nreq, _ := http.NewRequest(\"GET\", u, nil)\nhttp.DefaultClient.Do(req)", imports="\"net/url\"\n")),
 ("cs", "from route file", "file", cs("    System.IO.File.Delete(\"/srv/\" + name);", "", "[HttpDelete(\"{name}\")]", "[FromRoute] string name"),
  cs("    System.IO.File.Delete(\"/srv/\" + id);", "", "[HttpDelete(\"{id}\")]", "[FromRoute] int id")),
 ("cs", "injected repo", "sql", cs("    new Repo().Find(q);") + "public class Repo {\n  public void Find(string n) {\n    var c = new SqlCommand(string.Format(\"select * from u where n='{0}'\", n));\n  }\n}\n",
  cs("    new Repo().Find(q);") + "public class Repo {\n  public void Find(string n) {\n    var c = new SqlCommand(\"select * from u where n=@n\");\n    c.Parameters.AddWithValue(\"@n\", n);\n  }\n}\n"),
 ("cs", "request query switch", "command", cs("    var a = Request.Query[\"a\"].ToString();\n    var c = a switch { \"x\" => \"ls\", _ => \"cat \" + a };\n    Process.Start(\"bash\", \"-c \" + c);"),
  cs("    var a = Request.Query[\"a\"].ToString();\n    var c = a switch { \"x\" => \"ls\", _ => \"pwd\" };\n    Process.Start(\"bash\", \"-c \" + c);")),
 ("cs", "httpclient ssrf", "ssrf", cs("    var s = new HttpClient().GetStringAsync(q).Result;"), cs("    var s = new HttpClient().GetStringAsync(\"https://a.example/?x=\" + Uri.EscapeDataString(q)).Result;")),
 ("cs", "binaryformatter", "unsafe-load", cs("    var o = new BinaryFormatter().Deserialize(Request.Body);"), cs("    var o = JsonSerializer.Deserialize<string>(Request.Body);")),
 ("cs", "coalesce redirect", "redirect", cs("    Response.Redirect(Request.Query[\"u\"].FirstOrDefault() ?? \"/\");"), cs("    Response.Redirect(q == \"a\" ? \"/a\" : \"/\");")),
]


def gofmt(code):
    """indent by brace depth, as gofmt would: the Go reader takes block ends from the indent"""
    out, depth = [], 0
    for line in code.split("\n"):
        s = line.strip()
        out.append("\t" * max(0, depth - (s[:1] in ("}", ")"))) + s if s else "")
        depth += s.count("{") + s.count("(") - s.count("}") - s.count(")")
    return "\n".join(out)


DEV = [(c[0], c[1], c[2], gofmt(c[3]), gofmt(c[4])) if c[0] == "go" else c for c in DEV]
HELD = [(c[0], c[1], c[2], gofmt(c[3]), gofmt(c[4])) if c[0] == "go" else c for c in HELD]

# added after HELD was scored, for the guards that came with the new C# address sink and with top-level programs
EXTRA = [
 ("cs", "host compared", "ssrf", cs("    var u = new Uri(q);\n    var s = new HttpClient().GetStringAsync(u).Result;"),
  cs("    var u = new Uri(q);\n    if (u.Host != \"a.example\") return BadRequest();\n    var s = new HttpClient().GetStringAsync(u).Result;")),
 ("cs", "fixed host written", "ssrf", cs("    var s = new HttpClient().GetStringAsync(q + \"/x\").Result;"),
  cs("    var s = new HttpClient().GetStringAsync($\"https://a.example/{q}\").Result;")),
 ("cs", "program with a record below", "command", "var app = WebApplication.Create();\napp.MapPost(\"/p\", (string host) => Process.Start(\"sh\", \"-c ping \" + host));\napp.Run();\nrecord Todo(int Id);\n",
  "var app = WebApplication.Create();\napp.MapPost(\"/p\", (string host) => Process.Start(\"ping\", \"localhost\"));\napp.Run();\nrecord Todo(int Id);\n"),
]
