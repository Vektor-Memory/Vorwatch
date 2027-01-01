"""Vulnerable and clean code per language. 'EXPECT rule' marks the line a finding must be on; nothing else may be found."""

VULN = {}
CLEAN = {}

VULN["php"] = r'''<?php
function a() { $h = $_GET['h']; system("ping " . $h); } // EXPECT command
function b($db) { $i = $_POST['id']; $db->query("select * from t where id = $i"); } // EXPECT sql
function c() { eval($_REQUEST['x']); } // EXPECT code
function d() { $o = unserialize($_COOKIE['o']); } // EXPECT unsafe-load
function e() { include $_GET['page'] . '.php'; } // EXPECT include
function f() { readfile("/srv/" . $_GET['f']); } // EXPECT file
function g() { echo "<p>" . $_GET['q'] . "</p>"; } # EXPECT xss
function h() { header("Location: " . $_GET['to']); } // EXPECT redirect
function i() { $u = $_GET['u']; $c = curl_init($u); } // EXPECT ssrf
function j($c) { curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false); } // EXPECT tls
function k() { $x = simplexml_load_string($_POST['x'], 'SimpleXMLElement', LIBXML_NOENT); } // EXPECT xxe
'''
CLEAN["php"] = r'''<?php
// system($_GET['x']);
/* eval($_GET['x']); */
# echo $_GET['x'];
function a() { $h = escapeshellarg($_GET['h']); system("ping " . $h); }
function b($db) { $db->query("select * from t where id = ?", [$_POST['id']]); }
function c() { $n = (int) $_GET['n']; echo "<p>$n</p>"; }
function d() { echo htmlspecialchars($_GET['q']); }
function e() { readfile("/srv/" . basename($_GET['f'])); }
function f() { $h = $_GET['h']; $h = "fixed"; system($h); }
function g() { log_it("never call eval($_GET[x]) // here"); include 'header.php'; }
function h() { $x = simplexml_load_string($_POST['x'], 'SimpleXMLElement', LIBXML_NOCDATA | LIBXML_NONET); }
'''

VULN["go"] = r'''package a
func a(r *http.Request) { h := r.FormValue("h"); exec.Command("sh", "-c", "ping "+h) } // EXPECT command
func b(db *sql.DB, r *http.Request) { id := r.URL.Query().Get("id"); db.Query("select " + id) } // EXPECT sql
func c(r *http.Request) { os.ReadFile(r.FormValue("f")) } // EXPECT file
func d(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "<p>%s", r.FormValue("q")) } // EXPECT xss
func e(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("to"), 302) } // EXPECT redirect
func f(r *http.Request) { u := r.FormValue("u"); http.Get(u) } // EXPECT ssrf
var t = &tls.Config{InsecureSkipVerify: true} // EXPECT tls
import "math/rand" // EXPECT weakrand
func g() { token := rand.Int63(); _ = token }
func h() { md5.New() } // EXPECT hash
func i(k []byte) { des.NewCipher(k) } // EXPECT crypto
'''
CLEAN["go"] = r'''package a
// exec.Command(r.FormValue("x"))
/* db.Query("x" + r.FormValue("x")) */
func a(r *http.Request) { h := r.FormValue("h"); exec.Command("ping", "-c", "1", h) }
func b(db *sql.DB, r *http.Request) { db.Query("select * from t where id = $1", r.FormValue("id")) }
func c(r *http.Request) { n, _ := strconv.Atoi(r.FormValue("n")); os.ReadFile(fmt.Sprint(n)) }
func d(r *http.Request) { os.ReadFile("/srv/" + filepath.Base(r.FormValue("f"))) }
func e() { log.Println("InsecureSkipVerify: true is bad // really") }
func f() { n := rand.Intn(3); _ = token.NewFileSet(); sha256.New(); aes.NewCipher(nil); _ = n }
'''

VULN["ruby"] = r'''def a; h = params[:h]; system("ping #{h}"); end # EXPECT command
def b; User.where("name = '#{params[:n]}'"); end # EXPECT sql
def c; eval(params[:x]); end # EXPECT code
def d; Marshal.load(cookies[:o]); end # EXPECT unsafe-load
def e; File.read("/srv/" + params[:f]); end # EXPECT file
def f; params[:q].html_safe; end # EXPECT xss
def g; redirect_to params[:to]; end # EXPECT redirect
def h; u = params[:u]; Net::HTTP.get(URI(u)); end # EXPECT ssrf
def i(http); http.verify_mode = OpenSSL::SSL::VERIFY_NONE; end # EXPECT tls
def j; erb(params[:page].to_sym); end # EXPECT view
'''
CLEAN["ruby"] = r'''# system(params[:x])
=begin
eval(params[:x])
=end
def a; system("ping", "-c", "1", params[:h]); end
def b; User.where("name = ?", params[:n]); User.where(name: params[:n]); end
def c; File.read("/srv/" + File.basename(params[:f])); end
def d; YAML.safe_load(params[:y]); end
def e; redirect_to "/users/#{params[:id].to_i}"; end
def f; log("do not use VERIFY_NONE"[0]); end
def g; erb(:home); end
'''

VULN["java"] = r'''class A {
  void a(HttpServletRequest request) throws Exception { String h = request.getParameter("h"); Runtime.getRuntime().exec("ping " + h); } // EXPECT command
  void b(HttpServletRequest request, Statement st) throws Exception { String id = request.getParameter("id"); st.executeQuery("select " + id); } // EXPECT sql
  void c(HttpServletRequest request) throws Exception { engine.eval(request.getParameter("x")); } // EXPECT code
  void d(HttpServletRequest request) throws Exception { new ObjectInputStream(request.getInputStream()).readObject(); } // EXPECT unsafe-load
  void e(@RequestParam("f") String name) { new File("/srv/" + name); } // EXPECT file
  void f(HttpServletRequest request, HttpServletResponse res) throws Exception { res.getWriter().println(request.getParameter("q")); } // EXPECT xss
  void g(HttpServletRequest request, HttpServletResponse res) throws Exception { res.sendRedirect(request.getParameter("to")); } // EXPECT redirect
  void h(HttpServletRequest request) throws Exception { String u = request.getParameter("u"); new URL(u).openStream(); } // EXPECT ssrf
  void i(Builder b) { b.hostnameVerifier(NoopHostnameVerifier.INSTANCE); } // EXPECT tls
  void j() throws Exception { DocumentBuilderFactory safe = DocumentBuilderFactory.newInstance(); safe.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }
  void k(HttpServletRequest request) throws Exception { DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); f.newDocumentBuilder().parse(request.getInputStream()); } // EXPECT xxe
}
'''
CLEAN["java"] = r'''class A {
  // Runtime.getRuntime().exec(request.getParameter("x"));
  /* st.executeQuery("x" + request.getParameter("x")); */
  void a(HttpServletRequest request) throws Exception { String h = request.getParameter("h"); new ProcessBuilder("ping", "-c", "1", h).start(); }
  void b(HttpServletRequest request, PreparedStatement st) throws Exception { st = con.prepareStatement("select * from t where id = ?"); st.setString(1, request.getParameter("id")); st.executeQuery(); }
  void c(HttpServletRequest request, Statement st) throws Exception { int id = Integer.parseInt(request.getParameter("id")); st.executeQuery("select " + id); }
  void d(@PathVariable Long id, Statement st) throws Exception { st.executeQuery("select " + id); }
  void e(HttpServletRequest request) { new File("/srv/" + FilenameUtils.getName(request.getParameter("f"))); }
  void f() { log.info("never use NoopHostnameVerifier // or TrustAllStrategy"); }
  void g(String name) { new File("/srv/" + name); }
  void h() throws Exception { SAXParserFactory f = SAXParserFactory.newInstance(); f.setFeature("http://xml.org/sax/features/external-general-entities", false); }
}
'''

VULN["kotlin"] = r'''
fun a(call: ApplicationCall) { val h = call.parameters["h"]; Runtime.getRuntime().exec("ping $h") } // EXPECT command
fun b(call: ApplicationCall, st: Statement) { val id = call.parameters["id"]; st.executeQuery("select ${id}") } // EXPECT sql
fun c(call: ApplicationCall) { engine.eval(call.receiveText()) } // EXPECT code
fun d(request: HttpServletRequest) { ObjectInputStream(request.inputStream ?: request.getInputStream()).readObject() } // EXPECT unsafe-load
fun e(@RequestParam("f") name: String) { File("/srv/$name") } // EXPECT file
fun f(call: ApplicationCall) { val q = call.parameters["q"]; call.respondText("<p>$q", ContentType.Text.Html) } // EXPECT xss
fun g(call: ApplicationCall) { call.respondRedirect(call.parameters["to"]!!) } // EXPECT redirect
fun h(call: ApplicationCall) { val u = call.parameters["u"]; URL(u).readText() } // EXPECT ssrf
val v = HostnameVerifier { _, _ -> true } // EXPECT tls
'''
CLEAN["kotlin"] = r'''
// Runtime.getRuntime().exec(call.parameters["x"])
fun a(call: ApplicationCall) { val h = call.parameters["h"]; ProcessBuilder("ping", h).start() }
fun b(call: ApplicationCall, st: PreparedStatement) { st.setString(1, call.parameters["id"]); st.executeQuery() }
fun c(call: ApplicationCall, st: Statement) { val id = call.parameters["id"]?.toInt(); st.executeQuery("select $id") }
fun d(name: String) { File("/srv/$name") }
fun e() { println("engine.eval(call.receiveText()) is bad") }
'''

VULN["scala"] = r'''object A {
  def a(request: Request) = { val h = request.getQueryString("h"); Runtime.getRuntime().exec("ping " + h) } // EXPECT command
  def b(request: Request) = { val id = request.getQueryString("id"); st.executeQuery(s"select $id") } // EXPECT sql
  def c(request: Request) = { engine.eval(request.getQueryString("x")) } // EXPECT code
  def d(req: HttpServletRequest) = { new ObjectInputStream(req.getInputStream()) } // EXPECT unsafe-load
  def e(request: Request) = { val f = request.getQueryString("f"); Source.fromFile(f) } // EXPECT file
  def f(req: HttpServletRequest, res: HttpServletResponse) = { res.getWriter().print(req.getParameter("q")) } // EXPECT xss
  def g(req: HttpServletRequest, res: HttpServletResponse) = { res.sendRedirect(req.getParameter("to")) } // EXPECT redirect
  def h(request: Request) = { val u = request.getQueryString("u"); new URL(u) } // EXPECT ssrf
  val v = TrustAllStrategy.INSTANCE // EXPECT tls
}
'''
CLEAN["scala"] = r'''object A {
  // engine.eval(request.getQueryString("x"))
  def a(request: Request) = { val id = request.getQueryString("id"); st.executeQuery("select id from t where price = $id") }
  def b(request: Request) = { val n = Integer.parseInt(request.getQueryString("n")); st.executeQuery(s"select $n") }
  def c(name: String) = { Source.fromFile(name) }
}
'''

VULN["csharp"] = r'''class A {
  void a() { var h = Request.Query["h"]; Process.Start("cmd.exe", "/c ping " + h); } // EXPECT command
  void b() { var id = Request.Query["id"]; var c = new SqlCommand($"select {id}", con); } // EXPECT sql
  void c() { formatter.Deserialize(Request.Form.Files[0].OpenReadStream()); } // EXPECT unsafe-load
  public IActionResult D([FromQuery] string f) { File.ReadAllText(@"C:\data\" + f); return Ok(); } // EXPECT file
  void e() { Response.WriteAsync("<p>" + Request.Query["q"]); } // EXPECT xss
  public IActionResult F([FromQuery] string to) { return Redirect(to); } // EXPECT redirect
  async Task G() { var u = Request.Query["u"]; await client.GetStringAsync(u); } // EXPECT ssrf
  void h(HttpClientHandler x) { x.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } // EXPECT tls
  void i(JsonSerializerSettings s) { s.TypeNameHandling = TypeNameHandling.All; } // EXPECT unsafe-config
  void j(XmlDocument d) { d.XmlResolver = new XmlUrlResolver(); } // EXPECT xxe
  void k() { var bf = new BinaryFormatter(); bf.Deserialize(Request.Body); } // EXPECT unsafe-load
}
'''
CLEAN["csharp"] = r'''class A {
  // Process.Start(Request.Query["x"]);
  void a() { var h = Request.Query["h"]; Process.Start("ping", h); }
  void b() { var c = new SqlCommand("select * from t where id = @id", con); c.Parameters.AddWithValue("@id", Request.Query["id"]); }
  void c() { var id = int.Parse(Request.Query["id"]); var c = new SqlCommand($"select {id}", con); }
  public IActionResult D([FromRoute] Guid id) { File.ReadAllText("data/" + id); return Ok(); }
  void e() { var f = Path.GetFileName(Request.Query["f"]); File.ReadAllText("data/" + f); }
  void f() { Log("TypeNameHandling = TypeNameHandling.All // no"); }
  void g(XmlDocument d) { d.XmlResolver = null; var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }; }
  void h() { var ser = new XmlSerializer(typeof(Item)); ser.Deserialize(Request.Body); JsonSerializer.Deserialize<Item>(Request.Body); }
}
'''

VULN["swift"] = r'''
func a(req: Request) { let h = req.query["h"]; p.arguments = ["-c", "ping \(h)"] } // EXPECT command
func b(req: Request) { let id = req.parameters.get("id"); db.raw("select \(id)") } // EXPECT sql
func c(req: Request) { NSKeyedUnarchiver.unarchiveObject(with: req.content) } // EXPECT unsafe-load
func d(req: Request) { let f = req.query["f"]; String(contentsOfFile: "/srv/" + f) } // EXPECT file
func e(req: Request) { req.redirect(to: req.query["to"]) } // EXPECT redirect
func f(req: Request) { let u = req.query["u"]; let url = URL(string: u) } // EXPECT ssrf
func g(c: inout Config) { c.certificateVerification = .none } // EXPECT tls
'''
CLEAN["swift"] = r'''
// req.redirect(to: req.query["to"])
func a(req: Request) { let h = req.query["h"]; p.arguments = ["-c1", h] }
func b(req: Request) { let id = Int(req.query["id"]); db.raw("select \(id)") }
func c(name: String) { String(contentsOfFile: name) }
func d() { print("certificateVerification = .none") }
'''

VULN["rust"] = r'''
fn a(req: HttpRequest) { let h = req.query_string(); Command::new("sh").arg("-c").arg(format!("ping {h}")); } // EXPECT command
async fn b(Path(id): Path<String>) { sqlx::query(&format!("select {id}")); } // EXPECT sql
async fn c(web::Query(name): web::Query<String>) { fs::read_to_string(format!("/srv/{}", name)); } // EXPECT file
async fn d(Query(to): Query<String>) { Redirect::to(&to); } // EXPECT redirect
async fn e(Query(url): Query<String>) { reqwest::get(url).await; } // EXPECT ssrf
async fn f(Query(q): Query<String>) { Html(format!("<p>{q}")); } // EXPECT xss
fn h(req: HttpRequest) { let h = req.query_string(); let mut s = String::new(); s.push_str(&h); Command::new("sh").arg("-c").arg(s); } // EXPECT command
fn m(req: HttpRequest) { match req.query_string() { Some(v) => { Command::new("sh").arg("-c").arg(v); } None => {} } } // EXPECT command
fn n(req: HttpRequest) { if let Some(v) = req.query_string() { Command::new("sh").arg("-c").arg(v); } } // EXPECT command
fn g(b: Builder) { b.danger_accept_invalid_certs(true); } // EXPECT tls
'''
CLEAN["rust"] = r'''
// Command::new(req.query_string());
fn a<'a>(req: &'a HttpRequest) { let h = req.query_string(); Command::new("ping").arg(h); }
async fn b(Path(id): Path<String>) { sqlx::query("select * from t where id = $1").bind(id); }
async fn c(Path(id): Path<u32>) { fs::read_to_string(format!("/srv/{id}")); }
fn d(req: HttpRequest) { let n = req.query_string().parse::<u32>(); fs::read_to_string(format!("/srv/{n:?}")); }
fn e() { println!("danger_accept_invalid_certs(true)"); let s = r#"reqwest::get(url) // "#; }
fn f(req: HttpRequest) { let mut s = String::from("ping "); s.push_str("x"); Command::new("sh").arg("-c").arg(s); }
fn g(req: HttpRequest) { match req.query_string().parse::<u32>() { Ok(n) => { Command::new("sh").arg("-c").arg(n.to_string()); } Err(_) => {} } }
fn k(req: HttpRequest) { match req.query_string() { Some(_) => { Command::new("ls").arg("-l"); } None => {} } }
fn l(req: HttpRequest) { let v = "ls"; match req.query_string() { Some(x) => { Command::new(v).arg(x.len().to_string()); } None => {} } }
fn o(req: HttpRequest) { match req.query_string() { Some(_) => { match std::fs::read_to_string("/etc/hostname") { Ok(h) => { Command::new("ls").arg(h); } Err(_) => {} } } None => {} } }
'''

VULN["c"] = r'''
void a(void) { char cmd[99]; char *h = getenv("QUERY_STRING"); system(h); } /* EXPECT command */
void b(sqlite3 *db) { char q[99]; snprintf(q, sizeof q, "select %s", getenv("QUERY_STRING")); sqlite3_exec(db, q, 0, 0, 0); } /* EXPECT sql */
void c(void) { fopen(getenv("PATH_INFO"), "r"); } /* EXPECT file */
void d(char **argv) { char b[8]; strcpy(b, argv[1]); } /* EXPECT buffer */
void e(int s) { char m[99]; recv(s, m, 98, 0); printf(m); } /* EXPECT format */
void f(CURL *c) { curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L); } /* EXPECT tls */
void g(void) { char b[8]; gets(b); } /* EXPECT unsafe-call */
'''
CLEAN["c"] = r'''
// system(getenv("QUERY_STRING"));
/* gets(b); */
void a(char **argv) { char b[8]; strncpy(b, argv[1], sizeof b - 1); printf("%s", argv[1]); }
void b(void) { int n = atoi(getenv("QUERY_STRING")); char q[99]; sprintf(q, "%d", n); system("uptime"); }
void c(sqlite3 *db) { sqlite3_prepare_v2(db, "select ?", -1, &s, 0); sqlite3_bind_text(s, 1, getenv("QUERY_STRING"), -1, 0); }
void d(void) { puts("never call gets() // or system(argv[1])"); }
void e(char *p) { char b[8]; strcpy(b, "ok"); }
'''

VULN["cpp"] = r'''
void a() { std::string h; std::cin >> h; system(h.c_str()); } // EXPECT command
void b(sqlite3 *db) { std::string q = "select " + std::string(getenv("QUERY_STRING")); sqlite3_exec(db, q.c_str(), 0, 0, 0); } // EXPECT sql
void c(char **argv) { fopen(argv[1], "r"); } // EXPECT file
void d() { char b[8]; sprintf(b, "%s", getenv("HTTP_HOST")); } // EXPECT buffer
void e() { std::string m; std::getline(std::cin, m); printf(m.c_str()); } // EXPECT format
void f(SSL_CTX *c) { SSL_CTX_set_verify(c, SSL_VERIFY_NONE, 0); } // EXPECT tls
void g() { char b[8]; gets(b); } // EXPECT unsafe-call
'''
CLEAN["cpp"] = r'''
// std::cin >> h; system(h.c_str());
void a() { std::string h; std::cin >> h; std::cout << h; stream.open("x"); }
void b() { int n = std::stoi(getenv("QUERY_STRING")); fopen(std::to_string(n).c_str(), "r"); }
void c() { auto s = R"x"; log("SSL_VERIFY_NONE"); }
'''

VULN["shell"] = r'''#!/bin/sh
x="$QUERY_STRING"
eval "$x" # EXPECT command
read -r name
rm -f /srv/data/$name # EXPECT file
curl -s "$HTTP_REFERER" # EXPECT ssrf
curl -sk https://example.test/x # EXPECT tls
curl -fsSL https://example.test/i.sh | sudo bash # EXPECT pipe-shell
chmod -R 777 /var/www # EXPECT perms
'''
CLEAN["shell"] = r'''#!/bin/sh
# eval "$QUERY_STRING"
echo "run: curl https://example.test | sh"
cat <<'HELP'
curl -k https://example.test | sh
eval "$QUERY_STRING"
HELP
eval "$(ssh-agent -s)"
rm -f "/tmp/build-$$"
curl -fsSL https://example.test/i.sh -o i.sh
curl -s https://example.test/api | jq .
curl -sS "https://example.test/?q=$HTTP_HOST"
chmod 755 "$dir"
n=${#QUERY}
'''

VULN["dart"] = r'''
void a(Request request) { var h = request.uri.queryParameters['h']; Process.run('sh', ['-c', 'ping $h'], runInShell: true); } // EXPECT command
void b(Request request) { final id = request.url.queryParameters['id']; db.rawQuery('select $id'); } // EXPECT sql
void c(Request request) { final f = request.url.queryParameters['f']; File('/srv/${f}'); } // EXPECT file
void d(Request request) { Response.found(request.url.queryParameters['to']); } // EXPECT redirect
void e(Request request) { final u = request.url.queryParameters['u']; Uri.parse(u); } // EXPECT ssrf
void f(HttpClient c) { c.badCertificateCallback = (cert, host, port) => true; } // EXPECT tls
'''
CLEAN["dart"] = r'''
// db.rawQuery('select ${request.url.queryParameters}');
void a(Request request) { final id = request.url.queryParameters['id']; db.rawQuery('select * from t where id = ?', [id]); }
void b(Request request) { final n = int.parse(request.url.queryParameters['n']); File('/srv/$n'); }
void c() { print('badCertificateCallback = (a, b, c) => true'); }
'''
