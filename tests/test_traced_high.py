"""A visitor who picks a file path, or the address the server fetches, is HIGH in Go, PHP, Ruby and Java, as in Python and
JavaScript. Each hole stands beside the same code made safe. What was not traced to a request keeps its lower rating."""
import json
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:600])


def scan(cases):
    """{name: [(severity, tier, rule)]} of every case, scanned together, each in a folder of its own"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        for i, (name, files) in enumerate(cases):
            for rel, text in files.items():
                path = os.path.join(root, "c%03d" % i, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH", "--extra-tier"],
                       capture_output=True, timeout=600, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = json.load(f)["findings"]
    got = {name: [] for name, _ in cases}
    for e in found:
        folder = e["path"].split("/")[0]
        if folder[1:].isdigit():
            got[cases[int(folder[1:])][0]].append((e["sev"], e["tier"], e["what"].rpartition("[")[2].rstrip("]")))
    return got


def go(body, more="", imports=()):
    names = ("fmt", "net/http", "net/url", "os", "path/filepath", "strings", "crypto/sha256", "encoding/hex") + tuple(imports)
    return {"a.go": "package a\nimport (\n%s)\n%s\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tx := r.URL.Query().Get(\"x\")\n%s\n}\n"
            % ("".join('\t"%s"\n' % n for n in names), more, "\n".join("\t" + s for s in body.split("\n")))}


def php(body, more=""):
    return {"a.php": "<?php\n%s\n%s\n" % (more, body)}


def rb(body):
    return {"app/controllers/a_controller.rb": "class AController < ApplicationController\n  def show\n%s\n  end\nend\n"
            % "\n".join("    " + s for s in body.split("\n"))}


def java(body, more=""):
    return {"A.java": "import java.io.*;\nimport java.net.*;\nimport javax.servlet.http.*;\npublic class A extends HttpServlet {\n%s\n"
                      "  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                      "    String x = request.getParameter(\"x\");\n%s\n  }\n}\n" % (more, "\n".join("    " + s for s in body.split("\n")))}


ABS = """func joinAbs(base string, sub ...string) string {
	elems := make([]string, 1, len(sub)+1)
	elems[0] = base
	for _, s := range sub {
		elems = append(elems, filepath.Clean("/"+s))
	}
	return filepath.Join(elems...)
}
"""
NO_BASE = ABS.replace("	elems := make([]string, 1, len(sub)+1)\n	elems[0] = base\n", "	elems := []string{}\n")
DEEP = """func one(p string) {
	two(p)
	return
}
func two(p string) {
	three(p)
	return
}
func three(p string) {
	os.Open(local(p))
	return
}
func local(p string) string { return joinAbs(root, p) }
"""
WITHIN = """func within(root, p string) bool {
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+"/")
}
"""
RESOLVE = """function resolve($path) {
  $out = array();
  foreach (explode('/', $path) as $part) {
    if ('..' == $part) {
      array_pop($out);
    } else {
      $out[] = $part;
    }
  }
  return %simplode('/', $out);
}
"""
# (name, rule, the hole, the same made safe)
PAIRS = (
    ("go path, base name", "go-file", go('os.ReadFile("/srv/" + x)'), go('os.ReadFile("/srv/" + filepath.Base(x))')),
    ("go path, joined behind the folder", "go-file", go('os.Open(filepath.Join(root, x))'), go('os.Open(filepath.Join(root, filepath.Clean("/"+x)))')),
    ("go path, cleaned but not joined", "go-file", go('os.Open(filepath.Clean("/" + x))'), go('os.Open(filepath.Join("/srv", filepath.Clean("/"+x)))')),
    ("go path, cleaned first in a variable", "go-file", go('p := filepath.Clean(x)\nos.Open(filepath.Join(root, p))'),
     go('p := filepath.Clean("/" + x)\nos.Open(filepath.Join(root, p))')),
    ("go path, the cleaned name is set again", "go-file", go('p := filepath.Clean("/" + x)\np = x\nos.Open(filepath.Join(root, p))'),
     go('p := filepath.Clean("/" + x)\nos.Open(root + filepath.Clean("/"+x))')),
    ("go path, a visitor picks the folder", "go-file", go('os.Open(filepath.Join(x, filepath.Clean("/"+x)))'), go('os.Open(filepath.Join(root, "a", filepath.Clean("/"+x)))')),
    ("go path, a helper that joins a list", "go-file", go("os.Open(joinAbs(root, x))", NO_BASE), go("os.Open(joinAbs(root, x))", ABS)),
    ("go path, a helper on one line", "go-file", go("os.Open(at(x))", "func at(p string) string { return filepath.Join(root, p) }"),
     go("os.Open(at(x))", 'func at(p string) string { return filepath.Join(root, filepath.Clean("/"+p)) }')),
    ("go path, a helper that joins, far down", "go-file", go("one(x)", NO_BASE + DEEP), go("one(x)", ABS + DEEP)),
    ("go path, a helper that asks if it is inside", "go-file", go("p := filepath.Join(root, x)\nif within(root, p) {\n\tw.WriteHeader(200)\n}\nos.Open(p)", WITHIN),
     go("p := filepath.Join(root, x)\nif !within(root, p) {\n\treturn\n}\nos.Open(p)", WITHIN)),
    ("go path, a digest", "go-file", go('os.Create("/tmp/" + x)'), go('s := sha256.Sum256([]byte(x))\nos.Create("/tmp/" + hex.EncodeToString(s[:]))')),
    ("go path, a test helper", "go-file", go('os.Open("/srv/" + x)'), go('os.Open("/srv/" + x)', imports=("testing",))),
    ("go address", "go-ssrf", go("http.Get(x)"), go('http.Get("https://api.example.com/" + url.PathEscape(x))')),
    ("go address, the host can still grow", "go-ssrf", go('http.Get("https://api.example.com" + x)'), go('http.Get("https://api.example.com/" + x)')),
    ("go address, base from the program", "go-ssrf", go('http.Get(x + "/v1/items")'), go('http.Get(base + "/v1/items/" + x)')),
    ("go address, a written format", "go-ssrf", go('http.Get(fmt.Sprintf(where, x, "a"))', 'const where = "%s/v1/%s"'), go('http.Get(fmt.Sprintf(where, base, x))', 'const where = "%s/v1/%s"')),
    ("go address, the host is set", "go-ssrf", go("u, _ := url.Parse(x)\nu.Scheme = \"https\"\nhttp.Get(u.String())"), go("u, _ := url.Parse(x)\nu.Host = known\nhttp.Get(u.String())")),
    ("go address, the host is set from the request", "go-ssrf", go("u, _ := url.Parse(base)\nu.Host = x\nhttp.Get(u.String())"),
     go("u, _ := url.Parse(x)\nu.Scheme, u.Host = s.Scheme, s.Host\nhttp.Get(u.String())")),
    ("go address, only the scheme is set", "go-ssrf", go("u, _ := url.Parse(x)\nu.Scheme = \"https\"\nhttp.Get(u.String())"), go("u, _ := url.Parse(base)\nu.Path = x\nhttp.Get(base + \"/a/\" + u.Path)")),
    ("php path, base name", "php-file", php('readfile("/srv/" . $_GET["f"]);'), php('readfile("/srv/" . basename($_GET["f"]));')),
    ("php path, slashes taken out", "php-file", php('readfile("/srv/" . str_replace("../", "", $_GET["f"]));'), php('readfile("/srv/" . str_replace("/", "", $_GET["f"]));')),
    ("php path, dots resolved", "php-file", php('readfile(resolve($_GET["f"]));', RESOLVE % "'/' . "), php('readfile("/srv/" . resolve($_GET["f"]));', RESOLVE % "")),
    ("php address", "php-ssrf", php('$c = curl_init($_GET["u"]);'), php('$c = curl_init("https://api.example.com/" . $_GET["u"]);')),
    ("php address, the host can still grow", "php-ssrf", php('$c = curl_init("https://api.example.com" . $_GET["u"]);'), php('$u = $_GET["u"];\n$c = curl_init("https://api.example.com/$u");')),
    ("php address, a path behind a folder", "php-ssrf", php('file_get_contents($_GET["u"]);'), php('file_get_contents($root . "/" . $_GET["u"]);')),
    ("php address, one of two", "php-ssrf", php('$u = $_GET["u"];\n$c = curl_init($a ? "https://api.example.com/" . $u : $u);'), php('$u = $_GET["u"];\n$c = curl_init(BASE . "/v1/" . $u);')),
    ("ruby path, base name", "ruby-file", rb("send_file params[:f]"), rb("send_file File.basename(params[:f])")),
    ("ruby path, a digest", "ruby-file", rb('File.read("/tmp/#{params[:f]}")'), rb('File.read("/tmp/#{Digest::SHA1.hexdigest(params[:f])}")')),
    ("ruby path, a stored record", "ruby-file", rb("doc = params[:f]\nsend_file doc"), rb("doc = Document.find_by(id: params[:f])\nsend_file doc.path")),
    ("ruby address", "ruby-ssrf", rb("Net::HTTP.get(URI.parse(params[:u]))"), rb('Net::HTTP.get(URI.parse("https://api.example.com/#{params[:u]}"))')),
    ("ruby address, the host can still grow", "ruby-ssrf", rb('HTTParty.get("https://api.example.com#{params[:u]}")'), rb('HTTParty.get("#{base}/v1/#{params[:u]}")')),
    ("java path", "java-pathtraver", java('new FileInputStream("/srv/" + x);'), java('new FileInputStream("/srv/" + Integer.parseInt(x));')),
    ("java address", "java-ssrf", java("new URL(x).openStream();"), java('new URL("https://api.example.com/" + x).openStream();')),
    ("java address, the host can still grow", "java-ssrf", java('URL u = new URL("https://api.example.com" + x);\nu.openConnection();'),
     java('URL u = new URL("https://api.example.com/v1?q=" + x);\nu.openConnection();')),
    ("java address, through a helper", "java-ssrf", java("fetch(x);", "  void fetch(String to) throws IOException {\n    new URL(to).openConnection();\n  }"),
     java('fetch("https://api.example.com/" + x);', "  void fetch(String to) throws IOException {\n    new URL(to).openConnection();\n  }")),
    ("java address, a client", "java-ssrf", java("client.execute(new HttpGet(x));"), java('client.execute(new HttpGet(BASE + "/v1/" + x));')),
    ("java address, the host is asked about", "java-ssrf", java("URL u = new URL(x);\nif (u.getHost().isEmpty()) {\n  return;\n}\nu.openStream();"),
     java('URL u = new URL(x);\nif (!"api.example.com".equals(u.getHost())) {\n  return;\n}\nu.openStream();')),
    ("java address, checked against a list", "java-ssrf", java("restTemplate.getForObject(x, String.class);"),
     java("if (!ALLOWED.contains(x)) {\n  return;\n}\nrestTemplate.getForObject(x, String.class);", '  static final java.util.Set<String> ALLOWED = java.util.Set.of("https://a.example.com/");')),
)
got = scan([(n + end, files) for n, _, bad, good in PAIRS for end, files in ((": the hole", bad), (": made safe", good))])
for name, rule, _, _ in PAIRS:
    hole, safe = got[name + ": the hole"], got[name + ": made safe"]
    report(name + " is HIGH", ("HIGH", "default", rule) in hole, hole)
    # Java's line rule for an address not traced to a request stays at MEDIUM beside the traced one
    report(name + ", made safe, is quiet", not any(f[2] == rule and f[1] == "default" and (rule != "java-ssrf" or f[0] == "HIGH") for f in safe), safe)

# ---- not traced to a request: rated as before
WEAK = (
    ("go", {"a.go": 'package a\nimport "os"\nfunc read(p string) {\n\tos.ReadFile(p)\n}\n'}),
    ("php", php("function get($u) {\n  return curl_init($u);\n}")),
    ("ruby", {"lib/a.rb": "def read(f)\n  File.read(f)\nend\n"}),
    ("java", {"A.java": "import java.net.*;\npublic class A {\n  void get(String to) throws Exception {\n    new URL(to).openStream();\n  }\n}\n"}),
)
for name, found in scan(WEAK).items():
    report(name + ": a value nobody was seen sending is not HIGH", not any(f[0] == "HIGH" for f in found), found)

# ---- calls inside calls stay quick
deep = "x"
for _ in range(60):
    deep = 'filepath.Join(root, fmt.Sprintf("%s/a", ' + deep + "))"
start = time.time()
scan([("deep", go("os.Open(" + deep + ")")), ("long", go("\n".join('p%d := filepath.Join(root, filepath.Clean("/"+x))' % i for i in range(3000))))])
report("nested and repeated joins are read in time", time.time() - start < 60, time.time() - start)

print("\n%d failed" % len(failed))
sys.exit(1 if failed else 0)
