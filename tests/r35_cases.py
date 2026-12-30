"""Synthetic cases for tests/test_r35_ba.py: (language, rule word, vulnerable code, safe twin).
Written for this round from how the libraries work, in shapes the older recall tests do not use.
HELD is written first and was not looked at while the engines were changed; DEV is what the changes were made from."""

FL = ("from flask import Flask, request, redirect, url_for, render_template_string\n"
      "import os, subprocess, sqlite3, pickle, base64, json, yaml, requests, urllib.request, pathlib, shlex\n"
      "from dataclasses import dataclass\n"
      "app = Flask(__name__)\ndb = sqlite3.connect('a.db')\n")

JHEAD = ("import org.springframework.web.bind.annotation.*;\nimport org.springframework.jdbc.core.JdbcTemplate;\n"
         "import javax.servlet.http.*;\nimport java.util.*;\nimport java.util.stream.*;\nimport java.nio.file.*;\nimport java.io.*;\n"
         "import java.net.*;\nimport javax.xml.parsers.*;\n")


def spring(params, body, extra=""):
    return (JHEAD + "@RestController\npublic class C {\n  private JdbcTemplate jdbc;\n" + extra +
            "  @GetMapping(\"/a\")\n  public String h(" + params + ") throws Exception {\n" + body + "\n  }\n}\n")


def servlet(body, extra=""):
    return (JHEAD + "public class S extends HttpServlet {\n" + extra +
            "  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n" + body + "\n  }\n}\n")


def route(body, extra=""):
    return FL + extra + "@app.route('/a', methods=['GET', 'POST'])\ndef a():\n" + body + "\n    return 'ok'\n"


HELD = {
    # ---------------- Python ----------------
    "py tuple unpack into eval": ("py", "injection",
        route("    a, b = request.args['a'], 'x'\n    eval(a)"),
        route("    a, b = 'x', request.args['a']\n    eval(a)")),
    "py format keyword sql": ("py", "sql",
        route("    q = 'select * from t where c = {c}'.format(c=request.args['c'])\n    db.execute(q)"),
        route("    db.execute('select * from t where c = ?', (request.args['c'],))")),
    "py yaml full loader": ("py", "deserial",
        route("    yaml.load(request.data, Loader=yaml.Loader)"),
        route("    yaml.safe_load(request.data)")),
    "py helper builds command": ("py", "injection",
        route("    os.system(cmd_for(request.args['h']))", "def cmd_for(host):\n    return 'ping -c1 ' + host\n"),
        route("    os.system(cmd_for(request.args['h']))", "def cmd_for(host):\n    return 'ping -c1 ' + shlex.quote(host)\n")),
    "py pathlib read_text": ("py", "path",
        route("    return (pathlib.Path('/srv/files') / request.args['f']).read_text()"),
        route("    return (pathlib.Path('/srv/files') / os.path.basename(request.args['f'])).read_text()")),
    "py class method fetches": ("py", "ssrf",
        route("    Fetcher().get(request.form.get('u'))", "class Fetcher:\n    def get(self, url):\n        return requests.get(url, timeout=5)\n"),
        route("    Fetcher().get(request.form.get('u'))", "class Fetcher:\n    def get(self, url):\n        return requests.get('https://api.example.com/x', params={'u': url}, timeout=5)\n")),
    "py dict copy of args": ("py", "injection",
        route("    p = dict(request.args)\n    os.popen('ls ' + p['d'])"),
        route("    p = dict(request.args)\n    os.popen('ls ' + shlex.quote(p['d']))")),
    "py redirect or default": ("py", "redirect",
        "from flask import Flask, request, redirect, url_for\napp = Flask(__name__)\n@app.route('/login')\ndef login():\n    return redirect(request.args.get('next') or '/')\n",
        "from flask import Flask, request, redirect, url_for\napp = Flask(__name__)\n@app.route('/login')\ndef login():\n    return redirect(url_for('index'))\n"),
    # ---------------- Java ----------------
    "java path variable jdbc": ("java", "sql",
        spring("@PathVariable String id", "    return jdbc.queryForList(\"select * from t where id = \" + id).toString();"),
        spring("@PathVariable String id", "    return jdbc.queryForList(\"select * from t where id = ?\", id).toString();")),
    "java optional orElse exec": ("java", "command",
        servlet("    String c = Optional.ofNullable(req.getParameter(\"c\")).orElse(\"ls\");\n    Runtime.getRuntime().exec(c);"),
        servlet("    String c = Optional.ofNullable(req.getParameter(\"c\")).map(x -> \"ls\").orElse(\"ls\");\n    Runtime.getRuntime().exec(c);")),
    "java record accessor sql": ("java", "sql",
        spring("@RequestParam String n", "    Q q = new Q(n);\n    return jdbc.queryForList(\"select * from t where n = '\" + q.name() + \"'\").toString();",
               "  record Q(String name) {}\n"),
        spring("@RequestParam String n", "    Q q = new Q(\"fixed\");\n    return jdbc.queryForList(\"select * from t where n = '\" + q.name() + \"'\").toString();",
               "  record Q(String name) {}\n")),
    "java url openStream": ("java", "ssrf",
        servlet("    InputStream in = new URL(req.getParameter(\"u\")).openStream();\n    in.transferTo(resp.getOutputStream());"),
        servlet("    InputStream in = new URL(\"https://api.example.com/data\").openStream();\n    in.transferTo(resp.getOutputStream());")),
    "java object input from body": ("java", "deserial",
        servlet("    ObjectInputStream o = new ObjectInputStream(req.getInputStream());\n    Object x = o.readObject();"),
        servlet("    DataInputStream o = new DataInputStream(req.getInputStream());\n    String x = o.readUTF();")),
    "java document builder body": ("java", "xxe",
        servlet("    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n    f.newDocumentBuilder().parse(req.getInputStream());"),
        servlet("    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n    f.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    f.newDocumentBuilder().parse(req.getInputStream());")),
    "java concat method sql": ("java", "sql",
        servlet("    String q = \"select * from t where n = \".concat(req.getParameter(\"n\"));\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(q);",
                "  java.sql.Connection conn() { return null; }\n"),
        servlet("    String q = \"select * from t where n = \".concat(String.valueOf(Integer.parseInt(req.getParameter(\"n\"))));\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(q);",
                "  java.sql.Connection conn() { return null; }\n")),
    "java writer println page": ("java", "xss",
        servlet("    resp.setContentType(\"text/html\");\n    resp.getWriter().println(\"<p>\" + req.getParameter(\"n\") + \"</p>\");"),
        servlet("    resp.setContentType(\"text/html\");\n    resp.getWriter().println(\"<p>\" + org.owasp.encoder.Encode.forHtml(req.getParameter(\"n\")) + \"</p>\");")),
}

DEV = {
    # ---------------- Python ----------------
    "py dataclass field sql": ("py", "sql",
        route("    f = Filt(request.json['name'])\n    db.execute(f\"select * from t where n = '{f.name}'\")", "@dataclass\nclass Filt:\n    name: str\n"),
        route("    f = Filt(request.json['name'])\n    db.execute('select * from t where n = ?', (f.name,))", "@dataclass\nclass Filt:\n    name: str\n")),
    "py helper returns sql": ("py", "sql",
        route("    db.execute(build(request.args['q']))", "def build(q):\n    return \"select * from t where n = '%s'\" % q\n"),
        route("    db.execute(build(request.args['q']))", "def build(q):\n    return \"select * from t where n = '%s'\" % int(q)\n")),
    "py joined list shell": ("py", "injection",
        route("    subprocess.run(' '.join(['tar', 'czf', request.args['o']]), shell=True)"),
        route("    subprocess.run(['tar', 'czf', request.args['o']])")),
    "py map lambda commands": ("py", "injection",
        route("    cmds = list(map(lambda x: 'echo ' + x, request.args.getlist('v')))\n    os.system(cmds[0])"),
        route("    cmds = list(map(lambda x: 'echo ' + shlex.quote(x), request.args.getlist('v')))\n    os.system(cmds[0])")),
    "py pickle cookie": ("py", "deserial",
        route("    pickle.loads(base64.b64decode(request.cookies['s']))"),
        route("    json.loads(base64.b64decode(request.cookies['s']))")),
    "py template from input": ("py", "template",
        route("    return render_template_string(request.args['t'])"),
        route("    return render_template_string('<p>{{ t }}</p>', t=request.args['t'])")),
    "py urlopen form": ("py", "ssrf",
        route("    u = request.form.get('u', '')\n    urllib.request.urlopen(u.strip())"),
        route("    u = request.form.get('u', '')\n    urllib.request.urlopen('https://api.example.com/' + u.strip())")),
    "py comprehension args sql": ("py", "sql",
        route("    ids = ','.join([x for x in request.args.getlist('id')])\n    db.execute('select * from t where id in (' + ids + ')')"),
        route("    ids = ','.join([str(int(x)) for x in request.args.getlist('id')])\n    db.execute('select * from t where id in (' + ids + ')')")),
    # ---------------- Java ----------------
    "java helper returns header": ("java", "command",
        servlet("    Runtime.getRuntime().exec(\"nslookup \" + host(req));", "  String host(HttpServletRequest r) { return r.getHeader(\"X-Host\"); }\n"),
        servlet("    Runtime.getRuntime().exec(\"nslookup \" + host(req));", "  String host(HttpServletRequest r) { return \"example.com\"; }\n")),
    "java builder chain sql": ("java", "sql",
        servlet("    StringBuilder sb = new StringBuilder(\"select * from t\").append(\" where n = '\").append(req.getParameter(\"n\")).append(\"'\");\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(sb.toString());",
                "  java.sql.Connection conn() { return null; }\n"),
        servlet("    StringBuilder sb = new StringBuilder(\"select * from t\").append(\" where n = '\").append(\"x\").append(\"'\");\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(sb.toString());",
                "  java.sql.Connection conn() { return null; }\n")),
    "java paths get read": ("java", "path",
        servlet("    byte[] b = Files.readAllBytes(Paths.get(\"/srv/files\", req.getParameter(\"f\")));\n    resp.setContentLength(b.length);"),
        servlet("    byte[] b = Files.readAllBytes(Paths.get(\"/srv/files\", Paths.get(req.getParameter(\"f\")).getFileName().toString()));\n    resp.setContentLength(b.length);")),
    "java stream joining sql": ("java", "sql",
        spring("@RequestParam String ids", "    String in = Arrays.stream(ids.split(\",\")).map(s -> \"'\" + s + \"'\").collect(Collectors.joining(\",\"));\n    return jdbc.queryForList(\"select * from t where id in (\" + in + \")\").toString();"),
        spring("@RequestParam String ids", "    String in = Arrays.stream(ids.split(\",\")).map(s -> String.valueOf(Integer.parseInt(s))).collect(Collectors.joining(\",\"));\n    return jdbc.queryForList(\"select * from t where id in (\" + in + \")\").toString();")),
    "java process builder sh": ("java", "command",
        spring("@RequestParam String d", "    new ProcessBuilder(\"sh\", \"-c\", \"ls \" + d).start();\n    return \"\";"),
        spring("@RequestParam String d", "    new ProcessBuilder(\"ping\", \"-c1\", \"--\", d).start();\n    return \"\";")),
    "java redirect param": ("java", "redirect",
        servlet("    resp.sendRedirect(req.getParameter(\"next\"));"),
        servlet("    resp.sendRedirect(req.getContextPath() + \"/home\");")),
    "java ternary sql": ("java", "sql",
        servlet("    String p = req.getParameter(\"p\");\n    String q = p == null ? \"x\" : p;\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(\"select * from t where n = '\" + q + \"'\");",
                "  java.sql.Connection conn() { return null; }\n"),
        servlet("    String p = req.getParameter(\"p\");\n    String q = p == null ? \"x\" : \"y\";\n    java.sql.Statement st = conn().createStatement();\n    st.executeQuery(\"select * from t where n = '\" + q + \"'\");",
                "  java.sql.Connection conn() { return null; }\n")),
    "java request body dto format": ("java", "sql",
        JHEAD + "@RestController\npublic class C {\n  private JdbcTemplate jdbc;\n  public static class Dto { private String name; public String getName() { return name; } public void setName(String n) { name = n; } }\n"
        "  @PostMapping(\"/a\")\n  public String h(@RequestBody Dto d) {\n    return jdbc.queryForList(String.format(\"select * from t where n = '%s'\", d.getName())).toString();\n  }\n}\n",
        JHEAD + "@RestController\npublic class C {\n  private JdbcTemplate jdbc;\n  public static class Dto { private String name; public String getName() { return name; } public void setName(String n) { name = n; } }\n"
        "  @PostMapping(\"/a\")\n  public String h(@RequestBody Dto d) {\n    return jdbc.queryForList(\"select * from t where n = ?\", d.getName()).toString();\n  }\n}\n"),
}

# second batch, added after the first baseline showed the first one was mostly caught, and still before any engine change
FAST2 = ("from fastapi import FastAPI\nfrom pydantic import BaseModel\nimport sqlite3, os\napp = FastAPI()\ndb = sqlite3.connect('a.db')\n"
         "class Q(BaseModel):\n    name: str\n    size: int = 0\n")

HELD.update({
    "py pydantic body sql": ("py", "sql",
        FAST2 + "@app.post('/a')\ndef a(q: Q):\n    db.execute(f\"select * from t where n = '{q.name}'\")\n",
        FAST2 + "@app.post('/a')\ndef a(q: Q):\n    db.execute(f\"select * from t where n = '{q.size}'\")\n"),
    "py attribute set in init": ("py", "sql",
        route("    Job(request.args['q']).run()", "class Job:\n    def __init__(self, q):\n        self.q = q\n    def run(self):\n        db.execute('select * from t where n = ' + self.q)\n"),
        route("    Job(request.args['q']).run()", "class Job:\n    def __init__(self, q):\n        self.q = q\n    def run(self):\n        db.execute('select * from t where n = ?', (self.q,))\n")),
    "py percent mapping sql": ("py", "sql",
        route("    db.execute(\"select * from t where n = '%(n)s'\" % {'n': request.args['n']})"),
        route("    db.execute(\"select * from t where n = '%(n)s'\" % {'n': 'fixed'})")),
    "py walrus ping": ("py", "injection",
        route("    if (h := request.args.get('h')):\n        os.system('ping -c1 ' + h)"),
        route("    if (h := request.args.get('h')):\n        subprocess.run(['ping', '-c1', h])")),
    "py getattr request args": ("py", "injection",
        route("    os.system('ls ' + getattr(request, 'args').get('x'))"),
        route("    os.system('ls ' + shlex.quote(getattr(request, 'args').get('x')))")),
    "py lxml resolve entities": ("py", "xxe",
        "from flask import Flask, request\nfrom lxml import etree\napp = Flask(__name__)\n@app.post('/x')\ndef x():\n    p = etree.XMLParser(resolve_entities=True)\n    return etree.tostring(etree.fromstring(request.data, p))\n",
        "from flask import Flask, request\nfrom lxml import etree\napp = Flask(__name__)\n@app.post('/x')\ndef x():\n    p = etree.XMLParser(resolve_entities=False, no_network=True)\n    return etree.tostring(etree.fromstring(request.data, p))\n"),
    "py send_file joined": ("py", "path",
        "from flask import Flask, request, send_file, send_from_directory\nimport os\napp = Flask(__name__)\n@app.get('/d')\ndef d():\n    return send_file(os.path.join('/srv/files', request.args['f']))\n",
        "from flask import Flask, request, send_file, send_from_directory\nimport os\napp = Flask(__name__)\n@app.get('/d')\ndef d():\n    return send_from_directory('/srv/files', request.args['f'])\n"),
    "py nested json get eval": ("py", "injection",
        route("    expr = request.get_json().get('calc', {}).get('expr', '0')\n    return str(eval(expr))"),
        route("    expr = request.get_json().get('calc', {}).get('expr', '0')\n    return str(int(expr))")),
    "java request header join": ("java", "sql",
        spring("@RequestHeader(\"X-Tenant\") String t", "    jdbc.update(String.join(\" \", \"delete from t where tenant =\", t));\n    return \"\";"),
        spring("@RequestHeader(\"X-Tenant\") String t", "    jdbc.update(\"delete from t where tenant = ?\", t);\n    return \"\";")),
    "java supplier lambda exec": ("java", "command",
        servlet("    java.util.function.Supplier<String> s = () -> req.getParameter(\"c\");\n    Runtime.getRuntime().exec(\"sh -c \" + s.get());"),
        servlet("    java.util.function.Supplier<String> s = () -> \"date\";\n    Runtime.getRuntime().exec(\"sh -c \" + s.get());")),
    "java request param map": ("java", "sql",
        spring("@RequestParam Map<String, String> all", "    return jdbc.queryForList(\"select * from t where n = '\" + all.get(\"n\") + \"'\").toString();"),
        spring("@RequestParam Map<String, String> all", "    return jdbc.queryForList(\"select * from t where n = ?\", all.get(\"n\")).toString();")),
    "java field set then used": ("java", "sql",
        servlet("    this.name = req.getParameter(\"n\");\n    find();", "  private String name;\n  java.sql.Connection conn() { return null; }\n"
                "  private void find() throws Exception { conn().createStatement().executeQuery(\"select * from t where n = '\" + name + \"'\"); }\n"),
        servlet("    this.name = req.getParameter(\"n\");\n    find();", "  private String name;\n  java.sql.Connection conn() { return null; }\n"
                "  private void find() throws Exception { java.sql.PreparedStatement p = conn().prepareStatement(\"select * from t where n = ?\"); p.setString(1, name); p.executeQuery(); }\n")),
    "java formatted text sql": ("java", "sql",
        spring("@RequestParam String n", "    return jdbc.queryForList(\"select * from t where n = '%s'\".formatted(n)).toString();"),
        spring("@RequestParam String n", "    return jdbc.queryForList(\"select * from t where n = '%s'\".formatted(\"a\")).toString();")),
    "java sax parser body": ("java", "xxe",
        servlet("    SAXParserFactory f = SAXParserFactory.newInstance();\n    f.newSAXParser().parse(req.getInputStream(), new org.xml.sax.helpers.DefaultHandler());"),
        servlet("    SAXParserFactory f = SAXParserFactory.newInstance();\n    f.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    f.newSAXParser().parse(req.getInputStream(), new org.xml.sax.helpers.DefaultHandler());")),
    "java path resolve stream": ("java", "path",
        servlet("    Path p = Path.of(\"/srv/files\").resolve(req.getParameter(\"f\"));\n    Files.newInputStream(p).transferTo(resp.getOutputStream());"),
        servlet("    Path base = Path.of(\"/srv/files\");\n    Path p = base.resolve(req.getParameter(\"f\")).normalize();\n    if (!p.startsWith(base)) { resp.sendError(400); return; }\n    Files.newInputStream(p).transferTo(resp.getOutputStream());")),
})

DEV.update({
    "py namedtuple field": ("py", "injection",
        route("    P = collections.namedtuple('P', 'host port')\n    p = P(request.args['h'], 22)\n    os.system('ssh ' + p.host)", "import collections\n"),
        route("    P = collections.namedtuple('P', 'host port')\n    p = P('example.com', request.args['h'])\n    os.system('ssh ' + p.host)", "import collections\n")),
    "py generator join shell": ("py", "injection",
        route("    os.system(' '.join(x for x in request.args.getlist('a')))"),
        route("    os.system(' '.join(shlex.quote(x) for x in request.args.getlist('a')))")),
    "py property returns input": ("py", "sql",
        route("    db.execute('select * from t where n = ' + Ctx().who)", "class Ctx:\n    @property\n    def who(self):\n        return request.args['w']\n"),
        route("    db.execute('select * from t where n = ' + Ctx().who)", "class Ctx:\n    @property\n    def who(self):\n        return 'admin'\n")),
    "py django raw fstring": ("py", "sql",
        "from django.http import HttpResponse\nfrom app.models import Item\ndef v(request):\n    n = request.POST.get('n', '')\n    list(Item.objects.raw(f\"select * from item where n = '{n}'\"))\n    return HttpResponse('ok')\n",
        "from django.http import HttpResponse\nfrom app.models import Item\ndef v(request):\n    n = request.POST.get('n', '')\n    list(Item.objects.raw('select * from item where n = %s', [n]))\n    return HttpResponse('ok')\n"),
    "py async helper await": ("py", "injection",
        FAST2 + "import asyncio\nasync def clean(x):\n    return x.strip()\n@app.get('/a')\nasync def a(n: str):\n    v = await clean(n)\n    os.system('ls ' + v)\n",
        FAST2 + "import asyncio, shlex\nasync def clean(x):\n    return shlex.quote(x.strip())\n@app.get('/a')\nasync def a(n: str):\n    v = await clean(n)\n    os.system('ls ' + v)\n"),
    "py starmap kwargs sql": ("py", "sql",
        route("    kw = {**request.args}\n    db.execute('select * from t where n = ' + kw['n'])"),
        route("    kw = {**request.args}\n    db.execute('select * from t where n = ?', (kw['n'],))")),
    "java string joiner sql": ("java", "sql",
        servlet("    StringJoiner j = new StringJoiner(\",\");\n    j.add(req.getParameter(\"a\"));\n    conn().createStatement().executeQuery(\"select \" + j + \" from t\");", "  java.sql.Connection conn() { return null; }\n"),
        servlet("    StringJoiner j = new StringJoiner(\",\");\n    j.add(\"a\");\n    conn().createStatement().executeQuery(\"select \" + j + \" from t\");", "  java.sql.Connection conn() { return null; }\n")),
    "java switch expression": ("java", "command",
        servlet("    String m = req.getParameter(\"m\");\n    String c = switch (m) { case \"a\" -> \"uptime\"; default -> m; };\n    Runtime.getRuntime().exec(c);"),
        servlet("    String m = req.getParameter(\"m\");\n    String c = switch (m) { case \"a\" -> \"uptime\"; default -> \"date\"; };\n    Runtime.getRuntime().exec(c);")),
    "java static util other class": ("java", "sql",
        servlet("    conn().createStatement().executeQuery(Sql.where(req.getParameter(\"n\")));", "  java.sql.Connection conn() { return null; }\n  static class Sql { static String where(String n) { return \"select * from t where n = '\" + n + \"'\"; } }\n"),
        servlet("    conn().createStatement().executeQuery(Sql.where(req.getParameter(\"n\")));", "  java.sql.Connection conn() { return null; }\n  static class Sql { static String where(String n) { return \"select * from t where n = '\" + Integer.parseInt(n) + \"'\"; } }\n")),
    "java model attribute form": ("java", "command",
        JHEAD + "@Controller\npublic class C {\n  public static class Form { private String host; public String getHost() { return host; } public void setHost(String h) { host = h; } }\n"
        "  @PostMapping(\"/p\")\n  public String p(@ModelAttribute Form f) throws Exception {\n    Runtime.getRuntime().exec(new String[] {\"sh\", \"-c\", \"ping \" + f.getHost()});\n    return \"ok\";\n  }\n}\n",
        JHEAD + "@Controller\npublic class C {\n  public static class Form { private String host; public String getHost() { return host; } public void setHost(String h) { host = h; } }\n"
        "  @PostMapping(\"/p\")\n  public String p(@ModelAttribute Form f) throws Exception {\n    Runtime.getRuntime().exec(new String[] {\"ping\", \"-c1\", f.getHost()});\n    return \"ok\";\n  }\n}\n"),
    "java list of get": ("java", "ssrf",
        servlet("    List<String> us = List.of(req.getParameter(\"u\"));\n    new URL(us.get(0)).openConnection().getInputStream();"),
        servlet("    List<String> us = List.of(\"https://api.example.com/a\");\n    new URL(us.get(0)).openConnection().getInputStream();")),
    "java writer format html": ("java", "xss",
        servlet("    resp.setContentType(\"text/html\");\n    resp.getWriter().write(String.format(\"<h1>%s</h1>\", req.getParameter(\"t\")));"),
        servlet("    resp.setContentType(\"text/html\");\n    resp.getWriter().write(String.format(\"<h1>%s</h1>\", org.springframework.web.util.HtmlUtils.htmlEscape(req.getParameter(\"t\"))));")),
})
