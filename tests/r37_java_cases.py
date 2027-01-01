"""Java recall pairs (parity G10), round 37. Written before the code changes. Each entry: (name, rule, flawed, safe).
Synthetic code only; nothing here is compiled or run."""

HEAD = """import java.io.*;
import java.nio.file.*;
import java.net.*;
import java.util.*;
import java.util.stream.*;
import javax.servlet.http.*;
import javax.ws.rs.*;
import javax.ws.rs.core.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
"""


def ctl(body, fields=""):
    return HEAD + "@RestController\nclass A {\n  JdbcTemplate jdbc;\n" + fields + body + "\n}\n"


def srv(body, extra=""):
    return (HEAD + "class A extends HttpServlet {\n  java.sql.Connection conn;\n  protected void doGet(HttpServletRequest req, HttpServletResponse res)"
            " throws Exception {\n" + body + "\n  }\n" + extra + "}\n")


def rs(body, fields=""):
    return HEAD + "@Path(\"/r\")\npublic class A {\n  javax.persistence.EntityManager em;\n" + fields + body + "\n}\n"


def pair(name, rule, make, bad, good):
    return (name, rule, make(bad), make(good))


GET = '  @GetMapping("/a")\n  public Object a(@RequestParam String q) throws Exception {\n%s\n  }'


def g(body):
    return ctl(GET % body)


CASES = [
    pair("spring-optional-sql", "sql", g,
         '    String s = Optional.ofNullable(q).orElse("x");\n    return jdbc.queryForList("select * from t where n=\'" + s + "\'");',
         '    String s = Optional.ofNullable(q).orElse("x");\n    return jdbc.queryForList("select * from t where n=?", s);'),
    pair("spring-stream-join-sql", "sql", lambda b: ctl('  @PostMapping("/a")\n  public Object a(@RequestBody List<String> ids) {\n' + b + '\n  }'),
         '    String in = ids.stream().map(i -> "\'" + i + "\'").collect(Collectors.joining(","));\n    return jdbc.queryForList("select * from t where id in (" + in + ")");',
         '    String in = ids.stream().map(i -> "?").collect(Collectors.joining(","));\n    return jdbc.queryForList("select * from t where id in (" + in + ")", ids.toArray());'),
    pair("spring-format-sql", "sql", g,
         '    String s = String.format("select * from t where n=\'%s\'", q);\n    return jdbc.queryForList(s);',
         '    String s = String.format("select * from t where n=%d", Integer.parseInt(q));\n    return jdbc.queryForList(s);'),
    pair("spring-textblock-formatted-sql", "sql", g,
         '    var s = """\n        select * from t where n=\'%s\'\n        """.formatted(q);\n    return jdbc.queryForList(s);',
         '    var s = """\n        select * from t where n=\'%s\'\n        """.formatted("fixed");\n    return jdbc.queryForList(s);'),
    pair("spring-dto-getter-sql", "sql", lambda b: {"A.java": ctl('  @PostMapping("/a")\n  public Object a(@RequestBody Form f) {\n' + b + '\n  }'),
                                                   "Form.java": "public class Form {\n  private String name;\n  private int age;\n  public String getName() { return name; }\n  public int getAge() { return age; }\n}\n"},
         '    return jdbc.queryForList("select * from t where n=\'" + f.getName() + "\'");',
         '    return jdbc.queryForList("select * from t where n=" + f.getAge());'),
    pair("spring-lombok-dto-sql", "sql", lambda b: {"A.java": ctl('  @PostMapping("/a")\n  public Object a(@RequestBody Form f) {\n' + b + '\n  }'),
                                                   "Form.java": "import lombok.Data;\n@Data\npublic class Form {\n  private String name;\n  private Long id;\n}\n"},
         '    return jdbc.queryForList("select * from t where n=\'" + f.getName() + "\'");',
         '    return jdbc.queryForList("select * from t where n=" + f.getId());'),
    pair("spring-record-sql", "sql", lambda b: {"A.java": ctl('  @PostMapping("/a")\n  public Object a(@RequestBody Form f) {\n' + b + '\n  }'),
                                               "Form.java": "public record Form(String name, int age) {}\n"},
         '    return jdbc.queryForList("select * from t where n=\'" + f.name() + "\'");',
         '    return jdbc.queryForList("select * from t where n=" + f.age());'),
    pair("spring-service-field-sql", "sql", lambda b: {"A.java": ctl('  @GetMapping("/a")\n  public Object a(@RequestParam String q) {\n    return repo.find(q);\n  }', "  @Autowired private Repo repo;\n"),
                                                      "Repo.java": "public class Repo {\n  private javax.persistence.EntityManager em;\n  public Object find(String n) {\n" + b + "\n  }\n}\n"},
         '    return em.createQuery("from T where n=\'" + n + "\'").getResultList();',
         '    return em.createQuery("from T where n=:n").setParameter("n", n).getResultList();'),
    pair("spring-interface-service-sql", "sql", lambda b: {"A.java": ctl('  @GetMapping("/a")\n  public Object a(@RequestParam String q) {\n    return svc.find(q);\n  }', "  private final Svc svc;\n  A(Svc s) { this.svc = s; }\n"),
                                                          "Svc.java": "public interface Svc { Object find(String n); }\n",
                                                          "SvcImpl.java": "import org.springframework.jdbc.core.JdbcTemplate;\npublic class SvcImpl implements Svc {\n  private JdbcTemplate jdbc;\n  @Override\n  public Object find(String n) {\n" + b + "\n  }\n}\n"},
         '    return jdbc.queryForList("select * from t order by " + n);',
         '    return jdbc.queryForList("select * from t where n=?", n);'),
    pair("spring-ternary-sql", "sql", g,
         '    String order = q.isEmpty() ? "id" : q;\n    return jdbc.queryForList("select * from t order by " + order);',
         '    String order = q.equals("name") ? "name" : "id";\n    return jdbc.queryForList("select * from t order by " + order);'),
    pair("spring-switch-sql", "sql", g,
         '    String col = switch (q) { case "a" -> "id"; default -> q; };\n    return jdbc.queryForList("select * from t order by " + col);',
         '    String col = switch (q) { case "a" -> "id"; default -> "name"; };\n    return jdbc.queryForList("select * from t order by " + col);'),
    pair("spring-allowlist-set-sql", "sql", lambda b: ctl('  private static final Set<String> COLS = Set.of("id", "name");\n' + GET % b),
         '    if (q == null) { throw new IllegalArgumentException(); }\n    return jdbc.queryForList("select * from t order by " + q);',
         '    if (!COLS.contains(q)) { throw new IllegalArgumentException(); }\n    return jdbc.queryForList("select * from t order by " + q);'),
    pair("spring-cmd-list", "command", g,
         '    new ProcessBuilder(List.of("sh", "-c", "ping " + q)).start();\n    return "ok";',
         '    new ProcessBuilder(List.of("ping", "-c", "1", q)).start();\n    return "ok";'),
    pair("spring-cmd-array-exec", "command", g,
         '    String[] cmd = {"/bin/bash", "-c", "tar czf out.tgz " + q};\n    Runtime.getRuntime().exec(cmd);\n    return "ok";',
         '    String[] cmd = {"tar", "czf", "out.tgz", "data"};\n    Runtime.getRuntime().exec(cmd);\n    return "ok";'),
    pair("spring-path-resolve", "pathtraver", g,
         '    return Files.readString(Paths.get("/srv/data").resolve(q));',
         '    return Files.readString(Paths.get("/srv/data").resolve(Paths.get(q).getFileName()));'),
    pair("spring-path-resource", "pathtraver", lambda b: ctl('  @GetMapping("/f/{name}")\n  public Object a(@PathVariable("name") String name) throws Exception {\n' + b + '\n  }'),
         '    return new org.springframework.core.io.UrlResource("file:/srv/up/" + name);',
         '    return new org.springframework.core.io.ClassPathResource("fixed.txt");'),
    pair("spring-path-transfer", "pathtraver", lambda b: ctl('  @PostMapping("/u")\n  public void a(@RequestParam("f") org.springframework.web.multipart.MultipartFile f) throws Exception {\n' + b + '\n  }'),
         '    f.transferTo(new File("/srv/up", f.getOriginalFilename()));',
         '    f.transferTo(new File("/srv/up", UUID.randomUUID().toString()));'),
    pair("spring-path-fileutil-copy", "pathtraver", g,
         '    Files.copy(Paths.get("/srv/" + q), new ByteArrayOutputStream());\n    return "ok";',
         '    Files.copy(Paths.get("/srv/a.txt"), new ByteArrayOutputStream());\n    return "ok";'),
    pair("spring-ssrf-resttemplate", "ssrf", lambda b: ctl(GET % b, "  org.springframework.web.client.RestTemplate rest;\n"),
         '    return rest.getForObject(q, String.class);',
         '    return rest.getForObject("https://api.example.com/v1?x=" + q, String.class);'),
    pair("spring-ssrf-webclient", "ssrf", lambda b: ctl(GET % b, "  org.springframework.web.reactive.function.client.WebClient web;\n"),
         '    return web.get().uri(q).retrieve().bodyToMono(String.class);',
         '    return web.get().uri("https://api.example.com/{id}", q).retrieve().bodyToMono(String.class);'),
    pair("spring-ssrf-url-stream", "ssrf", g,
         '    return new URL("http://" + q + "/status").openStream();',
         '    return new URL("http://status.example.com/" + q).openStream();'),
    pair("spring-ssrf-httpclient", "ssrf", g,
         '    var r = java.net.http.HttpRequest.newBuilder(URI.create(q)).build();\n    return java.net.http.HttpClient.newHttpClient().send(r, null);',
         '    var r = java.net.http.HttpRequest.newBuilder(URI.create("https://api.example.com/x")).build();\n    return java.net.http.HttpClient.newHttpClient().send(r, null);'),
    pair("spring-redirect-view", "redirect", g,
         '    return "redirect:" + q;',
         '    return "redirect:/home?tab=" + q;'),
    pair("spring-redirect-entity", "redirect", g,
         '    return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(q)).build();',
         '    return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/home")).build();'),
    pair("spring-redirect-redirectview", "redirect", g,
         '    return new org.springframework.web.servlet.view.RedirectView(q);',
         '    return new org.springframework.web.servlet.view.RedirectView("/items/" + Long.parseLong(q));'),
    pair("spring-xss-entity", "xss", g,
         '    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<h1>" + q + "</h1>");',
         '    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<h1>" + org.springframework.web.util.HtmlUtils.htmlEscape(q) + "</h1>");'),
    pair("spring-xss-produces", "xss", lambda b: ctl('  @GetMapping(value = "/a", produces = "text/html")\n  public String a(@RequestParam String q) {\n' + b + '\n  }'),
         '    return "<p>" + q + "</p>";',
         '    return "<p>" + Integer.parseInt(q) + "</p>";'),
    pair("spring-header-cookie", "header", lambda b: ctl('  @GetMapping("/a")\n  public void a(@RequestParam String q, HttpServletResponse res) {\n' + b + '\n  }'),
         '    res.setHeader("X-Trace", q);',
         '    res.setHeader("X-Trace", q.replaceAll("[\\\\r\\\\n]", ""));'),
    pair("servlet-wrapper-sql", "sql", lambda b: srv(b, "  private String param(HttpServletRequest r, String n) {\n    String v = r.getParameter(n);\n    return v == null ? \"\" : v.trim();\n  }\n"),
         '    conn.createStatement().executeQuery("select * from t where n=\'" + param(req, "n") + "\'");',
         '    conn.createStatement().executeQuery("select * from t where n=" + Integer.parseInt(param(req, "n")));'),
    pair("servlet-cookie-loop-cmd", "command", srv,
         '    String v = "a";\n    for (Cookie c : req.getCookies()) { if (c.getName().equals("h")) v = c.getValue(); }\n    Runtime.getRuntime().exec("ping " + v);',
         '    String v = "a";\n    for (Cookie c : req.getCookies()) { if (c.getName().equals("h")) v = "b"; }\n    Runtime.getRuntime().exec("ping " + v);'),
    pair("servlet-paramvalues-sql", "sql", srv,
         '    for (String id : req.getParameterValues("id")) {\n      conn.createStatement().executeUpdate("delete from t where id=" + id);\n    }',
         '    for (String id : req.getParameterValues("id")) {\n      conn.createStatement().executeUpdate("delete from t where id=" + Long.parseLong(id));\n    }'),
    pair("servlet-parametermap-sql", "sql", srv,
         '    for (Map.Entry<String, String[]> e : req.getParameterMap().entrySet()) {\n      conn.prepareStatement("select * from t where a=\'" + e.getValue()[0] + "\'");\n    }',
         '    for (Map.Entry<String, String[]> e : req.getParameterMap().entrySet()) {\n      conn.prepareStatement("select * from t where a=?").setString(1, e.getValue()[0]);\n    }'),
    pair("servlet-xss-printf", "xss", srv,
         '    res.getWriter().printf("<b>%s</b>", req.getParameter("n"));',
         '    res.getWriter().printf("<b>%d</b>", Integer.parseInt(req.getParameter("n")));'),
    pair("servlet-redirect-header", "redirect", srv,
         '    res.setStatus(302);\n    res.setHeader("Location", req.getParameter("next"));',
         '    res.setStatus(302);\n    res.setHeader("Location", "/done");'),
    pair("servlet-path-realpath", "pathtraver", srv,
         '    String p = getServletContext().getRealPath("/files/" + req.getParameter("f"));\n    new FileInputStream(p);',
         '    String p = getServletContext().getRealPath("/files/" + new File(req.getParameter("f")).getName());\n    new FileInputStream(p);'),
    pair("jaxrs-query-sql", "sql", lambda b: rs('  @GET\n  public Object a(@QueryParam("q") String q) {\n' + b + '\n  }'),
         '    return em.createNativeQuery("select * from t where n=\'" + q + "\'").getResultList();',
         '    return em.createNativeQuery("select * from t where n=?1").setParameter(1, q).getResultList();'),
    pair("jaxrs-uriinfo-cmd", "command", lambda b: rs('  @GET\n  public Object a(@Context UriInfo info) throws Exception {\n' + b + '\n  }'),
         '    String h = info.getQueryParameters().getFirst("h");\n    Runtime.getRuntime().exec(new String[]{"sh", "-c", "host " + h});\n    return "ok";',
         '    String h = info.getAbsolutePath().getScheme();\n    Runtime.getRuntime().exec(new String[]{"sh", "-c", "host example.com"});\n    return "ok";'),
    pair("jaxrs-pathparam-file", "pathtraver", lambda b: rs('  @GET\n  @Path("{n}")\n  public Response a(@PathParam("n") String n) {\n' + b + '\n  }'),
         '    File f = new File("/srv/docs/" + n);\n    return Response.ok(f).build();',
         '    if (n.contains("..") || n.contains("/")) { return Response.status(400).build(); }\n    File f = new File("/srv/docs/" + n);\n    return Response.ok(f).build();'),
    pair("jaxrs-redirect", "redirect", lambda b: rs('  @GET\n  public Response a(@QueryParam("to") String to) {\n' + b + '\n  }'),
         '    return Response.seeOther(URI.create(to)).build();',
         '    return Response.seeOther(URI.create("/ok")).build();'),
    pair("jaxrs-xss", "xss", lambda b: rs('  @GET\n  @Produces(MediaType.TEXT_HTML)\n  public String a(@QueryParam("n") String n) {\n' + b + '\n  }'),
         '    return "<h1>Hi " + n + "</h1>";',
         '    return "<h1>Hi " + URLEncoder.encode(n, "UTF-8") + "</h1>";'),
    pair("jaxrs-ssrf-client", "ssrf", lambda b: rs('  @GET\n  public String a(@QueryParam("u") String u) {\n' + b + '\n  }'),
         '    return javax.ws.rs.client.ClientBuilder.newClient().target(u).request().get(String.class);',
         '    return javax.ws.rs.client.ClientBuilder.newClient().target("https://api.example.com").queryParam("u", u).request().get(String.class);'),
    pair("jaxrs-header-headers", "sql", lambda b: rs('  @GET\n  public Object a(@Context HttpHeaders h) {\n' + b + '\n  }'),
         '    String t = h.getHeaderString("X-Tenant");\n    return em.createQuery("from T where x=\'" + t + "\'").getResultList();',
         '    String t = h.getHeaderString("X-Tenant");\n    return em.createQuery("from T where x=:t").setParameter("t", t).getResultList();'),
    pair("jaxrs-beanparam", "sql", lambda b: {"A.java": rs('  @GET\n  public Object a(@BeanParam Filter f) {\n' + b + '\n  }'),
                                             "Filter.java": "public class Filter {\n  @javax.ws.rs.QueryParam(\"s\") public String sort;\n  @javax.ws.rs.QueryParam(\"n\") public int size;\n}\n"},
         '    return em.createQuery("from T order by " + f.sort).getResultList();',
         '    return em.createQuery("from T").setMaxResults(f.size).getResultList();'),
]
