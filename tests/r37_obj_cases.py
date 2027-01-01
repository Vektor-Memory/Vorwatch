"""Swift (Vapor) and Scala (Play, Akka, http4s) pairs, written before the engines were changed for them.
name -> (flawed files, safe twin files). All synthetic."""

SW = "import Vapor\n\n"


def swift(body, extra="", files=None):
    out = {"App/routes.swift": SW + "func routes(_ app: Application) throws {\n" + body + "}\n" + extra}
    out.update(files or {})
    return out


def sw_get(body):
    return "    app.get(\"x\") { req async throws -> Response in\n        let q = req.query[String.self, at: \"q\"] ?? \"\"\n" + body + "    }\n"


_SWREPO = "import Fluent\nimport SQLKit\n\nstruct UserRepo {\n    let db: SQLDatabase\n    func byName(_ name: String) async throws {\n        try await db.raw(SQLQueryString(\"select * from u where n = '%s'\")).run()\n    }\n}\n"
SWREPO_BAD = _SWREPO % "\\(name)"
SWREPO_GOOD = _SWREPO.replace("'%s'", "\\(bind: name)")

_SWFILES = "import Foundation\n\nfinal class ReportStore {\n    let root: String\n    init(root: String) { self.root = root }\n    func load(_ file: String) -> Data? {\n%s        return FileManager.default.contents(atPath: root + \"/\" + file)\n    }\n}\n"
SWFILES_BAD = _SWFILES % ""
SWFILES_GOOD = _SWFILES % "        guard [\"a.txt\", \"b.txt\"].contains(file) else { return nil }\n"

_SWPING = "import Foundation\n\nstruct Pinger {\n    func ping(host: String) throws {\n        let p = Process()\n        p.executableURL = URL(fileURLWithPath: \"%s\")\n        p.arguments = %s\n        try p.run()\n    }\n}\n"
SWPING_BAD = _SWPING % ("/bin/sh", "[\"-c\", \"ping \\(host)\"]")
SWPING_GOOD = _SWPING % ("/sbin/ping", "[\"-c1\", host]")

_SWCTL = "import Vapor\n\nstruct LinkController: RouteCollection {\n    func boot(routes: RoutesBuilder) throws {\n        routes.get(\"go\", use: go)\n    }\n\n    func go(req: Request) async throws -> Response {\n        let target = try req.query.get(String.self, at: \"to\")\n        let builder = LinkBuilder()\n        return req.redirect(to: builder.%s(target))\n    }\n}\n"
_SWBUILDER = "struct LinkBuilder {\n    func external(_ t: String) -> String {\n        return t\n    }\n    func local(_ t: String) -> String {\n        return \"/pages/\" + t\n    }\n}\n"

SWIFT = {
    "swift object in name sql": (
        swift(sw_get("        let repo = UserRepo(db: req.db as! SQLDatabase)\n        try await repo.byName(q)\n        return Response()\n"), files={"App/UserRepo.swift": SWREPO_BAD}),
        swift(sw_get("        let repo = UserRepo(db: req.db as! SQLDatabase)\n        try await repo.byName(q)\n        return Response()\n"), files={"App/UserRepo.swift": SWREPO_GOOD})),
    "swift object inline file": (
        swift(sw_get("        _ = ReportStore(root: \"/srv/r\").load(q)\n        return Response()\n"), files={"App/ReportStore.swift": SWFILES_BAD}),
        swift(sw_get("        _ = ReportStore(root: \"/srv/r\").load(q)\n        return Response()\n"), files={"App/ReportStore.swift": SWFILES_GOOD})),
    "swift object command": (
        swift(sw_get("        let pinger = Pinger()\n        try pinger.ping(host: q)\n        return Response()\n"), files={"App/Pinger.swift": SWPING_BAD}),
        swift(sw_get("        let pinger = Pinger()\n        try pinger.ping(host: q)\n        return Response()\n"), files={"App/Pinger.swift": SWPING_GOOD})),
    "swift controller builder redirect": (
        {"App/LinkController.swift": _SWCTL % "external", "App/LinkBuilder.swift": _SWBUILDER},
        {"App/LinkController.swift": _SWCTL % "local", "App/LinkBuilder.swift": _SWBUILDER}),
    "swift two same method": (
        swift(sw_get("        let a = RawStore()\n        a.fetch(q)\n        return Response()\n"),
              files={"App/A.swift": "import Foundation\nstruct RawStore {\n    func fetch(_ n: String) { _ = FileManager.default.contents(atPath: \"/d/\" + n) }\n}\n",
                     "App/B.swift": "struct SafeStore {\n    func fetch(_ n: String) { print(n) }\n}\n"}),
        swift(sw_get("        let a = SafeStore()\n        a.fetch(q)\n        return Response()\n"),
              files={"App/A.swift": "import Foundation\nstruct RawStore {\n    func fetch(_ n: String) { _ = FileManager.default.contents(atPath: \"/d/\" + n) }\n}\n",
                     "App/B.swift": "struct SafeStore {\n    func fetch(_ n: String) { print(n) }\n}\n"})),
    "swift extension on request": (
        swift(sw_get("        let svc = Fetcher(client: req.client)\n        return try await svc.pull(from: q)\n"),
              files={"App/Fetcher.swift": "import Vapor\nstruct Fetcher {\n    let client: Client\n    func pull(from url: String) async throws -> Response {\n        let r = try await client.get(URI(string: url))\n        return Response(status: r.status)\n    }\n}\n"}),
        swift(sw_get("        let svc = Fetcher(client: req.client)\n        return try await svc.pull(from: q)\n"),
              files={"App/Fetcher.swift": "import Vapor\nstruct Fetcher {\n    let client: Client\n    func pull(from url: String) async throws -> Response {\n        guard url == \"status\" else { throw Abort(.badRequest) }\n        let r = try await client.get(URI(string: \"https://api.example.com/\" + url))\n        return Response(status: r.status)\n    }\n}\n"})),
    "swift interpolated html": (
        swift(sw_get("        let page = \"<h1>\\(q)</h1>\"\n        return Response(status: .ok, headers: [\"Content-Type\": \"text/html\"], body: .init(string: page))\n")),
        swift(sw_get("        let page = \"<h1>\\(q.htmlEscaped())</h1>\"\n        return Response(status: .ok, headers: [\"Content-Type\": \"text/html\"], body: .init(string: page))\n"))),
    "swift field service": (
        {"App/C.swift": "import Vapor\nstruct C {\n    let store = ReportStore(root: \"/srv\")\n    func show(req: Request) throws -> Response {\n        let name = req.parameters.get(\"name\") ?? \"\"\n        _ = store.load(name)\n        return Response()\n    }\n}\n", "App/ReportStore.swift": SWFILES_BAD},
        {"App/C.swift": "import Vapor\nstruct C {\n    let store = ReportStore(root: \"/srv\")\n    func show(req: Request) throws -> Response {\n        let name = req.parameters.get(\"name\", as: Int.self) ?? 0\n        _ = store.load(\"r\\(name)\")\n        return Response()\n    }\n}\n", "App/ReportStore.swift": SWFILES_BAD}),
}


def play(action, files=None, extra=""):
    out = {"app/controllers/C.scala": "package controllers\n\nimport javax.inject._\nimport play.api.mvc._\n\nclass C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n" + action + "}\n" + extra}
    out.update(files or {})
    return out


def act(body):
    return "  def h = Action { implicit request =>\n    val q = request.getQueryString(\"q\").getOrElse(\"\")\n" + body + "  }\n"


_SCDAO = "package controllers\n\nimport java.sql.Connection\n\nclass UserDao(c: Connection) {\n  def byName(name: String) = {\n    val st = %s\n  }\n}\n"
SCDAO_BAD = _SCDAO % "c.createStatement()\n    st.executeQuery(\"select * from u where n = '\" + name + \"'\")"
SCDAO_GOOD = _SCDAO % "c.prepareStatement(\"select * from u where n = ?\")\n    st.setString(1, name)\n    st.executeQuery()"
_SCPING = "package controllers\n\nimport scala.sys.process._\n\nclass Pinger {\n  def ping(host: String): String = %s\n}\n"
SCPING_BAD = _SCPING % "s\"ping -c1 $host\".!!"
SCPING_GOOD = _SCPING % "Seq(\"ping\", \"-c1\", host).!!"
_SCSTORE = "package controllers\n\nimport scala.io.Source\n\nclass ReportStore(root: String) {\n  def load(file: String): String =\n    %sSource.fromFile(root + \"/\" + file).mkString\n}\n"
SCSTORE_BAD = _SCSTORE % ""
SCSTORE_GOOD = _SCSTORE % "if (!Set(\"a\", \"b\").contains(file)) \"\"\n    else "
_SCTWO = {"app/controllers/A.scala": "package controllers\nimport scala.io.Source\nclass RawStore {\n  def fetch(n: String) = Source.fromFile(\"/d/\" + n).mkString\n}\n",
          "app/controllers/B.scala": "package controllers\nclass SafeStore {\n  def fetch(n: String) = n.length.toString\n}\n"}


def akka(route, files=None):
    out = {"src/Routes.scala": "package app\n\nimport akka.http.scaladsl.server.Directives._\n\nclass Routes {\n  val route =\n" + route + "}\n"}
    out.update(files or {})
    return out


def http4s(route, files=None, top=""):
    out = {"src/Api.scala": "package app\n\nimport cats.effect._\nimport org.http4s._\nimport org.http4s.dsl.io._\n\nobject Api {\n" + top + "  val routes = HttpRoutes.of[IO] {\n" + route + "  }\n}\n"}
    out.update(files or {})
    return out


def pk(s):
    return {k.replace("app/controllers/", "src/"): v.replace("package controllers", "package app") for k, v in s.items()}


_AK = "    path(\"p\") {\n      parameter(\"q\") { q =>\n%s      }\n    }\n"

SCALA = {
    "play object in name sql": (
        play(act("    val dao = new UserDao(conn)\n    dao.byName(q)\n    Ok(\"x\")\n"), {"app/controllers/UserDao.scala": SCDAO_BAD}),
        play(act("    val dao = new UserDao(conn)\n    dao.byName(q)\n    Ok(\"x\")\n"), {"app/controllers/UserDao.scala": SCDAO_GOOD})),
    "play object inline command": (
        play(act("    Ok((new Pinger).ping(q))\n"), {"app/controllers/Pinger.scala": SCPING_BAD}),
        play(act("    Ok((new Pinger).ping(q))\n"), {"app/controllers/Pinger.scala": SCPING_GOOD})),
    "play object field file": (
        play("  private val store = new ReportStore(\"/srv\")\n" + act("    Ok(store.load(q))\n"), {"app/controllers/ReportStore.scala": SCSTORE_BAD}),
        play("  private val store = new ReportStore(\"/srv\")\n" + act("    Ok(store.load(q))\n"), {"app/controllers/ReportStore.scala": SCSTORE_GOOD})),
    "play two same method": (
        play(act("    val s = new RawStore\n    Ok(s.fetch(q))\n"), _SCTWO),
        play(act("    val s = new SafeStore\n    Ok(s.fetch(q))\n"), _SCTWO)),
    "play injected dao": (
        {"app/controllers/C.scala": "package controllers\nimport javax.inject._\nimport play.api.mvc._\nclass C @Inject()(users: UserDao, cc: ControllerComponents) extends AbstractController(cc) {\n" + act("    users.byName(q)\n    Ok(\"x\")\n") + "}\n", "app/controllers/UserDao.scala": SCDAO_BAD},
        {"app/controllers/C.scala": "package controllers\nimport javax.inject._\nimport play.api.mvc._\nclass C @Inject()(users: UserDao, cc: ControllerComponents) extends AbstractController(cc) {\n" + act("    users.byName(q)\n    Ok(\"x\")\n") + "}\n", "app/controllers/UserDao.scala": SCDAO_GOOD}),
    "play case class apply": (
        play(act("    val p = Pinger()\n    Ok(p.ping(q))\n"), {"app/controllers/Pinger.scala": SCPING_BAD.replace("class Pinger", "case class Pinger()")}),
        play(act("    val p = Pinger()\n    Ok(p.ping(q))\n"), {"app/controllers/Pinger.scala": SCPING_GOOD.replace("class Pinger", "case class Pinger()")})),
    "play trait impl": (
        play("  private val runner: Runner = new ShellRunner\n" + act("    Ok(runner.go(q))\n"),
             {"app/controllers/R.scala": "package controllers\nimport scala.sys.process._\ntrait Runner { def go(a: String): String }\nclass ShellRunner extends Runner {\n  def go(a: String): String = Seq(\"sh\", \"-c\", \"ls \" + a).!!\n}\n"}),
        play("  private val runner: Runner = new ListRunner\n" + act("    Ok(runner.go(q))\n"),
             {"app/controllers/R.scala": "package controllers\nimport scala.sys.process._\ntrait Runner { def go(a: String): String }\nclass ListRunner extends Runner {\n  def go(a: String): String = Seq(\"ls\", \"--\", a).!!\n}\n"})),
    "play returned html": (
        play(act("    val view = new Page(\"t\")\n    Ok(view.render(q)).as(\"text/html\")\n"), {"app/controllers/Page.scala": "package controllers\nclass Page(title: String) {\n  def render(body: String) = \"<h1>\" + body + \"</h1>\"\n}\n"}),
        play(act("    val view = new Page(\"t\")\n    Ok(view.render(q)).as(\"text/html\")\n"), {"app/controllers/Page.scala": "package controllers\nimport play.twirl.api.HtmlFormat\nclass Page(title: String) {\n  def render(body: String) = \"<h1>\" + HtmlFormat.escape(body) + \"</h1>\"\n}\n"})),
    "akka object command": (
        pk(akka(_AK % "        val p = new Pinger\n        complete(p.ping(q))\n", {"app/controllers/Pinger.scala": SCPING_BAD})),
        pk(akka(_AK % "        val p = new Pinger\n        complete(p.ping(q))\n", {"app/controllers/Pinger.scala": SCPING_GOOD}))),
    "akka object inline sql": (
        pk(akka(_AK % "        new UserDao(conn).byName(q)\n        complete(\"ok\")\n", {"app/controllers/UserDao.scala": SCDAO_BAD})),
        pk(akka(_AK % "        new UserDao(conn).byName(q)\n        complete(\"ok\")\n", {"app/controllers/UserDao.scala": SCDAO_GOOD}))),
    "akka redirect": (
        akka(_AK % "        redirect(q, StatusCodes.Found)\n"),
        akka(_AK % "        redirect(\"/items/\" + q, StatusCodes.Found)\n")),
    "akka segment file": (
        akka("    path(\"f\" / Remaining) { rest =>\n      complete(new ReportStore(\"/srv\").load(rest))\n    }\n", {"src/S.scala": SCSTORE_BAD.replace("package controllers", "package app")}),
        akka("    path(\"f\" / Remaining) { rest =>\n      complete(new ReportStore(\"/srv\").load(rest))\n    }\n", {"src/S.scala": SCSTORE_GOOD.replace("package controllers", "package app")})),
    "http4s object file": (
        pk(http4s("    case req @ GET -> Root / \"f\" :? Name(name) =>\n      Ok(store.load(name))\n", {"app/controllers/S.scala": SCSTORE_BAD}, "  val store = new ReportStore(\"/srv\")\n")),
        pk(http4s("    case req @ GET -> Root / \"f\" :? Name(name) =>\n      Ok(store.load(name))\n", {"app/controllers/S.scala": SCSTORE_GOOD}, "  val store = new ReportStore(\"/srv\")\n"))),
    "http4s param dao": (
        {"src/Api.scala": "package app\nimport cats.effect._\nimport org.http4s._\nimport org.http4s.dsl.io._\nclass Api(dao: UserDao) {\n  val routes = HttpRoutes.of[IO] {\n    case GET -> Root / \"u\" / name =>\n      dao.byName(name)\n      Ok(\"x\")\n  }\n}\n", "src/UserDao.scala": SCDAO_BAD.replace("package controllers", "package app")},
        {"src/Api.scala": "package app\nimport cats.effect._\nimport org.http4s._\nimport org.http4s.dsl.io._\nclass Api(dao: UserDao) {\n  val routes = HttpRoutes.of[IO] {\n    case GET -> Root / \"u\" / name =>\n      dao.byName(name)\n      Ok(\"x\")\n  }\n}\n", "src/UserDao.scala": SCDAO_GOOD.replace("package controllers", "package app")}),
    "http4s companion object": (
        pk(http4s("    case GET -> Root / \"p\" / host =>\n      Ok(Net.ping(host))\n", {"app/controllers/N.scala": SCPING_BAD.replace("class Pinger", "object Net")})),
        pk(http4s("    case GET -> Root / \"p\" / host =>\n      Ok(Net.ping(host))\n", {"app/controllers/N.scala": SCPING_GOOD.replace("class Pinger", "object Net")}))),
    "http4s for yield body": (
        http4s("    case req @ POST -> Root / \"go\" =>\n      for {\n        target <- req.as[String]\n        resp <- SeeOther(Location(Uri.unsafeFromString(target)))\n      } yield resp\n"),
        http4s("    case req @ POST -> Root / \"go\" =>\n      for {\n        target <- req.as[String]\n        resp <- SeeOther(Location(Uri.unsafeFromString(\"/items/\" + target)))\n      } yield resp\n")),
}

CASES = dict(SWIFT, **SCALA)
