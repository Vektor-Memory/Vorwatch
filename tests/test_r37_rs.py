"""Row G12, Rust (bin/vorwatch-rsflow): less noise from the path, redirect and page rules. Each case is a flawed
program and its safe twin: the first is still reported, the second is quiet. python3 tests/test_r37_rs.py"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("rsflow", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-rsflow"))
rs = importlib.util.module_from_spec(importlib.util.spec_from_loader("rsflow", _l))
_l.exec_module(rs)

CASES = {
    'ax map lookup': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    fs::read(q.name)?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(State(s): State<App>, Path(id): Path<String>) -> impl IntoResponse {\n    let entry = s.files.get(&id).ok_or(Error::NotFound)?;\n    fs::read(&entry.path)?\n}\n'),
    'ax is_alnum fn': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Path(id): Path<String>) -> impl IntoResponse {\n    let p = format!("./pastes/{id}");\n    tokio::fs::write(p, "x").await?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Path(id): Path<String>) -> impl IntoResponse {\n    if !id.bytes().all(|b| b.is_ascii_alphanumeric()) { return Err(Error::Bad); }\n    let p = format!("./pastes/{id}");\n    tokio::fs::write(p, "x").await?\n}\n'),
    'ax regex': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    fs::remove_file(format!("up/{}", q.name))?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    if !NAME_RE.is_match(&q.name) { return Err(Error::Bad); }\n    fs::remove_file(format!("up/{}", q.name))?\n}\n'),
    'ax validate fn': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    fs::read(format!("up/{}", q.name))?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    validate_name(&q.name)?;\n    fs::read(format!("up/{}", q.name))?\n}\n'),
    'ax replace': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    fs::read(format!("up/{}", q.name))?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    let n = q.name.replace(|c: char| !c.is_alphanumeric(), "_");\n    fs::read(format!("up/{}", n))?\n}\n'),
    'ax filter chars': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    fs::read(format!("up/{}", q.name))?\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    let n: String = q.name.chars().filter(|c| c.is_ascii_alphanumeric()).collect();\n    fs::read(format!("up/{}", n))?\n}\n'),
    'ax redirect filter': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    let t = q.next.unwrap_or_else(|| "/".into());\n    Redirect::temporary(&t)\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    let t = q.next.filter(|n| n.starts_with(\'/\') && !n.starts_with("//")).unwrap_or_else(|| "/".into());\n    Redirect::temporary(&t)\n}\n'),
    'ax redirect allow': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    Redirect::to(&q.next)\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    if !ALLOWED_HOSTS.iter().any(|h| q.next == *h) { return Redirect::to("/"); }\n    Redirect::to(&q.next)\n}\n'),
    'ax redirect safe fn': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    Redirect::to(&q.next)\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    Redirect::to(&safe_redirect(&q.next))\n}\n'),
    'ax html replace': (
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    Html(format!("<p>{}</p>", q.name))\n}\n',
        'use std::path::{Path as P, PathBuf};\nasync fn h(Query(q): Query<Params>) -> impl IntoResponse {\n    let n = q.name.replace(\'&\', "&amp;").replace(\'<\', "&lt;").replace(\'>\', "&gt;");\n    Html(format!("<p>{}</p>", n))\n}\n'),
    'ac named': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(req: HttpRequest) -> impl Responder {\n    let f: PathBuf = req.match_info().query("filename").parse().unwrap();\n    NamedFile::open(f)\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(req: HttpRequest) -> impl Responder {\n    let f: PathBuf = req.match_info().query("filename").parse().unwrap();\n    if f.components().any(|c| !matches!(c, Component::Normal(_))) { return Err(error::ErrorBadRequest("no")); }\n    NamedFile::open(Path::new("static").join(f))\n}\n'),
    'ac uuid upload': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(mut payload: Multipart) -> impl Responder {\n    while let Some(field) = payload.try_next().await? {\n        let name = field.content_disposition().get_filename().unwrap().to_string();\n        File::create(Path::new("up").join(name))?;\n    }\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(mut payload: Multipart) -> impl Responder {\n    while let Some(field) = payload.try_next().await? {\n        let ext = Path::new(field.content_disposition().get_filename().unwrap()).extension().and_then(|e| e.to_str()).unwrap_or("bin").to_string();\n        File::create(format!("up/{}.{}", Uuid::new_v4(), ext))?;\n    }\n}\n'),
    'ac safe_join': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>) -> impl Responder {\n    let p = Path::new(ROOT).join(&q.path);\n    std::fs::read_dir(p)?\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>) -> impl Responder {\n    let p = safe_join(ROOT, &q.path)?;\n    std::fs::read_dir(p)?\n}\n'),
    'ac redirect': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>) -> impl Responder {\n    HttpResponse::Found().append_header(("Location", q.next.clone())).finish()\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>) -> impl Responder {\n    if !is_local_url(&q.next) { return HttpResponse::BadRequest().finish(); }\n    HttpResponse::Found().append_header(("Location", q.next.clone())).finish()\n}\n'),
    'ac redirect set': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>) -> impl Responder {\n    Redirect::to(q.next.clone())\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/x")]\nasync fn h(q: web::Query<Params>, cfg: web::Data<Cfg>) -> impl Responder {\n    if !cfg.redirect_allowlist.contains(&q.next) { return Err(Error::Bad); }\n    Redirect::to(q.next.clone())\n}\n'),
    'rk id type': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/p/<id>")]\nfn h(id: String) -> Option<String> {\n    fs::read_to_string(format!("up/{}", id)).ok()\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/p/<id>")]\nfn h(id: PasteId<\'_>) -> Option<String> {\n    fs::read_to_string(id.file_path()).ok()\n}\n'),
    'rk html': (
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/h?<n>")]\nfn h(n: &str) -> RawHtml<String> {\n    RawHtml(format!("<i>{n}</i>"))\n}\n',
        'use actix_web::{web, HttpRequest, HttpResponse};\n#[get("/h?<n>")]\nfn h(n: &str) -> RawHtml<String> {\n    RawHtml(format!("<i>{}</i>", RawStr::new(n).html_escape()))\n}\n'),
    'nanoid check': (
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    let p = Path::new("files").join(&q.f);\n    Ok(tokio::fs::read(p).await?)\n}\n',
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    ensure!(q.f.chars().all(char::is_alphanumeric), "bad");\n    let p = Path::new("files").join(&q.f);\n    Ok(tokio::fs::read(p).await?)\n}\n'),
    'sql stays': (
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    Ok(sqlx::query(&format!("select {}", q.f.replace(\'<\', "&lt;"))).fetch_all(&db).await?)\n}\n',
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    Ok(sqlx::query("select $1").bind(q.f).fetch_all(&db).await?)\n}\n'),
    'ssrf stays': (
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    Ok(reqwest::get(format!("http://{}/", q.f.replace(\'<\', "&lt;"))).await?.text().await?)\n}\n',
        'async fn h(Query(q): Query<Params>) -> Result<impl IntoResponse, Error> {\n    Ok(reqwest::get("http://a.example/").await?.text().await?)\n}\n'),
}


# safe, and flagged on purpose: the pattern, function or type that would clear it is not in the file
KNOWN = {"ax regex", "ax validate fn", "ax redirect safe fn", "ac safe_join", "ac redirect", "rk id type"}


def rules(code):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "main.rs")
        with open(p, "w", encoding="utf-8") as f:
            f.write(code)
        return {r for r, _, _ in rs.Flow(rs.Project(d)).scan_file(p, code)}


class Twins(unittest.TestCase):
    def test_flawed_reported_and_twin_quiet(self):
        for name, (bad, good) in CASES.items():
            with self.subTest(name):
                self.assertTrue(rules(bad))
                if name in KNOWN:
                    self.assertTrue(rules(good), "no longer flagged: take it out of KNOWN")
                else:
                    self.assertEqual(rules(good), set())


if __name__ == "__main__":
    unittest.main()
