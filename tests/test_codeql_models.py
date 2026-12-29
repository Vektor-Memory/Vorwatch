"""Sources, sinks and sanitisers copied from CodeQL's framework models: a vulnerable and a safe case for each."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(BIN, path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


jf = _load("jsflow_codeql", "vorwatch-jsflow")
rb = _load("rbflow_codeql", "vorwatch-rbflow")

APP = "app.post('/a', (req, res) => {\n  const v = req.body.q;\n  %s;\n});\n"
ARGS = ["'x'", "'y'", "'z'"]


def js(head, body):
    return [r for r, _, _ in jf.check_file("a.js", head + APP % body)]


def js_case(record):
    """(header, call with the value in the listed argument, the same call with fixed text there)"""
    package, call, at = record["package"], record["call"], record["arg"]
    head = "const lib = require('%s');\n" % package
    name = "lib"
    if call.startswith("Client()."):
        head += "const h = new lib.Client();\n"
        name = "h." + call.split(".")[1]
    elif call.startswith(("createConnection().", "createPool().", "Pool().", "Request().", "Database().", "open().")):
        made, method = call.split(".")
        head += "const h = %slib.%s();\n" % ("new " if made[0].isupper() else "await ", made[:-2])
        name = "h." + method
    elif call.startswith("verbose()."):
        head = "const lib = require('%s').verbose();\nconst h = new lib.Database('f');\n" % package
        name = "h." + call.split(".")[-1]
    elif call.startswith("()()."):
        head = "const lib = require('%s')();\nconst h = lib('postgres://db');\n" % package
        name = "h." + call.split(".")[-1]
    elif call.startswith("()."):
        head += "const h = new lib('f');\n"
        name = "h." + call.split(".")[-1]
    elif call:
        name = "lib." + call

    def with_(value):
        return "%s(%s)" % (name, ", ".join(ARGS[:at] + [value]))

    return head, with_("v"), with_("'fixed'")


class JsSpecs(unittest.TestCase):
    def test_every_copied_record(self):
        with open(jf.SPEC_FILE, encoding="utf-8") as f:
            records = [r for r in json.load(f)["specs"] if r.get("file")]
        self.assertTrue(records)
        for r in records:
            head, bad, good = js_case(r)
            with self.subTest(package=r["package"], call=r["call"]):
                self.assertIn(r["class"], js(head, bad))
                self.assertEqual(js(head, good), [])

    def test_an_object_of_text_and_values_is_left_alone(self):
        head = "const {Pool} = require('pg');\nconst p = new Pool();\n"
        self.assertIn("sqli", js(head, "p.query(v)"))
        self.assertEqual(js(head, "p.query({text: 'select $1', values: [v]})"), [])

    def test_only_request_input_counts(self):
        text = "const rimraf = require('rimraf');\nexports.wipe = function (dir) { rimraf(dir); };\n"
        self.assertEqual(list(jf.check_file("a.js", text)), [])


class JsSources(unittest.TestCase):
    def pair(self, head, handler, bad, good):
        text = head + handler
        self.assertIn("code", [r for r, _, _ in jf.check_file("a.js", text % bad)], bad)
        self.assertEqual([r for r, _, _ in jf.check_file("a.js", text % good)], [], good)

    def test_koa(self):
        head, handler = "const Router = require('@koa/router');\n", "router.get('/b', async (ctx) => { eval(%s); });\n"
        for bad in ("ctx.href", "ctx.request.href", "ctx.request.url", "ctx.request.originalUrl", "ctx.request.get('x')"):
            self.pair(head, handler, bad, "ctx.state.x")

    def test_hapi(self):
        head, handler = "const Hapi = require('@hapi/hapi');\n", "server.route({handler: (request, h) => { eval(%s); }});\n"
        for bad in ("request.state.sid", "request.rawPayload"):
            self.pair(head, handler, bad, "request.auth.x")


def ruby(line):
    hits = rb.scan_text("class A\n  def a\n    %s\n  end\nend\n" % line)
    return {h[0] for h in hits}


class RubyModels(unittest.TestCase):
    def pair(self, rule, bad, good):
        with self.subTest(bad=bad):
            self.assertIn(rule, ruby(bad))
            self.assertNotIn(rule, ruby(good))

    def test_request_sources(self):
        for part in ("parameters['a']", "filtered_parameters['a']", "original_url", "original_fullpath", "authorization", "content_type",
                     "media_type", "accept", "accept_language", "accept_encoding", "body_stream.read", "get_header('HTTP_X_A')",
                     "fetch_header('HTTP_X_A')"):
            self.pair("command", 'system("x #{request.%s}")' % part, 'system("x #{settings.%s}")' % part)
        self.pair("command", 'system("x #{request.get_header(\'HTTP_X_A\')}")', 'system("x #{request.get_header(\'SERVER_NAME\')}")')
        self.pair("command", 'system("x #{request.env[\'HTTP_X_A\']}")', 'system("x #{request.env[\'SERVER_NAME\']}")')

    def test_command_sinks(self):
        for call in ("Process.exec", "Open4.open4", "Open4.popen4", "Open4.spawn", "Open4.popen4ext", "POSIX::Spawn.spawn",
                     "POSIX::Spawn.fspawn", "POSIX::Spawn.popen4", "POSIX::Spawn.pspawn", "POSIX::Spawn.system", "POSIX::Spawn._pspawn",
                     "POSIX::Spawn::Child.new", "POSIX::Spawn::Child.build", "Terrapin::CommandLine.new"):
            self.pair("command", '%s("x #{params[:a]}")' % call, '%s("x")' % call)

    def test_sql_sinks(self):
        for call in ("db.execute_ddl", "db.execute_dui", "db.execute_insert", "db.execute2", "db.execute_batch", "db.execute_batch2",
                     "db.with_sql", "db.with_sql_all", "db.with_sql_delete", "db.with_sql_each", "db.with_sql_first", "db.with_sql_insert",
                     "db.with_sql_single_value", "db.with_sql_update", "db.fetch_rows", "db.get_first_row", "db.get_first_value",
                     "conn.async_exec_params", "db.exec_insert", "User.rewhere", "User.reselect", "DB.run", "DB.fetch",
                     "connection.insert", "connection.update", "connection.delete", "connection.create"):
            self.pair("sql", '%s("x = \'#{params[:a]}\'")' % call, '%s("x = ?", params[:a])' % call)
        self.assertNotIn("sql", ruby('Rails.cache.fetch("user_#{params[:id]}")'))

    def test_sanitisers(self):
        for call in ("Mysql2::Client.escape", "SQLite3::Database.quote"):
            self.pair("sql", 'db.execute("x = \'#{params[:a]}\'")', 'db.execute("x = \'#{%s(params[:a])}\'")' % call)
        self.pair("xss", "x = params[:a].html_safe", "x = html_escape_once(params[:a]).html_safe")

    def test_outgoing_requests(self):
        for call in ("HTTPClient.get", "HTTPClient.new.get_content", "HTTPClient.new.post_content", "Net::HTTP.new", "Faraday.new",
                     "Faraday::Connection.new", "Faraday.put", "Faraday.patch", "Faraday.delete", "Faraday.head", "Excon.head",
                     "Excon.delete", "Excon.put", "Excon.patch", "Excon.options", "Excon.trace", "Excon.request", "Excon::Connection.new",
                     "Typhoeus::Request.new", "OpenURI.open_uri"):
            self.pair("ssrf", "%s(params[:u])" % call, "%s('https://example.com/')" % call)
        for call in ("RestClient::Request.execute", "RestClient::Request.new"):
            self.pair("ssrf", "%s(method: :get, url: params[:u])" % call,
                      "%s(method: :get, url: 'https://example.com/', payload: params[:u])" % call)


if __name__ == "__main__":
    unittest.main()
