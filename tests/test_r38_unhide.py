#!/usr/bin/env python3
"""Quieting rules that hid real flaws: each must be reported, and the twin that is shown to be safe stays quiet.
KNOWN lists safe code that is flagged on purpose: the checker does not read enough to clear it."""
import os
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def found(tool, name, code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            f.write(code)
        p = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-" + tool), d], capture_output=True, text=True, errors="replace", timeout=120)
    return [l for l in p.stdout.splitlines() if not l.startswith("OK")]


def rust(body, sig='#[get("/f?<name>")]\nfn h(name: String)', top=""):
    return found("rsflow", "a.rs", "use rocket::get;\n%s\n%s -> std::io::Result<String> {\n%s\n}\n" % (top, sig, body))


READ = '    std::fs::read_to_string(format!("/srv/data/{}", name))'


def kotlin(body, top=""):
    return found("ktflow", "a.kt", 'fun Route.r() {\n%s  get("/f") {\n    val name = call.parameters["name"]!!\n%s\n    File("/srv/" + n).readText()\n  }\n}\n' % (top, body))


java = ('@RestController class A {\n  @GetMapping("/x") public String g(@RequestParam String name) throws Exception {\n%s\n    return "";\n  }\n}\n')
ruby = "class AController < ApplicationController\n  def qp\n    params.permit(:name)\n  end\n  def i\n    %s\n  end\nend\n"


class Unhide(unittest.TestCase):
    def test_bare_check_statement(self):
        for line in ("check(&name);", "validate_length(&name)?;", "ensure_dir(&name)?;"):
            self.assertTrue(rust("    %s\n%s" % (line, READ)), line)

    def test_function_named_safe(self):
        for call in ("safe_path", "validate_input"):
            self.assertTrue(rust("    let name = %s(&name);\n%s" % (call, READ)), call)

    def test_own_rocket_type(self):
        self.assertTrue(rust('    std::fs::read_to_string(format!("/srv/data/{}", name.0))', '#[get("/f/<name>")]\nfn h(name: FileName)'))

    def test_request_map_get(self):
        self.assertTrue(rust('    std::fs::read_to_string(format!("/srv/{}", data.query.get(name.as_str()).unwrap()))'))
        self.assertFalse(rust('    std::fs::read_to_string(format!("/srv/{}", st.map.get(name.as_str()).unwrap()))',
                              '#[get("/f?<name>")]\nfn h(name: String, st: &State<App>)'))

    def test_predicates(self):
        guard = "    if !%s { return Ok(String::new()); }\n" + READ
        for check in ("is_local(&name)", "RE.is_match(&name)"):
            self.assertTrue(rust(guard % check), check)
        self.assertTrue(rust(guard % "RE.is_match(&name)", top='static RE: Lazy<Regex> = Lazy::new(|| Regex::new("[a-z]+").unwrap());'))
        self.assertFalse(rust(guard % "RE.is_match(&name)", top='static RE: Lazy<Regex> = Lazy::new(|| Regex::new("^[a-z0-9_-]+$").unwrap());'))
        self.assertFalse(rust(guard % "is_local(&name)",
                              top="fn is_local(p: &str) -> bool { p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') }"))

    def test_takeif_request_list(self):
        self.assertTrue(kotlin('    val safeList = call.parameters.getAll("a")!!\n    val n = name.takeIf { it in safeList }'))
        self.assertFalse(kotlin("    val n = name.takeIf { it in safeList }", '  val safeList = listOf("a", "b")\n'))

    def test_php_variable_key(self):
        self.assertTrue(found("phpflow", "a.php", '<?php\n$a = ["x"=>$_GET["v"]];\n$a[$_GET["k"]] = 1;\nforeach ($a as $k => $v) { echo $k; }\n'))

    def test_python_name_keeps_dotdot(self):
        self.assertTrue(found("taint", "a.py", "from flask import request\nfrom pathlib import Path\n@app.route('/f')\ndef f():\n"
                              "    n = Path(request.args['n']).name\n    open('/srv/d/' + n + '/passwd')\n"))

    def test_java_getname_keeps_dotdot(self):
        self.assertTrue(found("javaflow", "A.java", java % '    new FileInputStream("/srv/" + new File(name).getName() + "/passwd");'))

    def test_ruby_permit_from_a_method(self):
        self.assertTrue(found("rbflow", "a_controller.rb", ruby % "User.where(qp)"))


class Known(unittest.TestCase):
    """safe, and flagged all the same"""
    @unittest.expectedFailure
    def test_validator_that_returns_early(self):
        self.assertFalse(rust("    validate_name(&name)?;\n" + READ))

    @unittest.expectedFailure
    def test_pathlib_name_alone(self):
        self.assertFalse(found("taint", "a.py", "from flask import request\nfrom pathlib import Path\n@app.route('/f')\ndef f():\n"
                               "    open('/srv/d/' + Path(request.args['n']).name)\n"))

    @unittest.expectedFailure
    def test_java_getname_alone(self):
        self.assertFalse(found("javaflow", "A.java", java % '    new FileInputStream("/srv/" + new File(name).getName());'))

    @unittest.expectedFailure
    def test_ruby_permitted_conditions(self):
        self.assertFalse(found("rbflow", "a_controller.rb", ruby % "User.where(qp)"))


if __name__ == "__main__":
    unittest.main()
