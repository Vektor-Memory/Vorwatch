#!/usr/bin/env python3
"""round 20 (part b): silent passes of vorwatch-ci --fail-on HIGH, each with its safe twin. Synthetic, offline.
C#: Dapper's conn.Query/Execute with request text, BinaryFormatter.Deserialize under any variable name (and of
Request.Body), XmlDocument given an XmlUrlResolver or DTDs turned on. C++: "ping " + host with a std::string host,
std::getline(std::cin, s), std::system in a header. vorwatch-ci --changed: a submodule that was added or moved to
another commit was skipped without a word."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def env_for(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env["HOME"] = home
    return env


def gate(files):
    """{name: exit code} of vorwatch-ci --fail-on HIGH, one folder per file"""
    out = {}
    with tempfile.TemporaryDirectory() as d:
        for i, (name, text) in enumerate(files.items()):
            src = os.path.join(d, "s%d" % i)
            os.mkdir(src)
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
            out[name] = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                                        "--out", os.path.join(d, "o%d" % i)], env=env_for(d), capture_output=True, text=True,
                                       timeout=300).returncode
    return out


CS = "using Microsoft.AspNetCore.Mvc;\nusing System.Data;\nusing Dapper;\nusing System.Xml;\nusing System.Runtime.Serialization.Formatters.Binary;\n" \
     "namespace App {\npublic class C : Controller {\n    private readonly IDbConnection _conn;\n    [HttpGet(\"/x\")]\n" \
     "    public IActionResult X(string q) {\n%s\n        return Ok();\n    }\n}}\n"
CPP = "#include <string>\n#include <iostream>\n#include <cstdlib>\nint main() {\n    std::string h;\n%s\n    return 0;\n}\n"

BAD = {
    "Dapper.cs": CS % "        var r = _conn.Query<Order>($\"SELECT * FROM Orders WHERE Customer = '{q}'\");",
    "DapperExec.cs": CS % "        _conn.Execute(\"DELETE FROM T WHERE Name = '\" + q + \"'\");",
    "Formatter.cs": CS % "        var bf = new BinaryFormatter();\n        var o = bf.Deserialize(Request.Body);",
    "Handler.cs": "using System.Web;\nusing System.Runtime.Serialization.Formatters.Binary;\npublic class H : IHttpHandler {\n"
                  "    public void ProcessRequest(HttpContext context) {\n        var f = new BinaryFormatter();\n"
                  "        var o = f.Deserialize(context.Request.InputStream);\n    }\n    public bool IsReusable => false;\n}\n",
    "Xxe.cs": CS % "        var doc = new XmlDocument();\n        doc.XmlResolver = new XmlUrlResolver();\n        doc.LoadXml(q);",
    "XxeDtd.cs": CS % "        var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };\n        var r = XmlReader.Create(new System.IO.StringReader(q), s);",
    "concat.cpp": CPP % "    std::cin >> h;\n    std::string c = \"ping -c1 \" + h;\n    std::system(c.c_str());",
    "getline.cpp": CPP % "    std::getline(std::cin, h);\n    auto c = \"nslookup \" + h;\n    system(c.c_str());",
    "run.hpp": "#include <cstdlib>\ninline void run() { char *q = getenv(\"QUERY_STRING\"); std::system(q); }\n",
}
SAFE = {
    "Dapper.cs": CS % "        var r = _conn.Query<Order>(\"SELECT * FROM Orders WHERE Customer = @q\", new { q });\n"
                      "        _conn.Execute(\"UPDATE T SET N = N + 1 WHERE Name = @q\", new { q });",
    "Json.cs": CS % "        var item = System.Text.Json.JsonSerializer.Deserialize<Item>(Request.Body);\n"
                    "        var serializer = new System.Xml.Serialization.XmlSerializer(typeof(Item));\n"
                    "        var x = serializer.Deserialize(Request.Body);",
    "Xml.cs": CS % "        var doc = new XmlDocument();\n        doc.XmlResolver = null;\n"
                   "        var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };\n        doc.LoadXml(q);",
    "concat.cpp": CPP % "    std::getline(std::cin, h);\n    std::cout << \"host: \" + h << std::endl;\n    std::system(\"uptime\");",
}


class Gate(unittest.TestCase):
    def test_bad_fail(self):
        got = gate(BAD)
        self.assertEqual({k: v for k, v in got.items() if v != 1}, {})

    def test_safe_pass(self):
        got = gate(SAFE)
        self.assertEqual({k: v for k, v in got.items() if v != 0}, {})


class ChangedSubmodule(unittest.TestCase):
    def test_added_submodule_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            g = ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "protocol.file.allow=always"]
            env = env_for(d)
            lib, top = os.path.join(d, "lib"), os.path.join(d, "top")
            for p in (lib, top):
                os.mkdir(p)
                subprocess.run(g + ["init", "-q", p], check=True, env=env)
            with open(os.path.join(lib, "a.py"), "w") as f:
                f.write("import os\nfrom flask import request\ndef f():\n    os.system('ls ' + request.args['d'])\n")
            subprocess.run(g + ["-C", lib, "add", "-A"], check=True, env=env)
            subprocess.run(g + ["-C", lib, "commit", "-qm", "1"], check=True, env=env)
            with open(os.path.join(top, "main.py"), "w") as f:
                f.write("x = 1\n")
            subprocess.run(g + ["-C", top, "add", "-A"], check=True, env=env)
            subprocess.run(g + ["-C", top, "commit", "-qm", "1"], check=True, env=env)
            subprocess.run(g + ["-C", top, "submodule", "add", "-q", lib, "lib"], check=True, env=env, capture_output=True)
            subprocess.run(g + ["-C", top, "commit", "-qm", "sub"], check=True, env=env)
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), top, "--fail-on", "HIGH", "--changed",
                                "--out", os.path.join(d, "o")], env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 1, r.stdout[-2000:])


if __name__ == "__main__":
    unittest.main()
