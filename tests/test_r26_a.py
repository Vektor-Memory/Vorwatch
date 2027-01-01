#!/usr/bin/env python3
"""round 26 (part a): gate misses and false alarms. Synthetic, offline."""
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
    env["VORWATCH_OFFLINE"] = "true"
    return env


def gate(files):
    """(exit code, output) of vorwatch-ci --fail-on HIGH on one folder holding files {name: text}"""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.mkdir(src)
        for name, text in files.items():
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                            "--out", os.path.join(d, "o")], env=env_for(d), capture_output=True, text=True,
                           errors="replace", timeout=300)
        return r.returncode, r.stdout + r.stderr


VULNERABLE = {
    'chain': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nA = BASE = Path('/srv')\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h(request.args['n'])\n"),
    'tuple': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nBASE, X = Path('/srv'), 1\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h(request.args['n'])\n"),
    'ifb': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nimport os\nif os.name=='nt':\n    BASE = Path('c:/x')\nelse:\n    BASE = Path('/srv')\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h(request.args['n'])\n"),
    'ejs': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const ejs=require('ejs'); res.send(ejs['render'](req.query.t));\n});\n"),
    'nj': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const nunjucks=require('nunjucks'); res.send(new nunjucks.Environment().renderString(req.query.t));\n});\n"),
    'view': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n res.render(req.query.view);\n});\n"),
    'spring': ('C.java', 'import org.springframework.web.bind.annotation.*;\nimport org.springframework.stereotype.Controller;\n@Controller\npublic class C {\n  @GetMapping("/p")\n  public String p(@RequestParam String n) {\n    return "user/" + n;\n  }\n}\n'),
    'spring2': ('C.java', 'import org.springframework.web.bind.annotation.*;\nimport org.springframework.stereotype.Controller;\n@Controller\npublic class C {\n  @GetMapping("/p")\n  public String p(@RequestParam String n) {\n    return n;\n  }\n}\n'),
    'jack': ('J.java', 'import com.fasterxml.jackson.databind.ObjectMapper;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class J {\n  @PostMapping("/p")\n  public Object p(@RequestBody String b) throws Exception {\n    ObjectMapper m = new ObjectMapper();\n    m.enableDefaultTyping();\n    return m.readValue(b, Object.class);\n  }\n}\n'),
    'where': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n db.c.find({$where: 'this.a == ' + req.query.a});\n});\n"),
    'where2': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n db.c.find({$where: req.query.a});\n});\n"),
    'filter': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const m=require('mongoose'); User.find(req.body).then(r=>res.json(r));\n});\n"),
    'erb': ('a.rb', "require 'sinatra'\nget '/p' do\n  erb params[:t].to_sym\nend\n"),
    'cpp': ('a.cpp', '#include <sstream>\n#include <cstdlib>\nint main(int argc,char**argv){\n std::ostringstream o;\n o << "ping " << getenv("QUERY_STRING");\n system(o.str().c_str());\n}\n'),
    'go': ('a.go', 'package main\nimport ("net/http";"os/exec")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tc := r.URL.Query().Get("c"); exec.Command("sh", "-c", c).Run()\n}\n'),
}
SAFE = {
    'chain': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nA = BASE = Path('/srv')\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h('a.txt')\n"),
    'tuple': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nBASE, X = Path('/srv'), 1\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h('a.txt')\n"),
    'ifb': ('a.py', "from flask import Flask, request\nfrom pathlib import Path\napp = Flask(__name__)\nimport os\nif os.name=='nt':\n    BASE = Path('c:/x')\nelse:\n    BASE = Path('/srv')\ndef h(name):\n    return open(BASE / name).read()\n@app.get('/f')\ndef f():\n    return h('a.txt')\n"),
    'ejs': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const ejs=require('ejs'); res.send(ejs['render']('<p>hi</p>'));\n});\n"),
    'nj': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const nunjucks=require('nunjucks'); res.send(new nunjucks.Environment().renderString('<p>hi</p>'));\n});\n"),
    'view': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n res.render('home', {q: req.query.view});\n});\n"),
    'spring': ('C.java', 'import org.springframework.web.bind.annotation.*;\nimport org.springframework.stereotype.Controller;\n@Controller\npublic class C {\n  @GetMapping("/p")\n  public String p(@RequestParam String n) {\n    return "user/list";\n  }\n}\n'),
    'spring2': ('C.java', 'import org.springframework.web.bind.annotation.*;\nimport org.springframework.stereotype.Controller;\n@Controller\npublic class C {\n  @GetMapping("/p")\n  @org.springframework.web.bind.annotation.ResponseBody public String p(@RequestParam String n) {\n    return n;\n  }\n}\n'),
    'jack': ('J.java', 'import com.fasterxml.jackson.databind.ObjectMapper;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class J {\n  @PostMapping("/p")\n  public Object p(@RequestBody String b) throws Exception {\n    ObjectMapper m = new ObjectMapper();\n    return m.readValue(b, Object.class);\n  }\n}\n'),
    'where': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n db.c.find({$where: 'this.a == 1'});\n});\n"),
    'where2': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n db.c.find({a: String(req.query.a)});\n});\n"),
    'filter': ('a.js', "const express=require('express');const app=express();\napp.get('/p',(req,res)=>{\n const m=require('mongoose'); User.find({name: String(req.body.name)}).then(r=>res.json(r));\n});\n"),
    'erb': ('a.rb', "require 'sinatra'\nget '/p' do\n  erb :home\nend\n"),
    'cpp': ('a.cpp', '#include <sstream>\n#include <cstdlib>\nint main(int argc,char**argv){\n std::ostringstream o;\n o << "ping " << "localhost";\n system(o.str().c_str());\n}\n'),
    'go': ('a.go', 'package main\nimport ("net/http";"os/exec")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tc := r.URL.Query().Get("c"); exec.Command("ping", "localhost", c).Run()\n}\n'),
    'Fyaml': ('Y.java', 'import org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.constructor.SafeConstructor;\nimport org.yaml.snakeyaml.LoaderOptions;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Y {\n  @PostMapping("/p")\n  public Object p(@RequestBody String x) {\n    return new Yaml(new SafeConstructor(new LoaderOptions())).load(x);\n  }\n}\n'),
    'Fyaml2': ('Y.java', 'import org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.constructor.SafeConstructor;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Y {\n  @PostMapping("/p")\n  public Object p(@RequestBody String x) {\n    Yaml y = new Yaml(new SafeConstructor(new org.yaml.snakeyaml.LoaderOptions()));\n    return y.load(x);\n  }\n}\n'),
    'Fprops': ('P.java', 'import java.util.Properties;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class P {\n  @PostMapping("/p")\n  public Object p(@RequestBody String x) throws Exception {\n    Properties yaml = new Properties();\n    yaml.load(new java.io.StringReader(x));\n    return yaml.size();\n  }\n}\n'),
    'Fstrcspn': ('a.c', '#include <stdio.h>\n#include <string.h>\nint main(void){\n char buf[64];\n if(!fgets(buf,sizeof buf,stdin)) return 1;\n buf[strcspn(buf,"\\n")]=0;\n puts(buf);\n return 0;\n}\n'),
}


class Misses(unittest.TestCase):
    def test_vulnerable_fails(self):
        for key, (name, text) in VULNERABLE.items():
            with self.subTest(key):
                code, out = gate({name: text})
                self.assertEqual(code, 1, out[-1500:])

    def test_safe_passes(self):
        for key, (name, text) in SAFE.items():
            with self.subTest(key):
                code, out = gate({name: text})
                self.assertEqual(code, 0, out[-1500:])


if __name__ == "__main__":
    unittest.main()
