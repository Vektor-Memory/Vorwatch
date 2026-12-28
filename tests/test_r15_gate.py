"""Round 15 (gate): holes and false alarms of vorwatch ci --fail-on HIGH at 42f083b, each as a pair."""
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_ci import ci  # noqa: E402

failed = []
FL = "from flask import Flask, request\nimport jinja2\napp = Flask(__name__)\n@app.route('/a')\ndef a():\n"
J = ("import org.springframework.web.bind.annotation.*;\n@RestController\npublic class A {\n@GetMapping(\"/a\")\n"
     "public String a(@RequestParam String q) throws Exception {\n%s\nreturn \"\";\n}\n}\n")
SPEL = "new org.springframework.expression.spel.standard.SpelExpressionParser().parseExpression(%s).getValue();"
CASES = [
    ("jinja from_string", "a.py", FL + " return jinja2.Environment().from_string('hi ' + request.args['n']).render()\n",
     FL + " return jinja2.Environment(autoescape=True).from_string('hi {{n}}').render(n=request.args['n'])\n"),
    ("jinja Template", "a.py", FL + " return jinja2.Template(request.args['n']).render()\n",
     FL + " return jinja2.Template('{{n}}', autoescape=True).render(n=request.args['n'])\n"),
    ("SpEL on a new parser", "A.java", J % (SPEL % "q"), J % (SPEL % '"1+1"')),
    ("unserialize", "a.php", "<?php\n$o = unserialize($_COOKIE['s'], ['allowed_classes' => true]);\n",
     "<?php\n$o = unserialize($_COOKIE['s'], ['allowed_classes' => false]);\n"),
    ("exec argv", "A.java", J % 'Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping " + q});',
     J % 'Runtime.getRuntime().exec(new String[]{"ping", q});'),
    ("ProcessBuilder argv", "A.java", J % 'new ProcessBuilder("bash", "-c", q).start();',
     J % 'new ProcessBuilder("ping", q).start();'),
]
for name, path, bad, good in CASES:
    for what, text, want in (("found", bad, 1), ("quiet", good, 0)):
        code, found, log = ci({path: text})
        ok = code == want
        print("%s  %s: %s" % ("ok  " if ok else "FAIL", name, what))
        if not ok:
            failed.append(name)
            print("      " + str((code, found, log))[:600])
sys.exit(1 if failed else 0)
