#!/usr/bin/env python3
"""vorwatch-ci must not call a normal C# console app (top-level statements) incomplete."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
CASES = {
    "local-function": "using Microsoft.AspNetCore.Mvc;\npublic class A : ControllerBase\n{\n    [HttpGet]\n    public string F([FromQuery] string q)\n    {\n        int Two() => 2;\n        return q + Two();\n    }\n}\n",
    "one-call": 'Console.WriteLine("Hello, World!");\n',
    "with-using": 'using System;\n\n// greeting\nvar name = args.Length > 0 ? args[0] : "x";\nConsole.WriteLine($"Hello {name}");\n',
    "control": 'using System;\nif (args.Length > 0)\n{\n    Console.WriteLine(1);\n}\nstring line = Console.ReadLine();\n'
               'static int Two() { return 2; }\nrecord P(int X);\n',
}
failed = 0
for name, code in CASES.items():
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        with open(os.path.join(repo, "Program.cs"), "w", encoding="utf-8") as f:
            f.write(code)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-ci"), repo, "--out", os.path.join(tmp, "out")],
                           capture_output=True, text=True, errors="replace", timeout=600)
        if r.returncode != 0:
            failed += 1
            print("FAIL %s: exit %d\n%s" % (name, r.returncode, r.stdout[-2000:]))
        else:
            print("ok " + name)
sys.exit(1 if failed else 0)
