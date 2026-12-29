"""Java: Groovy and OGNL text that is run, and Spring bodies sent as HTML, each with its safe twin."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("j", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-javaflow"))
j = importlib.util.module_from_spec(importlib.util.spec_from_loader("j", _l))
_l.exec_module(j)

H = ('@RestController\npublic class C {\n  @GetMapping("/x")\n  public Object h(@RequestParam String a) throws Exception {\n'
     '    %s\n  }\n}\n')
CASES = (
    ("command", 'return new GroovyShell().evaluate(a);', 'return new GroovyShell().evaluate("1+1");'),
    ("command", 'return Ognl.getValue(a, root);', 'return Ognl.getValue("name", a);'),
    ("xss", 'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>" + a + "</p>");',
     'return ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).body("<p>" + a + "</p>");'),
    ("xss", 'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>" + a + "</p>");',
     'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>" + HtmlUtils.htmlEscape(a) + "</p>");'),
)


def scan(code):
    with tempfile.TemporaryDirectory() as top:
        path = os.path.join(top, "C.java")
        with open(path, "w", encoding="utf-8") as f:
            f.write(H % code)
        return [x[0] for x in j.scan_file(path, top) or ()]


failed = ["missed %s: %s" % (r, bad) for r, bad, _ in CASES if r not in scan(bad)]
failed += ["flagged %s: %s" % (scan(good), good) for _, _, good in CASES if scan(good)]
assert not failed, "\n".join(failed)
print("ok  java sinks (%d pairs)" % len(CASES))
