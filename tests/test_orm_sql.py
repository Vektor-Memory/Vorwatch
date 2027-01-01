"""ORM SQL shapes: request input built into SQL is flagged; parameterised forms stay quiet. python -I test_orm_sql.py"""
import importlib.machinery, importlib.util, os, sys, tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
loader = importlib.machinery.SourceFileLoader("cr", os.path.join(HERE, "..", "bin", "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("cr", loader))
loader.exec_module(cr)

HEAD = "from django.http import HttpResponse\nfrom app.models import User\ndef v(request):\n    name = request.GET['name']\n"
CASES = [
    ("django extra where % bad", "sqli", HEAD + "    qs = User.objects.extra(where=[\"name = '%s'\" % name])\n    return HttpResponse(str(qs))\n", True),
    ("django extra where f-string bad", "sqli", HEAD + "    qs = User.objects.extra(where=[f\"name = '{name}'\"])\n    return HttpResponse(str(qs))\n", True),
    ("django extra params clean", "sqli", HEAD + "    qs = User.objects.extra(where=['name = %s'], params=[name])\n    return HttpResponse(str(qs))\n", False),
    ("django RawSQL bad", "sqli", HEAD + "    from django.db.models.expressions import RawSQL\n    qs = User.objects.annotate(x=RawSQL(\"select '%s'\" % name, []))\n    return HttpResponse(str(qs))\n", True),
    ("django RawSQL params clean", "sqli", HEAD + "    from django.db.models.expressions import RawSQL\n    qs = User.objects.annotate(x=RawSQL(\"select %s\", [name]))\n    return HttpResponse(str(qs))\n", False),
]
bad = 0
for label, rule, text, want in CASES:
    d = tempfile.mkdtemp(prefix="vw-orm-")
    path = os.path.join(d, "views.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    got = rule in {r for r, _, _ in cr.check_file(path, text)}
    ok = got == want
    bad += not ok
    print("%-4s %s" % ("ok" if ok else "FAIL", label))
print("failures:", bad)
sys.exit(1 if bad else 0)
