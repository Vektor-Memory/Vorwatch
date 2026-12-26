#!/usr/bin/env python3
"""vorwatch-langrules: every rule of every language has a vulnerable and a safe sample; comments and strings are read."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


g = load("vorwatch-langrules")
FAILED = []
COUNT = [0]


def check(name, ok):
    COUNT[0] += 1
    if not ok:
        FAILED.append(name)
        print("FAIL", name)


HEAD = {"objc": "#import <Foundation/Foundation.h>\n", "apex": "public class A {\n"}
ORDINARY = {"sql": "-- ", "vbnet": "' ", "vbscript": "' ", "asp": "' ", "batch": "REM ", "lua": "-- ", "haskell": "-- ",
            "erlang": "% ", "clojure": "; ", "ocaml": None, "pascal": "// ", "cfml": "// "}
for lang in g.LANGS:
    check(lang + " has rules", bool(g.RULES.get(lang)))
    head = HEAD.get(lang, "")
    for rule, _, _, _, bad, good in g.RULES[lang]:
        check("%s %s vulnerable" % (lang, rule), rule in {r for r, _ in g.scan(head + bad, lang)})
        check("%s %s safe" % (lang, rule), rule not in {r for r, _ in g.scan(head + good, lang)})
        mark = ORDINARY.get(lang, "// " if "//" in g.LANGS[lang][2] else "# ")
        commented = "(* %s *)" % bad if mark is None else mark + bad
        check("%s %s commented out" % (lang, rule), rule not in {r for r, _ in g.scan(head + commented, lang)})
    if lang != "sql":
        check(lang + " secret", "hardcoded-secret" in {r for r, _ in g.scan(head + g.SECRET_BAD, lang)})
        check(lang + " placeholder", not g.scan(head + g.SECRET_GOOD, lang))
    for ext in g.LANGS[lang][1]:
        check("ending " + ext, g.lang_of("x" + ext.upper()) == lang)

check("self test", g.self_test() is None)
check("code inside a string", not g.scan("msg = \"never call eval(parse(text = x)) here\"", "r"))
check("block comment", not g.scan("/*\n new ObjectInputStream(s)\n*/", "groovy"))
check("line after block comment", g.scan("<# doc #>\nInvoke-Expression $x", "powershell") == {("code", 2)})
check("comment mark inside a string", ("code", 1) in g.scan("$u = 'a#b'; Invoke-Expression $u", "powershell"))
check("matlab is not objective-c", not g.scan("system(cmd)", "objc"))
check("checksum is not a password", not g.scan("def etag = body.md5()", "groovy"))
check("coverage is over 40", len(g.DATA_FLOW) + len(g.PATTERN_OLD) + len(g.LANGS) >= 40)
check("coverage says which is which", "pattern rules" in g.coverage() and "data-flow" in g.coverage())

# through the scanner itself
more = load("vorwatch-coderules-more")
check("scanner self test", more.self_test() is None)
check("scanner language", more.lang_of("a/b.ps1") == "powershell" and more.lang_of("a.kt") == "kotlin")
check("scanner lines", more.scan_text("Invoke-Expression $x", "powershell") == {("code", 1)})
check("scanner wording", "value" in more.info("powershell", "code")[1] and "request" in more.info("kotlin", "code")[1])
explain = load("vorwatch-explain")
for rule in g.INFO:
    check("explain " + rule, explain.find("perl-" + rule) is not None)

print("%d checks, %d failed" % (COUNT[0], len(FAILED)))
sys.exit(1 if FAILED else 0)
