#!/usr/bin/env python3
"""unclosed strings and comments are read in one pass; a PHP define() holding a secret is found. Values made here."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("hg_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


rules, secrets = load("vorwatch-coderules-more"), load("vorwatch-secrets2")
failed = []
for lang in sorted(rules.STRINGS):
    for piece in ('\\"', "\\'", "\\`", "/* ", '"\\', "'\\", 'r#"', '@"', '"""x', "`\\\n"):
        text = 'x = "' + piece * (200000 // len(piece))
        start = time.time()
        rules.strip_comments(text, lang)
        rules.mask(text.split("\n")[0], lang)
        if time.time() - start > 5:
            failed.append("%s %r took %.1f s" % (lang, piece, time.time() - start))
for lang, text, want in (("java", 'a("x//y"); // gone', 'a("x//y"); '), ("java", 'a = "open // kept', 'a = "open // kept'),
                         ("java", "a(); /* one\ntwo */ b();", "a(); \n b();")):
    if rules.strip_comments(text, lang) != want:
        failed.append("strip %r -> %r" % (text, rules.strip_comments(text, lang)))
for text, want in (('f("ab")', 'f("  ")'), ('f("ab', 'f("ab'), ('f("a\\"', 'f("a\\"'), ('f("a\\\\")', 'f("   ")')):
    if rules.mask(text, "java") != want:
        failed.append("mask %r -> %r" % (text, rules.mask(text, "java")))
value = "q7Rf-Lm2x" + "9TzKp4Wn"
if not secrets.find("config.php", "<?php\ndefine('API_SECRET', '%s');\n" % value):
    failed.append("define() secret missed")
for line in failed:
    print("FAIL", line)
print("%d failure(s)" % len(failed))
sys.exit(1 if failed else 0)
