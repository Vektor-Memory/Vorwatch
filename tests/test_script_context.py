#!/usr/bin/env python3
"""Made-up flawed snippets and their safe twins: an HTML escaper inside a script, a PHP string over several lines,
a field's value found from a plain name and put back as markup, preg_quote without the pattern's delimiter."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php, js = load("vorwatch-phpflow"), load("vorwatch-jsflow")

PHP = (
    ("xss", "<?php\necho \"<script>\nlocation='\" . htmlspecialchars($_GET['next']) . \"';\n</script>\";\n",
     "<?php\necho \"<script>\nlocation=\" . json_encode($_GET['next']) . \";\n</script>\";\n"),
    ("xss", "<script>var q = '<?= htmlentities($_GET['q']) ?>';</script>\n",
     "<script>var q = '<?= htmlentities($_GET['q'], ENT_QUOTES) ?>';</script>\n"),
    ("xss", "<a onclick=\"go('<?php echo htmlspecialchars($_GET['n'], ENT_QUOTES); ?>')\">x</a>\n",
     "<a title=\"<?php echo htmlspecialchars($_GET['n'], ENT_QUOTES); ?>\">x</a>\n"),
    ("xss", "<?php\necho \"<p>\nName: \" . $_GET['n'] . \"\n</p>\";\n",
     "<?php\necho \"<p>\nName: \" . htmlspecialchars($_GET['n']) . \"\n</p>\";\n"),
    ("code-maybe", "<?php\nfunction fill($name, $v, $q) {\n    return preg_replace('/:' . preg_quote($name) . '\\b/', $v, $q);\n}\n",
     "<?php\nfunction fill($name, $v, $q) {\n    return preg_replace('/:' . preg_quote($name, '/') . '\\b/', $v, $q);\n}\n"),
)
JS = (
    ("function save(form) {\n  var row = $('#r');\n  items.find('.id').html(form.find('.name').val());\n}\n",
     "function save(form) {\n  var row = $('#r');\n  items.find('.id').text(form.find('.name').val());\n}\n"),
)


def main():
    bad = []
    for rule, flawed, safe in PHP:
        if rule not in {r for r, _ in php.scan_text(flawed)}:
            bad.append("missed: " + flawed)
        if php.scan_text(safe):
            bad.append("flagged the safe twin: %s %s" % (safe, php.scan_text(safe)))
    for flawed, safe in JS:
        for text, want in ((flawed, True), (safe, False)):
            found = [x for x in js.check_file("page.js", text) if x[0] == "xss"]
            if bool(found) != want:
                bad.append("%s: %s %s" % ("missed" if want else "flagged the safe twin", text, found))
    print("\n".join(bad) if bad else "%d pairs ok" % (len(PHP) + len(JS)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
