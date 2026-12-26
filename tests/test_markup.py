"""The markup rules (vorwatch-markup) find unescaped output, and everything they find is extra tier."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("t" + name.replace("-", ""), os.path.join(BIN, "vorwatch-" + name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


markup, more, cr, js = load("markup"), load("coderules-more"), load("coderules"), load("jsflow")


class Markup(unittest.TestCase):
    def test_planted_and_clean(self):
        self.assertIsNone(markup.self_test())
        for path, bad, _ in markup.SAMPLES:
            self.assertEqual({r for r, _ in markup.scan(bad, path)}, {"xss-maybe"}, path)

    def test_templates_and_followed_files_are_extra_tier(self):
        with tempfile.TemporaryDirectory() as root:
            for path, bad, _ in markup.SAMPLES:
                lang = more.LANGS.get(os.path.splitext(path)[1])
                if not lang:
                    continue
                full = os.path.join(root, path)
                lines = more.scan_text(bad, lang, [])
                if lang in more.FOLLOWERS:
                    found = more.Followed(more.FOLLOWERS[lang][0]).findings(root, full, bad, lines, lang)
                else:
                    found = [(full, n, more.INFO[r][0], "%s [%s-%s]" % (more.INFO[r][1], lang, r)) for r, n in lines]
                mine = [f for f in found if "markup-xss" in f[3]]
                # where the follower already speaks of the line (Go here), the markup rule stays silent
                self.assertTrue(mine or any("xss" in f[3] for f in found), path)
                for f in mine:
                    self.assertEqual(cr.tier(full, f[1], f[3], bad.split("\n")), "extra", path)

    def test_javascript_is_extra_tier(self):
        found = [x for x in js.check_file("a.js", "el.innerHTML = `<b>${name}</b>`;") if "markup" in x[1]]
        self.assertTrue(found)
        for rule, detail, _ in found:
            self.assertTrue(js.is_extra(rule, detail))
            self.assertIn(js.EXTRA_MARK, js.message(rule, detail)[0])


if __name__ == "__main__":
    unittest.main()
