"""r30 wb: a name re-declared in many functions made the JavaScript follower cubic (jQuery plugins with $.extend)."""
import importlib.machinery
import importlib.util
import os
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_l = importlib.machinery.SourceFileLoader("jsflow_r30", os.path.join(HERE, "..", "bin", "vorwatch-jsflow"))
js = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow_r30", _l))
_l.exec_module(js)


class Plugins(unittest.TestCase):
    def test_many_plugins_with_extend_are_quick(self):
        # 1000 safe plugins, about 60 KB: took over 30 s (the scan's limit for one file, so the gate said INCOMPLETE)
        code = "const express=require('express');\n" + "".join(
            "$.fn.p%d=function(o){o=$.extend({},o);$(this).html(o.t%d)};\n" % (i, i) for i in range(1000))
        t = time.monotonic()
        rows = list(js.check_file("plugins.js", code))
        self.assertLess(time.monotonic() - t, 8)
        self.assertFalse([r for r in rows if r[0] == "partial"])

    def test_plugin_finding_unchanged(self):
        code = "$.fn.tip=function(o){$(this).html(o.title)};\n"
        self.assertEqual([r[:2] for r in js.check_file("a.js", code)], [("xss", "jQuery?")])


if __name__ == "__main__":
    unittest.main()
