"""Markup read back from the page, jQuery plugin options, merges that reach Object.prototype and input followed into
other functions (CodeQL js/xss-through-dom, js/unsafe-jquery-plugin,
js/prototype-polluting-function): a vulnerable and a safe case for each."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("jsflow_dom", os.path.join(BIN, "vorwatch-jsflow"))
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow_dom", _l))
_l.exec_module(jf)


def found(rule, text):
    return [d for r, d, _ in jf.check_file("a.js", text) if r == rule]


def sure(rule, text):
    return [d for d in found(rule, text) if not d.endswith("?")]


class Page(unittest.TestCase):
    def test_plugin_options(self):
        plugin = "$.fn.tip = function (options) {\n  $(%s);\n};\n"
        self.assertTrue(found("xss", plugin % "options.target.box"))
        self.assertFalse(found("xss", "function f(options) {\n  $(document).find(options.target.box);\n}\n"))
        self.assertFalse(found("xss", plugin.replace("$(%s)", "$(document).find(%s)") % "options.target.box"))

    def test_text_read_from_the_page(self):
        for bad, good in (("$('#o').html($('#i').val());", "$('#o').text($('#i').val());"),
                          ("el.innerHTML = other.textContent;", "el.textContent = other.textContent;"),
                          ("$('#o').append($(this).attr('title'));", "$('#o').text($(this).attr('title'));")):
            with self.subTest(bad):
                self.assertTrue(found("xss", bad + "\n"))
                self.assertFalse(found("xss", good + "\n"))


class Merges(unittest.TestCase):
    MERGE = ("function extend() {\n  var out = arguments[0], from = arguments[1];\n  for (var key in from) {\n"
             "    %s\n    out[key] = extend(out[key] || {}, from[key]);\n  }\n  return out;\n}\n")
    STEP = ("function step(to, value, key) {\n  var old = to[key];\n  if (isObject(old)) merge(old, value);\n"
            "  else to[key] = value;\n}\n")

    def test_walk_after_else(self):
        walk = ("function set(o, path, val) {\n  var k = path.split('.');\n  for (var i = 0; i < k.length; i++) {\n"
                "    var p = k[i];\n%s    if (i === k.length - 1) o[p] = val;\n    else o = o[p] = o[p] || {};\n  }\n}\n")
        self.assertTrue(found("pollution", walk % ""))
        self.assertFalse(found("pollution", walk % "    if (p === '__proto__' || p === 'constructor') return;\n"))
        self.assertFalse(found("pollution", walk.replace("o = o[p] = o[p] || {}", "n[p] = 1") % ""))

    def test_guard_that_is_only_about_its_own_function(self):
        walk = ("function set(o, path, val) {\n  var keys = path.split('.'), i = 0;\n%s  while (i < keys.length) {\n    var next = keys[i++];\n"
                "    if (i === keys.length) o[next] = val;\n    else {\n      if (!(next in o)) o[next] = {};\n"
                "      o = o[next];\n    }\n  }\n}\n")
        other = "function list(x) {\n  var seen = Object.create(null);\n  return seen;\n}\n"
        self.assertTrue(found("pollution", walk % "" + other))
        self.assertFalse(found("pollution", walk % "  if (keys[0] in Object.prototype) return;\n" + other))
        self.assertFalse(found("pollution", walk % "" + "var bad = ['__proto__', 'constructor', 'prototype'];\n"))

    def test_merge_of_a_value_read_first(self):
        lib = ("function isPlain(o) {\n  var C = hasOwn.call(o, 'constructor') && o.constructor;\n  return !C;\n}\n"
               "function extend() {\n  var to = arguments[0], from = arguments[1], name, copy;\n  for (name in from) {\n"
               "    copy = from[name];\n%s    if (isPlain(copy)) to[name] = extend(clone, copy);\n  }\n  return to;\n}\n"
               "module.exports = extend; merge();\n")
        self.assertTrue(found("pollution", lib % ""))
        self.assertFalse(found("pollution", lib % "    if (name === '__proto__' || name === 'constructor') continue;\n"))
        self.assertFalse(found("pollution", (lib % "").replace("extend(clone, copy)", "extend(clone, null)")))

    def test_merge(self):
        self.assertTrue(found("pollution", self.MERGE % ""))
        self.assertTrue(found("pollution", self.MERGE % "if (key === '__proto__') continue;"))
        self.assertFalse(found("pollution", self.MERGE % "if (key === '__proto__' || key === 'constructor') continue;"))

    def test_step_of_a_merge(self):
        self.assertTrue(found("pollution", self.STEP))
        self.assertFalse(found("pollution", self.STEP.replace("merge(old, value)", "log(old, value)")))


class Across(unittest.TestCase):
    def test_generator_handler(self):
        text = "const fs = require('fs');\nmodule.exports = wrap(function* (req, res) {\n  fs.exists(%s);\n});\n"
        self.assertTrue(sure("pathtraver", text % "req.url"))
        self.assertFalse(found("pathtraver", text % "'/etc/app'"))

    def test_computed_member_function(self):
        text = ("const fs = require('fs');\nd[\"static\"] = function (p) {\n  fs.exists(p);\n};\n"
                "app.get('/a', (Request, Response) => {\n  d[\"static\"](%s);\n});\n")
        self.assertTrue(found("pathtraver", text % "Request.query.p"))
        self.assertFalse(found("pathtraver", text % "'x'"))


if __name__ == "__main__":
    unittest.main()
