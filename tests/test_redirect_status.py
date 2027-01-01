#!/usr/bin/env python3
"""res.redirect(status, url) and res.location(url): input is reported, fixed paths stay quiet"""
import importlib.machinery, importlib.util, os, sys

sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-coderules")
loader = importlib.machinery.SourceFileLoader("coderules", path)
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("coderules", loader))
sys.modules["coderules"] = cr
loader.exec_module(cr)


def rules(call):
    return {r for r, _, _ in cr.check_file("a.js", "app.get('/r', (req, res) => { %s; });\n" % call)}


for call in ("res.redirect(301, req.query.u)", "res.redirect(302, req.body.next)", "res.location(req.query.u)"):
    assert "redirect" in rules(call), call
for call in ("res.redirect(301, '/home')", "res.location('/home')", "res.redirect(302, req.query.a ? '/a' : '/b')"):
    assert "redirect" not in rules(call), call
print("redirect status tests passed")
