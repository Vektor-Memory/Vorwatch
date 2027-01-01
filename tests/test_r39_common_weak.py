#!/usr/bin/env python3
"""Weak password hashes, predictable secrets, cookie flags, open CORS, mass assignment: each flaw with its safe twin."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


cr = load("vorwatch-coderules")

TWINS = [
    ("js", "weakpass", "crypto.createHash('sha256').update(user.password)", "crypto.createHash('sha256').update(fileBytes)"),
    ("py", "weakpass", "h = hashlib.sha256(password.encode())", "h = hashlib.sha256(blob)"),
    ("php", "weakpass", "$h = md5($password);", "$h = password_hash($password, PASSWORD_BCRYPT);"),
    ("ruby", "weakpass", "h = Digest::SHA256.hexdigest(password)", "h = BCrypt::Password.create(password)"),
    ("java", "weakpass", "String h = DigestUtils.sha256Hex(password);", "String h = encoder.encode(password);"),
    ("js", "weakrand-maybe", "out += set[Math.floor(Math.random() * set.length)];", "out += set[crypto.randomInt(set.length)];"),
    ("js", "weakrand-maybe", "function generateId() {\n  return Math.random() * 1e9;\n}", "function generateId() {\n  return crypto.randomUUID();\n}"),
    ("php", "weakrand", "$reset_token = md5(uniqid());", "$reset_token = bin2hex(random_bytes(16));"),
    ("ruby", "weakrand", "token = rand(10**8).to_s", "token = SecureRandom.hex(16)"),
    ("java", "weakrand", "long token = new Random().nextLong();", "long token = new SecureRandom().nextLong();"),
    ("js", "securecookie-maybe", "res.cookie('sid', v, { httpOnly: false });", "res.cookie('sid', v, { httpOnly: true });"),
    ("py", "securecookie-maybe", "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"),
    ("php", "securecookie-maybe", "ini_set('session.cookie_httponly', 0);", "ini_set('session.cookie_httponly', 1);"),
    ("ruby", "securecookie-maybe", "cookies[:sid] = { value: v, secure: false }", "cookies[:sid] = { value: v, secure: true }"),
    ("js", "cors", "app.use(cors({ origin: true, credentials: true }));", "app.use(cors({ origin: 'https://a.example', credentials: true }));"),
    ("js", "cors", "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\nres.setHeader('Access-Control-Allow-Credentials', 'true');",
     "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);"),
    ("py", "cors", "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True", "CORS_ALLOW_ALL_ORIGINS = True"),
    ("php", "cors", "header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\nheader('Access-Control-Allow-Credentials: true');",
     "header('Access-Control-Allow-Origin: https://a.example');\nheader('Access-Control-Allow-Credentials: true');"),
    ("ruby", "cors", "origins '*'\nresource '*', credentials: true", "origins '*'\nresource '*', headers: :any"),
    ("js", "massassign-maybe", "await User.create(req.body);", "await User.create({ name: req.body.name });"),
    ("py", "massassign", "User.objects.create(**request.POST)", "User.objects.create(name=request.POST['name'])"),
    ("php", "massassign", "User::create($request->all());", "User::create($request->validated());"),
    ("php", "massassign-maybe", "protected $guarded = [];", "protected $guarded = ['role'];"),
    ("ruby", "massassign", "User.new(params.require(:user).permit!)", "User.new(params.require(:user).permit(:name))"),
]


class CommonWeak(unittest.TestCase):
    def test_twins(self):
        for lang, rule, bad, good in TWINS:
            with self.subTest(lang=lang, rule=rule, code=bad):
                self.assertIn(rule, [r for r, _ in cr.common_weak(bad, lang)])
                self.assertNotIn(rule, [r for r, _ in cr.common_weak(good, lang)])

    def test_maybe_rules_are_extra(self):
        for rule in ("weakrand", "securecookie", "massassign"):
            self.assertEqual(cr.tier("a.js", 1, "x [web-%s-maybe]" % rule, ["x"]), "extra")

    def test_long_lines_are_quick(self):
        import time
        start = time.time()
        for lang in cr.COMMON_WEAK:
            cr.common_weak(("token = " * 60 + "\n") * 3000 + ("a$" * 249 + "\n") * 3000, lang)
        self.assertLess(time.time() - start, 30)


if __name__ == "__main__":
    unittest.main()
