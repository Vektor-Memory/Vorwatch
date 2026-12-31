"""qe-01: a fast hash beside a slow one, a Pwned Passwords check, a reset token or the working folder is not a weak password hash."""
#!/usr/bin/env python3
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
loader = importlib.machinery.SourceFileLoader("vorwatch_coderules", os.path.join(ROOT, "bin", "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cr)

FINE = [
    ("py", "pw = bcrypt.hashpw(base64.b64encode(hashlib.sha256(password.encode()).digest()), bcrypt.gensalt())"),
    ("js", "const h = await bcrypt.hash(crypto.createHash('sha256').update(password).digest('base64'), 12);"),
    ("php", "$h = password_hash(hash('sha256', $password, true), PASSWORD_BCRYPT);"),
    ("php", "$hash = strtoupper(sha1($password));\n$r = $http->get('https://api.pwnedpasswords.com/range/' . substr($hash, 0, 5));"),
    ("ruby", "sha = Digest::SHA1.hexdigest(password).upcase\nres = Net::HTTP.get(URI(\"https://api.pwnedpasswords.com/range/#{sha[0, 5]}\"))"),
    ("java", "String sha = DigestUtils.sha1Hex(password).toUpperCase();\nclient.get(\"https://api.pwnedpasswords.com/range/\" + sha.substring(0, 5));"),
    ("py", "digest = hashlib.sha256(password_reset_token.encode()).hexdigest()"),
    ("js", "const stored = crypto.createHash('sha256').update(passwordResetToken).digest('hex');"),
    ("ruby", "CACHE = File.join(Dir.tmpdir, Digest::MD5.hexdigest(Dir.pwd))"),
    ("php", "$pwd = getcwd();\n$key = md5($pwd);"),
    ("py", "h = hashlib.sha256(Path('/etc/passwd').read_bytes()).hexdigest()"),
]
STILL = [
    ("py", "h = hashlib.sha256(password.encode()).hexdigest()"),
    ("js", "const h = crypto.createHash('sha256').update(password).digest('hex');"),
    ("php", "$h = sha1($pwd);"),
    ("ruby", "h = Digest::SHA256.hexdigest(password + Dir.pwd)"),
    ("java", "String h = DigestUtils.sha256Hex(password);"),
]


class WeakPassFine(unittest.TestCase):
    def test_fine(self):
        for lang, code in FINE:
            with self.subTest(code=code):
                self.assertNotIn("weakpass", [r for r, _ in cr.common_weak(code, lang)])

    def test_still_flagged(self):
        for lang, code in STILL:
            with self.subTest(code=code):
                self.assertIn("weakpass", [r for r, _ in cr.common_weak(code, lang)])


if __name__ == "__main__":
    unittest.main()
