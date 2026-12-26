#!/usr/bin/env python3
"""unpinned npx, authentication off, local network listeners, ignores in heredocs and raw strings, old data folders"""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_purge


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(HERE, "..", "bin", name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


AUDIT, IGNORE = load("vorwatch-agentaudit"), load("vorwatch-ignore")


class Agents(unittest.TestCase):
    def test_unpinned_npx(self):
        for args in (["-y", "pkg"], ["pkg@latest"], ["@a/b"], ["pkg@^1.2.3"], ["-p", "pkg", "run"]):
            self.assertTrue(AUDIT.unpinned(["npx"] + args), args)
        for args in (["-y", "pkg@1.2.3"], ["@a/b@2.0.0-rc.1", "x"], ["./local.js"], ["--package=a@1.0.0", "a"]):
            self.assertFalse(AUDIT.unpinned(["npx"] + args), args)
        self.assertTrue(AUDIT.unpinned(["cmd", "/c", "npx", "pkg"]))
        self.assertFalse(AUDIT.unpinned(["pnpm", "install"]))

    def test_authentication_off(self):
        for entry in ({"args": ["--no-auth"]}, {"args": ["--auth", "none"]}, {"env": {"DANGEROUSLY_OMIT_AUTH": "true"}},
                      {"env": {"WEBUI_AUTH": "False"}}):
            self.assertIn("authentication is switched off", AUDIT.inspect(dict(entry, command="x"), "/h"), entry)
        for entry in ({"args": ["--auth", "oauth"]}, {"env": {"DISABLE_AUTH": "false"}}, {"env": {"OAUTH_CLIENT": "none"}}):
            self.assertNotIn("authentication is switched off", AUDIT.inspect(dict(entry, command="x"), "/h"), entry)

    def test_local_network_listener(self):
        real = AUDIT.listeners, AUDIT.owners
        self.addCleanup(lambda: (setattr(AUDIT, "listeners", real[0]), setattr(AUDIT, "owners", real[1])))
        ip = AUDIT.ipaddress.ip_address
        AUDIT.listeners = lambda p: {(8000, ip("192.168.1.5"), "1"), (8001, ip("127.0.0.1"), "2")}
        AUDIT.owners = lambda p, w: {"1": "vllm serve", "2": "vllm serve"}
        found = AUDIT.listen("/fake")
        self.assertEqual(len(found), 1, found)
        self.assertIn("a local network address, port 8000", found[0])


class Heredocs(unittest.TestCase):
    MARK = "vorwatch:ignore fixed input"

    def test_not_honoured_inside(self):
        for ext, src in ((".rb", "a = <<~X\n  # %s\nX\n"), (".rb", "a = <<X + <<-'Y'\n# %s\nX\n# %s\n  Y\n"),
                         (".rb", "a = %%q(\n# %s\n)\n"), (".php", "$a = <<<X\n// %s\n  X;\n"),
                         (".php", "$a = <<<'X'\n# %s\nX;\n"), (".go", "a := `c:\\` + `\n// %s\n`\n"),
                         (".cpp", 'a = R"x(say " )"\n// %s\n)x";\n'), (".cs", 'a = @"c:\\"" \n// %s\n";\n'),
                         (".cs", 'a = """"\n"""\n// %s\n"""";\n')):
            src = src.replace("%s", self.MARK).replace("%%", "%")
            self.assertEqual(IGNORE.directives(src, ext), {}, src)

    def test_real_comments_still_honoured(self):
        for ext, src, line in ((".rb", "a = <<~X # %s\nb\nX\n", 1), (".rb", "a = <<~X\nb\nX\neval(a) # %s\n", 4),
                               (".rb", "a << b # %s\n", 1), (".php", "$a = <<<X\nb\nX;\neval($a); // %s\n", 4),
                               (".cpp", '// R"( in a comment\neval(a); // %s\n', 2), (".go", "a := `x`\nb() // %s\n", 2)):
            self.assertIn(line, IGNORE.directives(src.replace("%s", self.MARK), ext), src)


class OldData(test_purge.Purge):
    def test_purge_removes_old_folders_and_shadow_copies(self):
        d = self.data("vorwatch-data")
        os.mkdir(os.path.join(self.t, "u1"))
        os.mkdir(os.path.join(self.t, "u2"))
        old = self.data("home/.vorwatch")
        other = self.data("u1/.vorwatch")
        unmarked = self.data("u2/.vorwatch", marked=False)
        for folder in (old, other, unmarked):
            open(os.path.join(folder, "snapshot_shadow"), "w").close()
        with open(os.path.join(self.t, "stubs", "getent"), "w") as f:
            f.write('#!/bin/sh\n[ "$*" = passwd ] || exit 2\nprintf "a:x:1:1::%s/u1:/bin/sh\\nb:x:2:2::%s/u2:/bin/sh\\n" "' + self.t + '" "' + self.t + '"\n')
        r = self.uninstall(d, "--purge")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(old), r.stdout)
        self.assertFalse(os.path.exists(other), r.stdout)
        self.assertFalse(os.path.exists(os.path.join(unmarked, "snapshot_shadow")), r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(unmarked, "baseline.txt")))


for _n in [n for n in dir(test_purge.Purge) if n.startswith("test_")]:
    setattr(OldData, _n, None)


if __name__ == "__main__":
    unittest.main()
