"""A service account with no login, in its own group (lxd in lxd), is not reported; a person or another account is."""
import importlib.machinery
import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_loader = importlib.machinery.SourceFileLoader("iam", os.path.join(ROOT, "bin", "vorwatch-iam"))
_spec = importlib.util.spec_from_loader("iam", _loader)
iam = importlib.util.module_from_spec(_spec)
_loader.exec_module(iam)


class Run:
    def __init__(self, root):
        self.sys_root, self.found = root, []

    def read(self, path, check):
        with open(path) as f:
            return f.read()

    def find(self, check, sev, where, what, *rest):
        self.found.append(what)


class OwnGroup(unittest.TestCase):
    def check(self, shell, group_line):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        os.mkdir(os.path.join(root, "etc"))
        with open(os.path.join(root, "etc", "group"), "w") as f:
            f.write(group_line + "\n")
        open(os.path.join(root, "etc", "shadow"), "w").close()
        run = Run(root)
        iam.accounts_and_groups(run, [{"name": "lxd", "pw": "x", "uid": 994, "gid": "102", "shell": shell}])
        return [w for w in run.found if "group" in w]

    def test_service_in_its_own_group(self):
        self.assertEqual([], self.check("/bin/false", "lxd:x:102:"))

    def test_other_members_are_still_reported(self):
        self.assertEqual(["account ubuntu is in the lxd group"], self.check("/bin/false", "lxd:x:102:ubuntu"))

    def test_own_group_with_a_login_is_reported(self):
        self.assertEqual(["account lxd is in the lxd group"], self.check("/bin/bash", "lxd:x:102:"))


if __name__ == "__main__":
    unittest.main()
