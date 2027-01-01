#!/usr/bin/env python3
"""vorwatch-fixpr on a Gradle version catalog, from the scan of the folder to the pushed branch and the request, on a
GitHub stand-in and a GitLab stand-in (real git, a local bare repository). No outside network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as more

PATH = "gradle/libs.versions.toml"
CATALOG = ('[versions]\nlib = "1.0.0"  # kept\nother = "1.0.0"\n[libraries]\n'
           'lib = { module = "com.example:lib", version.ref = "lib" }\n'
           'two = { module = "com.example:two", version.ref = "other" }\n')


class Flow(more.Base):
    def setUp(self):
        super().setUp()
        self.write(PATH, CATALOG)
        self.vulns = {("com.example:lib", "1.0.0"): {"GHSA-aaaa-bbbb-cccc": "1.0.1"}}
        self.publish()

    def open_it(self, *args):
        code, out = self.run_it(*args)
        self.assertEqual(code, 0, out)
        self.assertIn('+lib = "1.0.1"  # kept', out)
        self.assertEqual((self.writes(), self.branches()), ([], ["main"]))      # the diff alone sends nothing
        plan = out.split("Plan id: ")[1].split()[0]
        code, out = self.run_it(*args, "--open", plan)
        self.assertEqual(code, 0, out)
        branch = "vorwatch/fix-" + plan
        self.assertEqual(self.branches(), ["main", branch])
        self.assertEqual(self.git("--git-dir", self.bare, "diff", "--numstat", "main", branch).split(), ["1", "1", PATH])
        self.assertEqual(self.git("--git-dir", self.bare, "show", branch + ":" + PATH),
                         CATALOG.replace('lib = "1.0.0"', 'lib = "1.0.1"'))
        return out

    def test_github_pull_request(self):
        self.assertIn("pull request", self.open_it("--repo", "me/app"))

    def test_gitlab_merge_request(self):
        self.assertIn("merge request #3", self.open_it("--host", "gitlab", "--repo", "group/sub/app"))


if __name__ == "__main__":
    unittest.main()
