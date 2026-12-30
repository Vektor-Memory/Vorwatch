"""PHP library sinks: Symfony BinaryFileResponse and Filesystem::copy, embed/embed's get()."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
FS = "use Symfony\\Component\\Filesystem\\Filesystem;\n"
EMBED = "use Embed\\Embed as EmbedFactory;\n"


def scan(body):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "c.php")
        with open(path, "w", encoding="utf-8") as f:
            f.write("<?php\n" + body + "\n")
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-phpflow"), path],
                             capture_output=True, text=True, timeout=60)
        return sorted({line.split("\t")[1] for line in out.stdout.splitlines() if "\t" in line})


def method(code):
    return "class C {\n  public function a(Request $request) {\n    %s\n  }\n}" % code


class PhpLibrarySinks(unittest.TestCase):
    def test_binary_file_response(self):
        self.assertIn("file", scan(method("return new BinaryFileResponse($request->get('f'));")))

    def test_binary_file_response_basename(self):
        self.assertEqual(scan(method("return new BinaryFileResponse('/tmp/' . basename($request->get('f')));")), [])

    def test_reassigned_first_in_the_if_that_read_it(self):
        self.assertEqual(scan(method("if ($f = $request->get('f')) {\n      $f = '/tmp/' . basename($f);\n      return new BinaryFileResponse($f);\n    }")), [])

    def test_kept_when_only_reassigned_in_a_nested_branch(self):
        self.assertIn("file", scan(method("if ($f = $request->get('f')) {\n      if ($x) {\n        $f = 'a';\n      }\n      return new BinaryFileResponse($f);\n    }")))

    def test_filesystem_copy(self):
        self.assertIn("ssrf", scan(FS + method("$url = $request->get('url');\n$this->filesystem->copy($url, $tmp);")))

    def test_filesystem_copy_fixed_origin(self):
        self.assertEqual(scan(FS + method("$this->filesystem->copy('/srv/a', $tmp);")), [])

    def test_other_copy_is_not_symfony(self):
        self.assertEqual(scan(method("$this->filesystem->copy($request->get('url'), $tmp);")), [])

    def test_embed_get(self):
        for code in ("$info = (new EmbedFactory())->get($request->get('url'));",
                     "$embed = new EmbedFactory();\n$info = $embed->get($request->get('url'));"):
            self.assertIn("ssrf", scan(EMBED + method(code)), code)

    def test_embed_with_its_own_client(self):
        self.assertEqual(scan(EMBED + method("$info = (new EmbedFactory(new Crawler($client)))->get($request->get('url'));")), [])

    def test_other_get_is_not_embed(self):
        self.assertEqual(scan(method("$info = (new Repo())->get($request->get('id'));")), [])


if __name__ == "__main__":
    unittest.main()
