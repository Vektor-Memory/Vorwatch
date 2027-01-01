"""round 22: a short Basic or Bearer header value must not pass redact(), which cleans chat alerts"""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-cloud")
_l = importlib.machinery.SourceFileLoader("vwc_r22", _p)
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwc_r22", _l))
_l.exec_module(vwc)


class Short(unittest.TestCase):
    def test_header_values(self):
        for line, value in (("Authorization: Basic YTpzM2NyM3Q=", "YTpzM2NyM3Q"),
                            ("Proxy-Authorization: Basic dXNlcjpwdzEy", "dXNlcjpwdzEy"),
                            ('{"Authorization": "Basic dXNlcjpodW50ZXIy"}', "dXNlcjpodW50ZXIy"),
                            ("authorization=bearer ab12cd34ef", "ab12cd34ef")):
            self.assertNotIn(value, vwc.redact(line), line)

    def test_words_are_kept(self):
        self.assertIn("basic authentication", vwc.redact("basic authentication is off"))


if __name__ == "__main__":
    unittest.main()
