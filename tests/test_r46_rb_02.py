#!/usr/bin/env python3
"""a kopia config with "apiServer" makes kopia talk to that repository server, whatever "storage" says: a
"filesystem" storage must not make vorwatch start kopia with the backup-read switch off."""
import importlib.util
import json
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_s = importlib.util.spec_from_file_location("test_backup_r46rb02", os.path.join(HERE, "test_backup.py"))
tb = importlib.util.module_from_spec(_s)
_s.loader.exec_module(tb)


class KopiaApiServer(tb.Box):
    kopia = tb.Others.kopia

    def test_api_server_is_not_contacted_unasked(self):
        e = self.kopia({})
        for key in ("apiServer", "APIServer"):
            if os.path.exists(self.calls):
                os.unlink(self.calls)
            self.put("kopia.config", json.dumps({"storage": {"type": "filesystem", "config": {"path": self.at("repo")}},
                                                 key: {"url": "https://kopia.example:51515", "serverCertFingerprint": "ab"}}), 0o600)
            self.assertEqual(self.check(e), "unknown", key)
            self.assertEqual(self.called(), [], key)
        self.assertFalse(os.path.exists(self.at("data/outbound.jsonl")))

    def test_filesystem_still_read(self):
        self.assertIn(self.check(self.kopia({})), ("ok", "warning"))
        self.assertEqual(len(self.called()), 1)


if __name__ == "__main__":
    unittest.main()
