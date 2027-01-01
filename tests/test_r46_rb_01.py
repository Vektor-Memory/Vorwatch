#!/usr/bin/env python3
"""kopia reads its config with Go's json, which matches keys in any case and keeps the last one: a key spelled
another way must not get past the check that keeps kopia from starting another program."""
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_s = importlib.util.spec_from_file_location("test_backup_r46rb01", os.path.join(HERE, "test_backup.py"))
tb = importlib.util.module_from_spec(_s)
_s.loader.exec_module(tb)


class KopiaKeyCase(tb.Box):
    kopia = tb.Others.kopia

    def test_key_in_another_case_is_refused(self):
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        bad = (
            {"type": "sftp", "config": {"host": "h", "externalSSH": False, "ExternalSSH": True, "sshCommand": "/tmp/x"}},
            {"type": "sftp", "config": {"host": "h", "externalssh": True, "sshCommand": "/tmp/x"}},
            {"type": "sftp", "config": {"host": "h", "external\u017fsh": True, "sshCommand": "/tmp/x"}},
        )
        for storage in bad:
            if os.path.exists(self.calls):
                os.unlink(self.calls)
            self.assertEqual(self.check(self.kopia({}, storage=storage)), "unknown", storage)
            self.assertEqual(self.called(), [], storage)

    def test_type_in_another_case_is_refused(self):
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        os.makedirs(self.at("repo"), exist_ok=True)
        e = self.kopia({})
        # kopia takes the last "type", in any case: rclone, which starts rcloneExe
        with open(self.at("kopia.config"), "w") as f:
            f.write('{"storage": {"type": "sftp", "config": {"host": "h", "rcloneExe": "/tmp/x"}, "Type": "rclone"}}')
        self.assertEqual(self.check(e), "unknown")
        self.assertEqual(self.called(), [])
        with open(self.at("kopia.config"), "w") as f:
            f.write('{"storage": {"type": "sftp", "config": {"host": "h"}}, "Storage": {"type": "rclone", "config": {"rcloneExe": "/tmp/x"}}}')
        self.assertEqual(self.check(e), "unknown")
        self.assertEqual(self.called(), [])

    def test_plain_sftp_still_read(self):
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        self.assertEqual(self.check(self.kopia({}, storage={"type": "sftp", "config": {"host": "h", "externalSSH": False, "sshCommand": "ssh"}})), "ok")


if __name__ == "__main__":
    unittest.main()
