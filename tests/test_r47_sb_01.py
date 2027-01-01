"""An OSS-Fuzz record is not dropped for a pod named as its repository, though the fuzzing project has another name."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("vwml47", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-morelocks"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwml47", _l))
_l.exec_module(m)


def fuzz(name):
    return {"affected": [{"package": {"ecosystem": "OSS-Fuzz", "name": name}}]}


class OtherPart(unittest.TestCase):
    def test_own_library_kept(self):
        self.assertFalse(m.other_part(fuzz("lcms"), "https://github.com/mm2/Little-CMS", "LittleCMS"))
        self.assertFalse(m.other_part(fuzz("ghostscript"), "https://github.com/ArtifexSoftware/ghostpdl.git", "GhostPDL"))

    def test_parts_still_dropped(self):
        sdk = "https://github.com/firebase/firebase-ios-sdk"
        self.assertTrue(m.other_part(fuzz("firestore"), sdk, "FirebaseAuth"))
        self.assertTrue(m.other_part(fuzz("firestore"), sdk, "Firebase"))
        self.assertFalse(m.other_part(fuzz("firestore"), sdk, "FirebaseFirestore"))


if __name__ == "__main__":
    unittest.main()
