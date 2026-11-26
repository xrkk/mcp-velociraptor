"""Fingerprint diagnostics preserve all existing ACL refusals."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from velo_transfer import windows_platform as platform
from velo_transfer.errors import TransferContentError


TRUSTED = "S-1-5-18"
SNAPSHOT = platform.AclSnapshot(TRUSTED,
    (platform.Ace(0, 0, 0x001F01FF, TRUSTED),))


class DiagnosticTests(unittest.TestCase):
    def verifier(self, snapshot=SNAPSHOT):
        return platform.WindowsAclVerifier(_reader=lambda path: snapshot,
                                           _current_sid=TRUSTED)

    def test_unchanged_path_still_passes(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertTrue(self.verifier()(Path(root), "stage"))

    def test_each_changed_component_still_refused_and_identified(self):
        for index, field in enumerate(("device", "inode", "mode", "attributes")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as root:
                candidate = Path(root)
                original = platform._fingerprint
                calls = {}

                def fingerprint(path):
                    value = list(original(path))
                    calls[path] = calls.get(path, 0) + 1
                    if path == candidate and calls[path] > 1:
                        value[index] += 1
                    return tuple(value)

                with mock.patch.object(platform, "_fingerprint", side_effect=fingerprint):
                    with self.assertRaises(TransferContentError) as caught:
                        self.verifier()(candidate, "stage")
                error = caught.exception
                self.assertEqual(error.code, "windows_acl_path_changed")
                self.assertEqual(error.context["path"], str(candidate))
                self.assertEqual(error.context["requested_path"], str(candidate))
                self.assertEqual(error.context["acl_kind"], "stage")
                self.assertEqual(error.context["after_" + field],
                                 error.context["before_" + field] + 1)

    def test_untrusted_acl_still_refused(self):
        untrusted = platform.AclSnapshot(TRUSTED,
            (platform.Ace(0, 0, 0x001F01FF, "S-1-1-0"),))
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TransferContentError) as caught:
                self.verifier(untrusted)(root, "stage")
        self.assertEqual(caught.exception.code, "windows_acl_untrusted_write")


if __name__ == "__main__":
    unittest.main(verbosity=2)
