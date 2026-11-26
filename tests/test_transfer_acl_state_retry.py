"""Bounded state-leaf retry; real store/envelope with injected ACL race seam."""

import json
import unittest
from pathlib import Path
from unittest import mock

from velo_transfer.errors import TransferContentError as Error
from velo_transfer.storage import TaskStore
import test_transfer_guest as fixtures


class AclStateRetryTests(unittest.TestCase):
    def setUp(self):
        fixtures.GuestTests.setUp(self)
        payload = b"authored-benign"
        import hashlib
        self.req = fixtures.GuestTests.request(self, "push", [{"absolute_path": "/isolated/benign.txt", "relative_path": "benign.txt"}], self.write / "final", {
            "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
            "manifest_sha256": hashlib.sha256(b"{}").hexdigest()})
        self.service.transfer_begin(self.req)
        self.store = self.service._store()
        self.path = self.store._state_path("trial")
        self.envelope = self.service._load("trial", self.req["request_digest"])
        self.original_private = TaskStore._private

    def conflict(self, **changes):
        context = {"path": str(self.path), "requested_path": str(self.path),
                   "acl_kind": "state", "before_inode": 101, "after_inode": 102}
        context.update(changes)
        return Error("windows_acl_path_changed", **context)

    def read_with(self, effects):
        calls = []
        def verify(store, path, kind):
            self.original_private(store, path, kind)
            if path == self.path and kind == "state":
                calls.append((path, kind))
                if effects:
                    action = effects.pop(0)
                    if callable(action):
                        action()
                    elif action is not None:
                        raise action
        with mock.patch.object(TaskStore, "_private", verify):
            try:
                result = self.service.transfer_status("trial", self.req["request_digest"])
            except Error as exc:
                result = exc
        return result, calls

    def test_atomic_replacement_retries_then_reads_new_revision(self):
        replacement = self.write / "replacement.json"
        envelope, raw = self.store._encode("trial", self.envelope["binding"], 1,
                                           self.envelope["state"])
        replacement.write_bytes(raw)
        replacement.chmod(0o600)
        def replace():
            replacement.replace(self.path)
            raise self.conflict()
        result, calls = self.read_with([replace])
        self.assertNotIsInstance(result, Error)
        self.assertEqual(result["local_phase"], "DEST_RECEIVING")
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(self.store.load("trial", self.envelope["binding"])["revision"], 1)

    def test_repeated_replacement_stops_after_existing_three_attempts(self):
        result, calls = self.read_with([self.conflict() for _ in range(4)])
        self.assertEqual(result.code, "state_changed")
        self.assertEqual(len(calls), 3)

    def test_ancestor_other_fingerprint_and_incomplete_context_stay_fatal(self):
        variants = [
            {"path": str(self.path.parent)}, {"requested_path": str(self.path.parent)},
            {"acl_kind": "work"}, {"before_device": 1, "after_device": 2},
            {"before_mode": 1, "after_mode": 2},
            {"before_attributes": 1, "after_attributes": 2},
            {"after_inode": 101}, {"before_inode": True}, {"after_inode": 0}]
        errors = [self.conflict(**changes) for changes in variants]
        errors.append(Error("windows_acl_path_changed"))
        for error in errors:
            with self.subTest(context=error.context):
                result, calls = self.read_with([error])
                self.assertIs(result, error)
                self.assertEqual(len(calls), 1)

    def test_acl_reparse_and_untrusted_changes_stay_fatal(self):
        for code in ("windows_acl_changed", "windows_acl_untrusted_read",
                     "windows_acl_untrusted_write", "link_or_reparse"):
            with self.subTest(code=code):
                error = Error(code)
                result, calls = self.read_with([error])
                self.assertIs(result, error)
                self.assertEqual(len(calls), 1)

    def test_retry_rechecks_acl_instead_of_accepting_changed_leaf(self):
        refusal = Error("windows_acl_untrusted_read")
        result, calls = self.read_with([self.conflict(), refusal])
        self.assertIs(result, refusal)
        self.assertEqual(len(calls), 2)

    def test_retry_rechecks_envelope_hash(self):
        def corrupt():
            envelope = json.loads(self.path.read_text())
            envelope["revision"] += 1
            self.path.write_text(json.dumps(envelope))
            raise self.conflict()
        result, calls = self.read_with([corrupt])
        self.assertEqual(result.code, "state_hash_mismatch")
        self.assertEqual(len(calls), 2)

    def test_retry_rechecks_binding(self):
        def foreign():
            binding = dict(self.envelope["binding"], request_digest="b" * 64)
            _, raw = self.store._encode("trial", binding, 1, self.envelope["state"])
            self.path.write_bytes(raw)
            raise self.conflict()
        result, calls = self.read_with([foreign])
        self.assertEqual(result.code, "task_binding_conflict")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
