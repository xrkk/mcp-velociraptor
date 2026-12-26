"""Exercise real host journals with a simulated, already published Velo guest."""
import unittest

import test_transfer_host_coordinator as fixtures
from velo_transfer.adapters import AdapterError
from velo_transfer.host_coordinator import TransferCoordinator


class ReleaseRecheck(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.CoordinatorTests.setUp
    setup_request = fixtures.CoordinatorTests.setup_request
    selector = fixtures.CoordinatorTests.selector
    result = fixtures.CoordinatorTests.result

    async def exercise(self, errors, *, direction="push", mutate=None):
        request = self.setup_request(direction)
        before = self.spec.read_bytes()
        coordinator = TransferCoordinator(request, host_identity=self.host,
            _adapter_selector=self.selector, _profile_loader=lambda _path: None)
        self.reads = []
        call = self.peer.call

        async def interrupted(operation, args):
            if self.peer.worker and self.peer.worker.get("job") == "release":
                self.assertEqual(operation, "transfer_status")
                self.reads.append(dict(args))
                if errors:
                    raise errors.pop(0)
                status = await call(operation, args)
                if mutate:
                    mutate(status)
                return status
            return await call(operation, args)

        self.peer.call = interrupted
        summary = await coordinator.run()
        self.assertEqual(self.spec.read_bytes(), before)
        self.assertEqual(self.peer.counts[("transfer_finish", "release")], 1)
        self.assertEqual(len(self.select_calls), 1)
        self.assertTrue(self.reads)
        self.assertTrue(all(x == self.reads[0] for x in self.reads))
        self.assertEqual(self.reads[0]["request_digest"], self.peer.request["request_digest"])
        return self.result(summary)

    async def test_status_timeout_reuses_push_and_checks_both_ends(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True)])
        self.assertEqual(len(self.reads), 2)
        self.assertEqual(r["phase"], "COMPLETE")
        self.assertEqual(r["cleanup"], {"guest": True, "host": True})
        self.assertTrue(r["destination_verified"])
        self.assertIn("release_status_retry", [e["role"] for e in r["evidence_index"]])

    async def test_pull_rechecks_published_files(self):
        r = await self.exercise([AdapterError("connection_unavailable", retryable=True)], direction="pull")
        self.assertEqual(len(self.reads), 2)
        self.assertEqual(r["phase"], "COMPLETE")
        self.assertTrue(r["destination_verified"])

    async def test_acl_failure_is_terminal_for_automatic_recovery(self):
        r = await self.exercise([AdapterError("windows_acl_path_changed", retryable=True)])
        self.assertEqual(len(self.reads), 1)
        self.assertEqual(r["phase"], "CONFLICT")

    async def test_second_timeout_stops(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True) for _ in range(2)])
        self.assertEqual(len(self.reads), 2)
        self.assertNotEqual(r["phase"], "COMPLETE")

    async def test_missing_proof_is_not_success(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True)],
                                mutate=lambda row: row.update(destination_verification=None))
        self.assertNotEqual(r["phase"], "COMPLETE")
        self.assertFalse(r["destination_verified"])

    async def test_changed_digest_is_rejected(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True)],
                                mutate=lambda row: row.update(request_digest="f"*64))
        self.assertEqual(r["phase"], "CONFLICT")

    async def test_missing_worker_is_not_cleanup(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True)],
                                mutate=lambda row: row.update(worker=None))
        self.assertNotEqual(r["phase"], "COMPLETE")

    async def test_missing_release_is_not_replayed(self):
        r = await self.exercise([AdapterError("transport_timeout", retryable=True)],
                                mutate=lambda row: row["terminal"]["operations"].pop("release"))
        self.assertNotEqual(r["phase"], "COMPLETE")
