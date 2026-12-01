"""Actual owner stored reader + actual PERIPH deny delivery; synthetic cross-owner lab.

No live port, no production adapter, no positive grant from a checkpoint.
"""
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
RI = Path(os.environ["RI_CHECKOUT"]).resolve()
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "authorization_candidate/tests"))
sys.path.insert(0, str(RI / "src"))
sys.path.insert(0, str(RI / "tests_access"))
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
from test_transport import TLSFixture
import test_evidence_access as ri_tests
from reality_ingress import evidence_access as access
from reality_ingress.generic import canonical_json

DENIAL = ("grant", "fixture-ri-policy", "fixture-ri-stored-cognition")
PURPOSE = "cognition"

def limit():
    return time.monotonic() + 5

class StoredCrossOwner(TLSFixture, unittest.TestCase):
    def setUp(self):
        # Actual RI owner fixture, which uses real A03 preview/apply and A04.
        self.ri = ri_tests.AccessTests("test_explicit_payload_exact_bytes_and_no_envelope_path")
        self.addCleanup(self.ri.doCleanups)
        self.ri.setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.binding = v.Binding("fixture-ri-authority", str(uuid4()), "fixture-host",
                                 "fixture-ri-review", str(uuid4()))
        self.source_path, self.receiver_path = root/"feed", root/"receiver"
        d.FeedStore.initialize(self.source_path, self.binding)
        v.RevocationStore.initialize(self.receiver_path, self.binding)
        self.feed = d.FeedStore(self.source_path, self.binding)
        self.addCleanup(self.feed.close)
        self.threads, self.errors = [], []
        self.source_available = True
        self.channel = None
        self.terminal = False
        self.open_receiver()
        self.addCleanup(self.join)

    def open_receiver(self):
        self.store = v.RevocationStore(self.receiver_path, self.binding)
        self.addCleanup(self.store.close)
        self.delivery = d.DeliveryReader(self.store, self.dial, self.client(),
                                          "periph-lab.invalid", self.pin("server"))
        self.fence = v.DurableFence(self.store, self.delivery)

    def source_check(self, feed, deadline):
        t.remaining(deadline)
        if not self.source_available:
            raise t.AuthorityUnavailable("fixture_upstream_unavailable")

    def dial(self, deadline):
        left, right = socket.socketpair()
        def worker():
            try:
                with left:
                    d.serve_connected(left, self.server(), consumer_pin=self.pin("client"),
                                      feed=self.feed, source_check=self.source_check, deadline=deadline)
            except Exception as exc:
                self.errors.append(type(exc).__name__)
        thread = threading.Thread(target=worker, daemon=True)
        self.threads.append(thread)
        thread.start()
        return right

    def join(self):
        for thread in self.threads:
            thread.join(6)
            self.assertFalse(thread.is_alive())
        self.threads.clear()

    def invalidate(self):
        # Explicit trusted fixture-owner action; not a remote interrupt.
        if not self.terminal:
            self.terminal = True
            if self.channel is not None:
                self.ri.reader.revoke(self.ri.owner, self.channel)

    def owner_checkpoint(self):
        # Only a synthetic, explicitly mapped deny bridge; never grants.
        try:
            snap = self.delivery.reconcile(self.fence, limit())
        except (ValueError, OSError, t.AuthorityUnavailable):
            self.invalidate()
            raise
        finally:
            self.join()
        if not snap["ready"] or DENIAL in v.keys(snap["state"]["revoked"]):
            self.invalidate()
        return snap

    def admit(self, *, payload=True, ttl=30, retention=60, max_reads=4):
        # This is a separate manual fixture decision, never called by sync.
        if self.terminal or not self.fence.inspect()["ready"] or self.channel is not None:
            raise RuntimeError("NO_FRESH_OWNER_ADMISSION")
        self.ri.register(payload=payload, retention=retention, purposes=frozenset({PURPOSE}))
        self.channel = self.ri.reader.grant(self.ri.owner, self.ri.obs, purpose=PURPOSE,
                                           ttl_seconds=ttl, payload=payload, max_reads=max_reads)

    def read(self, *, payload=True, purpose=PURPOSE, channel=None):
        return self.ri.reader.read(self.channel if channel is None else channel, self.ri.obs,
                                   purpose=purpose, include_payload=payload)

    def no_bytes(self, result):
        self.ri.no_bytes(result)
        self.assertEqual(result.status, "BLOCKED")

    def append(self, value=DENIAL):
        return self.feed.append_denial(*value, limit())

    def start(self, **kw):
        self.assertTrue(self.owner_checkpoint()["ready"])
        self.admit(**kw)

    def test_ready_alone_cannot_issue_channel(self):
        snap = self.owner_checkpoint()
        self.assertTrue(snap["ready"])
        self.assertIs(snap["grants_authority"], False)
        with patch.object(self.ri.reader, "_read_at", side_effect=AssertionError("denied IO")):
            self.no_bytes(self.read(channel=object()))
        self.assertIsNone(self.channel)

    def test_explicit_independent_owner_release_exact_original_stored_bytes(self):
        self.start()
        result = self.read()
        self.assertEqual(result.status, "PAYLOAD_RESOLVED")
        self.assertEqual(result.payload_bytes, canonical_json(self.ri.row))
        self.assertEqual(result.integrity_scope, "SELECTED_LOCAL_SNAPSHOT")
        for flag in ("source_verified", "robot_binding_verified", "history_committed", "actuation_enabled"):
            self.assertIs(getattr(result, flag), False)
        self.assertEqual(self.errors, [])

    def test_exact_durable_denial_propagates_after_owner_reconciliation(self):
        self.start()
        self.assertEqual(self.read().status, "PAYLOAD_RESOLVED")
        self.append()
        snap = self.owner_checkpoint()
        self.assertTrue(snap["ready"])
        self.assertIn(DENIAL, v.keys(snap["state"]["revoked"]))
        self.assertEqual(self.feed.inspect(limit())["acked"], snap["state"]["checkpoint"]["sequence"])
        self.assertTrue(self.terminal)
        with patch.object(self.ri.reader, "_read_at", side_effect=AssertionError("denied IO")):
            self.no_bytes(self.read())

    def test_unrelated_denial_is_not_the_exact_stored_grant(self):
        self.start()
        self.append(("grant", "fixture-other-policy", DENIAL[2]))
        self.owner_checkpoint()
        self.assertFalse(self.terminal)
        self.assertEqual(self.read().status, "PAYLOAD_RESOLVED")

    def test_pending_remote_deny_does_not_instantly_interrupt_independent_owner(self):
        self.start()
        self.append()
        # Negative characterization: no notification processing yet.
        self.assertEqual(self.read().status, "PAYLOAD_RESOLVED")
        self.owner_checkpoint()
        self.no_bytes(self.read())

    def test_failed_current_state_after_ready_revokes_explicit_local_channel(self):
        self.start()
        self.source_available = False
        with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
            self.owner_checkpoint()
        self.assertFalse(self.fence.inspect()["ready"])
        self.assertTrue(self.terminal)
        self.no_bytes(self.read())
        self.store.close()
        self.open_receiver()
        self.source_available = True
        self.assertTrue(self.owner_checkpoint()["ready"])
        self.no_bytes(self.read())
        with self.assertRaisesRegex(RuntimeError, "NO_FRESH_OWNER_ADMISSION"):
            self.admit()

    def test_lost_ack_retains_deny_and_never_resurrects_channel(self):
        self.start()
        self.append()
        with patch.object(self.delivery, "after_commit", side_effect=OSError("lost_ack")):
            with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
                self.owner_checkpoint()
        self.assertIn(DENIAL, v.keys(self.store.snapshot()["revoked"]))
        self.assertFalse(self.fence.inspect()["ready"])
        self.no_bytes(self.read())
        self.store.close()
        self.open_receiver()
        self.assertFalse(self.fence.inspect()["ready"])
        self.assertTrue(self.owner_checkpoint()["ready"])
        self.assertIn(DENIAL, v.keys(self.store.snapshot()["revoked"]))
        self.no_bytes(self.read())

    def test_preexisting_denial_blocks_separate_admission(self):
        self.append()
        self.assertTrue(self.owner_checkpoint()["ready"])
        self.assertTrue(self.terminal)
        with self.assertRaisesRegex(RuntimeError, "NO_FRESH_OWNER_ADMISSION"):
            self.admit()
        self.no_bytes(self.read(channel=object()))

    def test_expiry_during_silence_denied_on_next_stored_read(self):
        self.start(ttl=3)
        self.ri.clock.advance(3)
        result = self.read()
        self.no_bytes(result)
        self.assertEqual(result.reason, "LEASE_EXPIRED")
        self.owner_checkpoint()
        self.no_bytes(self.read())

    def test_actual_ri_post_read_expiry_withholds_resolved_bytes(self):
        self.start(ttl=3)
        original = self.ri.reader._resolve
        def delayed(*args):
            result = original(*args)
            self.assertEqual(result.status, "PAYLOAD_RESOLVED")
            self.ri.clock.advance(3)
            return result
        with patch.object(self.ri.reader, "_resolve", side_effect=delayed):
            result = self.read()
        self.no_bytes(result)
        self.assertEqual(result.reason, "LEASE_EXPIRED")

    def test_metadata_consent_and_purpose_not_widened_by_ready(self):
        self.start(payload=False)
        with patch.object(self.ri.reader, "_read_at", side_effect=AssertionError("denied IO")):
            self.no_bytes(self.read())
            self.no_bytes(self.read(payload=False, purpose="diagnostics"))
        result = self.read(payload=False)
        self.assertEqual(result.status, "REFERENCE_ONLY")
        self.assertIsNone(result.payload_bytes)
        self.assertEqual(result.availability, "UNKNOWN")

    def test_retention_and_budget_not_renewed_by_checkpoint(self):
        self.start(retention=2, ttl=30, max_reads=1)
        self.assertEqual(self.read().status, "PAYLOAD_RESOLVED")
        self.owner_checkpoint()
        self.assertEqual(self.read().reason, "READ_BUDGET_EXHAUSTED")
        self.ri.clock.advance(2)
        self.owner_checkpoint()
        result = self.read()
        self.no_bytes(result)
        self.assertEqual(result.reason, "RETENTION_EXPIRED")

if __name__ == "__main__":
    unittest.main(verbosity=2)
