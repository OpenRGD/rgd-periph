"""Actual COG session owner + actual PERIPH deny delivery. Synthetic, non-operational."""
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
COG = Path(os.environ["COG_CHECKOUT"]).resolve()
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "authorization_candidate/tests"))
sys.path.insert(0, str(COG / "tests_m2_fence"))
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
from test_transport import TLSFixture
from test_attention_session import CORE, SCHEMA, ROOT as CORE_ROOT, FencingTests
from rgd_cognition.attention_session_lab import AttentionSessionLab, FixtureLease, SessionFenceError
from rgd_cognition.attention_c1_demo import FixtureClock, fixture_binding
from rgd_cognition.rgd_context import RGDContextResolver
from rgd_cognition.core_b_adapter import BridgeError

DENIAL = ("grant", "fixture-cog-policy", "fixture-cog-cognition")
FRESH_NS = 2_000_000_000

def limit():
    return time.monotonic() + 5

class WorkCrossOwner(TLSFixture, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.binding = v.Binding("fixture-cog-authority", str(uuid4()), "fixture-host",
                                 "fixture-cog-review", str(uuid4()))
        self.source_path, self.receiver_path = root/"feed", root/"receiver"
        d.FeedStore.initialize(self.source_path, self.binding)
        v.RevocationStore.initialize(self.receiver_path, self.binding)
        self.feed = d.FeedStore(self.source_path, self.binding)
        self.addCleanup(self.feed.close)
        self.threads, self.errors = [], []
        self.source_available = True
        self.clock = FixtureClock()
        self.last_sync = None
        self.lease = None
        self.manual = False
        self.lease_ms = 10000
        self.open_receiver()
        self.addCleanup(self.join)
        self.resolver = RGDContextResolver(CORE, local_alias="lab-robot",
            expected_source_root=CORE_ROOT, clock=self.clock)
        self.assertEqual(self.resolver.refresh()["reference_status"], "SOURCE_INTEGRITY_VERIFIED")
        self.cog = FencingTests()
        self.lab = AttentionSessionLab(SCHEMA, resolver=self.resolver, clock_ns=self.clock,
                                       read_current=self.current, enabled=True)
        self.addCleanup(self.lab.close)

    def open_receiver(self):
        self.last_sync = None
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

    def sync(self):
        # Explicit owner pump; local ready is not itself a grant.
        self.last_sync = None
        try:
            snap = self.delivery.reconcile(self.fence, limit())
        finally:
            self.join()
        if snap["ready"]:
            self.last_sync = (self.clock(), snap["state"]["generation"])
        return snap

    def current(self, scope):
        if not self.manual or self.last_sync is None:
            return None
        now = self.clock()
        stamped, generation = self.last_sync
        if not stamped <= now < stamped + FRESH_NS:
            return None
        snap = self.fence.inspect()
        if (not snap["ready"] or snap["state"]["generation"] != generation
                or DENIAL in v.keys(snap["state"]["revoked"])):
            return None
        # The operator explicitly configured the fixture binding and purpose.
        # Bind only the first actual owner-generated scope, no TOFU principal,
        # no new runtime/lease on reconnect and no lease from checkpoint ACK.
        if self.lease is None:
            if (scope.purpose != "cognition" or scope.binding != fixture_binding()
                    or scope.context_revision != self.resolver.read()["context_revision"]):
                return None
            self.lease = FixtureLease(scope, 1, now + self.lease_ms*1_000_000)
        if scope is not self.lease.scope:
            return None
        return self.lease

    def start(self, lifetime_ms=10000):
        self.lease_ms = lifetime_ms
        self.assertTrue(self.sync()["ready"])
        self.manual = True
        self.lab.open()
        self.lab.set_resources("NORMAL")

    def goal(self, lag_ms=0):
        return self.cog.goal(self.lab, self.clock, lag_ms)

    def sample(self, seq):
        return self.cog.sample(self.lab, self.clock, seq)

    def append(self, value=DENIAL):
        return self.feed.append_denial(*value, limit())

    def running(self):
        goal = self.goal()
        return goal, self.lab.start_work(goal["goal_id"]), self.lab._host

    def terminal(self, host, reason):
        self.cog.terminal(self.lab, host, reason)
        self.assertIsNone(self.lab._host)

    def test_ready_alone_cannot_open_work(self):
        snap = self.sync()
        self.assertTrue(snap["ready"])
        self.assertIs(snap["grants_authority"], False)
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.open()
        self.assertEqual(self.lab.close()["state"], "CLOSED")
        self.assertIsNone(self.lease)

    def test_independent_explicit_lease_actual_work_and_original_deadline(self):
        self.start()
        goal = self.goal(lag_ms=250)
        life = goal["lifetime"]
        self.assertEqual((life["created_ms"]+life["ttl_ms"])*1_000_000, 4_000_000_000)
        self.assertEqual(goal["provenance"]["class"], "SYNTHETIC")
        self.assertIsNone(goal["context"]["life_binding_ref"])
        ticket = self.lab.start_work(goal["goal_id"])
        result = self.lab.finish_fixture(ticket, code="ANALYSIS_COMPLETE",
                                         evidence_refs=goal["provenance"]["evidence_refs"])
        self.assertEqual(result["transition"]["to_state"], "COMPLETED")
        self.assertEqual(result["outcome"]["verification"], "UNVERIFIED")
        self.assertEqual(self.lab.heartbeat()["usage"]["reserved_slots"], 0)

    def test_exact_revocation_running_work_on_silent_heartbeat(self):
        self.start()
        goal, ticket, host = self.running()
        self.assertGreater(self.lab.heartbeat()["usage"]["reserved_slots"], 0)
        self.append()
        snap = self.sync()
        self.assertIn(DENIAL, v.keys(snap["state"]["revoked"]))
        self.assertEqual(self.feed.inspect(limit())["acked"], snap["state"]["checkpoint"]["sequence"])
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")
        with self.assertRaisesRegex(SessionFenceError, "SESSION_NOT_ACTIVE"):
            self.lab.finish_fixture(ticket, code="ABSTAIN", evidence_refs=[])
        with self.assertRaises(BridgeError):
            host.work.finish(host.owners.work, ticket, code="ABSTAIN", evidence_refs=[], key="late")

    def test_unrelated_deny_does_not_replace_or_extend_lease(self):
        self.start()
        goal, ticket, host = self.running()
        original = self.lease
        self.append(("grant", "fixture-other-policy", DENIAL[2]))
        self.sync()
        self.assertIs(self.lease, original)
        self.assertEqual(self.lab.heartbeat()["goals"][goal["goal_id"]], "RUNNING")

    def test_pending_remote_deny_not_instantly_observed(self):
        self.start()
        goal, ticket, host = self.running()
        self.append()
        self.assertEqual(self.lab.heartbeat()["state"], "ACTIVE")
        self.sync()
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")

    def test_revoke_before_admission_never_calls_ingest(self):
        self.start()
        host = self.lab._host
        self.append()
        self.sync()
        with patch.object(host, "ingest", side_effect=AssertionError("denied ingest")):
            with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
                self.sample(0)
        self.terminal(host, "AUTHORITY_DENIED")

    def test_processed_revoke_during_actual_admission_withholds_proposal(self):
        self.start()
        host = self.lab._host
        self.sample(0); self.sample(1)
        actual = host.work.submit
        def submit(*args, **kw):
            result = actual(*args, **kw)
            self.assertEqual(result["outcome"], "ADMIT")
            self.append()
            self.sync()
            return result
        with patch.object(host.work, "submit", side_effect=submit):
            with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
                self.sample(2)
        self.terminal(host, "AUTHORITY_DENIED")

    def test_processed_revoke_during_actual_finish_withholds_result(self):
        self.start()
        goal, ticket, host = self.running()
        actual = host.work.finish
        def finish(*args, **kw):
            result = actual(*args, **kw)
            self.assertEqual(result["transition"]["to_state"], "COMPLETED")
            self.append()
            self.sync()
            return result
        with patch.object(host.work, "finish", side_effect=finish):
            with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
                self.lab.finish_fixture(ticket, code="ABSTAIN", evidence_refs=[])
        self.terminal(host, "AUTHORITY_DENIED")

    def test_failed_current_state_closes_work_and_no_resume_on_recovery(self):
        self.start()
        goal, ticket, host = self.running()
        self.source_available = False
        with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
            self.sync()
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")
        self.store.close()
        self.open_receiver()
        self.source_available = True
        self.assertTrue(self.sync()["ready"])
        with self.assertRaisesRegex(SessionFenceError, "SESSION_NOT_ACTIVE"):
            self.lab.finish_fixture(ticket, code="ABSTAIN", evidence_refs=[])

    def test_lost_ack_retains_deny_and_recovery_cannot_resurrect(self):
        self.start()
        goal, ticket, host = self.running()
        self.append()
        with patch.object(self.delivery, "after_commit", side_effect=OSError("lost_ack")):
            with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
                self.sync()
        self.assertIn(DENIAL, v.keys(self.store.snapshot()["revoked"]))
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")
        self.store.close()
        self.open_receiver()
        snap = self.sync()
        self.assertTrue(snap["ready"])
        self.assertIn(DENIAL, v.keys(snap["state"]["revoked"]))
        with self.assertRaisesRegex(SessionFenceError, "SESSION_NOT_NEW"):
            self.lab.open()

    def test_snapshot_expiry_during_silence_even_before_lease_expiry(self):
        self.start()
        goal = self.goal()
        host = self.lab._host
        self.clock.value = self.last_sync[0] + FRESH_NS - 1
        self.assertEqual(self.lab.heartbeat()["state"], "ACTIVE")
        self.clock.value += 1
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")

    def test_lease_expiry_during_silence_despite_fresh_checkpoint(self):
        self.start(lifetime_ms=4000)
        self.goal()
        host = self.lab._host
        self.clock.value = self.lease.expires_ns - 1
        self.sync()
        self.assertEqual(self.lab.heartbeat()["state"], "ACTIVE")
        self.clock.value += 1
        self.sync()
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_EXPIRED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_EXPIRED")

    def test_evidence_expiry_independent_of_fresh_authority(self):
        self.start()
        goal = self.goal()
        self.clock.value = 4_000_000_000
        self.sync()
        report = self.lab.heartbeat()
        self.assertEqual(report["state"], "ACTIVE")
        self.assertEqual(report["goals"][goal["goal_id"]], "CANCELLED")
        self.assertEqual(report["usage"]["reserved_slots"], 0)

    def test_preexisting_exact_denial_blocks_manual_open(self):
        self.append()
        self.assertTrue(self.sync()["ready"])
        self.manual = True
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.open()
        self.assertIsNone(self.lease)

    def test_restart_before_reconcile_denies_current_work(self):
        self.start()
        goal, ticket, host = self.running()
        self.store.close()
        self.open_receiver()
        self.assertFalse(self.fence.inspect()["ready"])
        with self.assertRaisesRegex(SessionFenceError, "AUTHORITY_DENIED"):
            self.lab.heartbeat()
        self.terminal(host, "AUTHORITY_DENIED")
        self.assertTrue(self.sync()["ready"])
        with self.assertRaisesRegex(SessionFenceError, "SESSION_NOT_NEW"):
            self.lab.open()

if __name__ == "__main__":
    unittest.main(defaultTest="WorkCrossOwner", verbosity=2)
