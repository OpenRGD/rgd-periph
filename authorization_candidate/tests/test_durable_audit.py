"""Real durable SQLite transactions and restart tests; no hardware or live service."""
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import threading
import unittest
from uuid import uuid4

from authorization_candidate import durable_audit as d
from authorization_candidate import restricted_broker as r
from authorization_candidate import transport as t
from authorization_candidate.audit_contract import VERSION, ReplayDenied, validate_event
from test_restricted_broker import OwnerFixture


def event(request_id=None, receipt_id=None, **changes):
    row = {"schema_version": VERSION, "request_id": request_id or str(uuid4()),
           "scope": {"host_id": "fixture-host", "robot_id": "fixture-robot",
                     "peripheral_id": "fixture-periph"},
           "client_id": "fixture-client", "capability": "peripheral.status.read",
           "policy_revision": 7,
           "principal": {"issuer_id": "fixture-issuer", "subject_id": "fixture-operator",
                         "session_id": "fixture-session", "client_id": "fixture-client"},
           "grant_id": "fixture-grant", "authority_id": "fixture-policy",
           "receipt_id": receipt_id or str(uuid4()), "clock_domain": "fixture-boot",
           "phase": "decision", "outcome": "admitted_read", "observed_revision": None,
           "grants_authority": False, "actuation_enabled": False}
    return dict(row, **changes)


def result(admission, outcome="observed"):
    return dict(admission, phase="result", outcome=outcome,
                observed_revision=42 if outcome == "observed" else None)


def release(admission):
    return dict(admission, phase="release", outcome="release_allowed")


def append(ledger, row):
    return ledger.append(row, time.monotonic() + 3)


class DurableLedger(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "ledger"

    def initialize(self, capacity=16):
        d.DurableAuditLedger.initialize(self.path, capacity)

    def test_admission_result_release_and_chain_reopen(self):
        self.initialize()
        e = event()
        with d.DurableAuditLedger(self.path) as ledger:
            self.assertTrue(append(ledger, e))
            self.assertEqual(ledger.inspect()["reserved_slots"], 2)
            self.assertTrue(append(ledger, result(e)))
            self.assertEqual(ledger.inspect()["reserved_slots"], 1)
            self.assertTrue(append(ledger, release(e)))
            snapshot = ledger.inspect()
            self.assertEqual(snapshot["reserved_slots"], 0)
            self.assertEqual(snapshot["incomplete"], {})
            self.assertEqual(snapshot["head_seq"], 3)
        with d.DurableAuditLedger(self.path) as reopened:
            self.assertEqual(reopened.inspect(), snapshot)
            with self.assertRaises(ReplayDenied):
                append(reopened, e)
            self.assertEqual(reopened.inspect()["events"][-1]["event"]["outcome"], "replay_denied")

    def test_request_and_receipt_unique_across_restart_and_authorities(self):
        self.initialize()
        e = event()
        with d.DurableAuditLedger(self.path) as ledger:
            append(ledger, e)
            append(ledger, result(e, "status_unavailable"))
        with d.DurableAuditLedger(self.path) as ledger:
            for modified in (dict(e, receipt_id=str(uuid4())),
                             dict(e, request_id=str(uuid4())),
                             dict(e, request_id=str(uuid4()), policy_revision=8)):
                with self.assertRaises(ReplayDenied):
                    append(ledger, modified)
            # Separate independently verified authority namespace, fresh UUID.
            self.assertTrue(append(ledger, dict(e, authority_id="fixture-policy-b",
                                               request_id=str(uuid4()))))

    def test_interrupted_admission_and_observed_result_not_invented_or_retried(self):
        self.initialize()
        first, second = event(), event()
        with d.DurableAuditLedger(self.path) as ledger:
            append(ledger, first)
            append(ledger, second)
            append(ledger, result(second))
        with d.DurableAuditLedger(self.path) as ledger:
            snapshot = ledger.inspect()
            self.assertEqual(snapshot["incomplete"], {first["request_id"]: "pending",
                                                      second["request_id"]: "awaiting_release"})
            self.assertEqual(snapshot["reserved_slots"], 3)
            self.assertEqual(snapshot["head_seq"], 3)
            for row in (first, second):
                with self.assertRaises(ReplayDenied):
                    append(ledger, row)

    def test_capacity_reserves_result_and_release_without_eviction(self):
        self.initialize(3)
        e = event()
        with d.DurableAuditLedger(self.path) as ledger:
            self.assertTrue(append(ledger, e))
            self.assertFalse(append(ledger, event()))
            self.assertTrue(append(ledger, result(e)))
            self.assertFalse(append(ledger, event()))
            self.assertTrue(append(ledger, release(e)))
            self.assertFalse(append(ledger, event()))
            self.assertEqual(ledger.inspect()["head_seq"], 3)
        with d.DurableAuditLedger(self.path) as ledger:
            self.assertFalse(append(ledger, e))
            self.assertEqual(ledger.inspect()["head_seq"], 3)

    def test_invalid_phase_binding_and_unverified_principal_never_record(self):
        self.initialize()
        e = event()
        with d.DurableAuditLedger(self.path) as ledger:
            with self.assertRaises(d.LedgerError):
                append(ledger, result(e))
            append(ledger, e)
            for bad in (release(e), dict(result(e), grant_id="other"),
                        dict(result(e), receipt_id=str(uuid4())),
                        dict(result(e), policy_revision=8)):
                with self.assertRaises(d.LedgerError):
                    append(ledger, bad)
            for bad in (dict(e, session_handle="secret"), dict(e, grants_authority=True),
                        dict(e, principal=None), dict(e, outcome="denied"),
                        dict(e, observed_revision=True)):
                with self.assertRaises(t.ReviewError):
                    append(ledger, bad)
            append(ledger, result(e, "status_unavailable"))
            with self.assertRaises(d.LedgerError):
                append(ledger, result(e))
            self.assertEqual(ledger.inspect()["head_seq"], 2)

    def test_missing_or_unsafe_state_and_single_owner_lock(self):
        with self.assertRaises(OSError):
            d.DurableAuditLedger(self.path)
        self.initialize()
        with self.assertRaises(FileExistsError):
            self.initialize()
        with d.DurableAuditLedger(self.path):
            with self.assertRaises(OSError):
                d.DurableAuditLedger(self.path)
        db = self.path / d.DB
        db.chmod(0o644)
        with self.assertRaises(d.LedgerError):
            d.DurableAuditLedger(self.path)
        db.chmod(0o600)
        target = self.path.parent / "outside.sqlite3"
        db.rename(target)
        db.symlink_to(target)
        with self.assertRaises(d.LedgerError):
            d.DurableAuditLedger(self.path)

    def test_corruption_and_truncated_chain_fail_closed(self):
        self.initialize()
        e = event()
        with d.DurableAuditLedger(self.path) as ledger:
            append(ledger, e)
        db = sqlite3.connect(self.path / d.DB)
        try:
            db.execute("UPDATE events SET payload='{}' WHERE seq=1")
            db.commit()
        finally:
            db.close()
        with self.assertRaises((d.LedgerError, t.ReviewError)):
            d.DurableAuditLedger(self.path)

    def test_tail_deletion_detected_by_transactional_checkpoint(self):
        self.initialize()
        with d.DurableAuditLedger(self.path) as ledger:
            append(ledger, event())
        db = sqlite3.connect(self.path / d.DB)
        try:
            db.execute("DELETE FROM events")
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(d.LedgerError, "audit_checkpoint_mismatch"):
            d.DurableAuditLedger(self.path)

    def test_commit_failure_poisoned_process_and_no_phantom_event(self):
        self.initialize()
        e = event()
        class Fault:
            def __init__(self, db, after):
                self.db, self.after = db, after
            def __getattr__(self, key):
                return getattr(self.db, key)
            def commit(self):
                if self.after:
                    self.db.commit()
                raise sqlite3.OperationalError("fixture commit failure")
        for after in (False, True):
            with d.DurableAuditLedger(self.path) as ledger:
                ledger._db = Fault(ledger._db, after)
                with self.assertRaises(sqlite3.OperationalError):
                    append(ledger, e)
                self.assertFalse(ledger.healthy)
                self.assertFalse(append(ledger, event()))
            with d.DurableAuditLedger(self.path) as ledger:
                self.assertEqual(ledger.inspect()["head_seq"], int(after))
                if after:
                    with self.assertRaises(ReplayDenied):
                        append(ledger, e)

    def test_process_exit_after_committed_admission_and_uncommitted_write(self):
        self.initialize()
        e = event()
        program = (
            "import json,os,sys,time;"
            "from authorization_candidate.durable_audit import DurableAuditLedger;"
            "ledger=DurableAuditLedger(sys.argv[1]);"
            "ok=ledger.append(json.loads(sys.argv[2]),time.monotonic()+3);"
            "os._exit(0 if ok else 2)"
        )
        subprocess.run([sys.executable, "-c", program, str(self.path), json.dumps(e)],
                       check=True, timeout=10)
        # Abrupt process exit while a separate transaction is uncommitted.
        program = (
            "import os,sqlite3,sys;"
            "db=sqlite3.connect(sys.argv[1]);"
            "db.execute('BEGIN IMMEDIATE');"
            "db.execute('UPDATE metadata SET head_seq=999');"
            "os._exit(0)"
        )
        subprocess.run([sys.executable, "-c", program, str(self.path / d.DB)],
                       check=True, timeout=10)
        with d.DurableAuditLedger(self.path) as ledger:
            self.assertEqual(ledger.inspect()["head_seq"], 1)
            self.assertEqual(ledger.inspect()["incomplete"], {e["request_id"]: "pending"})
            with self.assertRaises(ReplayDenied):
                append(ledger, e)

    def test_concurrent_receipt_consumption_has_one_winner(self):
        self.initialize()
        e = event()
        other = dict(e, request_id=str(uuid4()))
        with d.DurableAuditLedger(self.path) as ledger:
            barrier = threading.Barrier(2)
            results = []
            def worker(row):
                barrier.wait(timeout=3)
                try:
                    results.append("admitted" if append(ledger, row) else "unavailable")
                except ReplayDenied:
                    results.append("replay")
            threads = [threading.Thread(target=worker, args=(row,)) for row in (e, other)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(5)
                self.assertFalse(thread.is_alive())
            self.assertCountEqual(results, ["admitted", "replay"])
            self.assertEqual(len(ledger.inspect()["incomplete"]), 1)

    def test_deadline_and_replaced_database_do_not_admit(self):
        self.initialize()
        with d.DurableAuditLedger(self.path) as ledger:
            with self.assertRaises(TimeoutError):
                ledger.append(event(), time.monotonic()-1)
            self.assertEqual(ledger.inspect()["head_seq"], 0)
            (self.path / d.DB).rename(self.path.parent / "moved.sqlite3")
            with self.assertRaises(OSError):
                append(ledger, event())
            self.assertFalse(ledger.healthy)


class DurableBoundary(OwnerFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ledger_path = Path(tmp.name) / "audit"
        d.DurableAuditLedger.initialize(self.ledger_path, 32)
        self.audit = d.DurableAuditLedger(self.ledger_path)
        self.addCleanup(self.audit.close)

    def test_real_tls_durable_admission_and_disclosure_then_restart_replay(self):
        request, authority = self.status_inputs()
        receipt = authority.resolved.receipt_id
        original = self.port.read
        def check_admission(intent, deadline):
            self.assertEqual(self.audit.inspect()["head_seq"], 1)
            return original(intent, deadline)
        self.port.read = check_admission
        self.outcome(request, authority, "observed")
        snapshot = self.audit.inspect()
        self.assertEqual(snapshot["head_seq"], 3)
        self.assertEqual([x["event"]["outcome"] for x in snapshot["events"]],
                         ["admitted_read", "observed", "release_allowed"])
        self.assertEqual(snapshot["events"][0]["event"]["receipt_id"], receipt)
        self.assertEqual(snapshot["events"][0]["event"]["principal"]["subject_id"], "fixture-operator")
        self.assertNotIn(request["session_handle"], json.dumps(snapshot))
        self.audit.close()
        self.audit = d.DurableAuditLedger(self.ledger_path)
        self.addCleanup(self.audit.close)
        # Independent authority wrongly returns an already consumed receipt again.
        authority.used = False
        self.outcome(request, authority, "denied")
        self.assertEqual(len(self.raw_requests), 1)
        self.assertEqual(self.audit.inspect()["events"][-1]["event"]["outcome"], "replay_denied")

    def test_missing_verified_receipt_denied_without_owner_read(self):
        request, authority = self.status_inputs()
        authority.resolved = replace(authority.resolved, receipt_id=None)
        self.outcome(request, authority, "denied")
        self.assertEqual(self.raw_requests, [])
        event = self.audit.inspect()["events"][0]["event"]
        self.assertIsNone(event["principal"])
        self.assertIsNone(event["receipt_id"])

    def test_durable_audit_closed_denies_before_owner(self):
        self.audit.close()
        request, authority = self.status_inputs()
        self.outcome(request, authority, "audit_unavailable")
        self.assertEqual(self.raw_requests, [])

    def test_disclosure_requires_persistent_release_record(self):
        request, authority = self.status_inputs()
        original = self.audit.append
        def fail_release(row, deadline):
            if row["phase"] == "release":
                return False
            return original(row, deadline)
        self.audit.append = fail_release
        self.outcome(request, authority, "audit_unavailable")
        self.assertEqual(len(self.raw_requests), 1)
        self.assertEqual(self.audit.inspect()["incomplete"],
                         {request["intent"]["request_id"]: "awaiting_release"})


if __name__ == "__main__":
    unittest.main()
