"""C.4A real private persistence, restart and actual fenced TLS lab."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from authorization_candidate import atomic_boundary as a
from authorization_candidate import durable_audit as audit
from authorization_candidate import durable_revocation as v
from authorization_candidate import transport as t
from test_atomic_boundary import ChangingAuthority
from test_restricted_broker import OwnerFixture, SERVICE, h


def deadline():
    return time.monotonic() + 3


def make_binding(audit_id=None):
    return v.Binding("fixture-revocation-authority", str(uuid4()), "fixture-host",
                     "fixture-broker", audit_id or str(uuid4()))


def checkpoint(binding, sequence=1, revoked=()):
    return {"schema_version": v.CHECKPOINT, "binding": binding.record(),
            "sequence": sequence, "revoked": v.rows(set(revoked)),
            "grants_authority": False, "actuation_enabled": False}


class FixtureReader:
    """Synthetic trusted adapter; challenge correlation is not cryptography."""
    def __init__(self, cp):
        self.cp = cp
        self.calls = []
        self.available = True
        self.challenge_override = None

    def current(self, binding, challenge, limit):
        t.remaining(limit)
        self.calls.append(challenge)
        if not self.available:
            raise t.AuthorityUnavailable("fixture_offline")
        return v.VerifiedCheckpoint(self.challenge_override or challenge, deepcopy(self.cp))


class RevocationState(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "revocations"
        self.binding = make_binding()
        self.reader = FixtureReader(checkpoint(self.binding))
        v.RevocationStore.initialize(self.path, self.binding)

    def opened(self):
        store = v.RevocationStore(self.path, self.binding)
        self.addCleanup(store.close)
        return store, v.DurableFence(store, self.reader)

    def test_initial_and_reopened_state_never_ready_without_fresh_checkpoint(self):
        store, fence = self.opened()
        self.assertFalse(fence.inspect()["ready"])
        with self.assertRaises(t.AuthorityUnavailable):
            fence.generation()
        self.assertTrue(fence.reconcile(deadline())["ready"])
        first = fence.generation()
        store.close()
        store, fence = self.opened()
        self.assertFalse(fence.inspect()["ready"])
        with self.assertRaises(t.AuthorityUnavailable):
            fence.generation()
        self.assertTrue(fence.reconcile(deadline())["ready"])
        self.assertGreater(fence.generation(), first)
        self.assertEqual(len(set(self.reader.calls)), 2)

    def test_persisted_denials_and_pending_reconciliation_across_restart(self):
        store, fence = self.opened()
        fence.reconcile(deadline())
        denied = {("session", "fixture-issuer", "fixture-session"),
                  ("grant", "fixture-policy", "fixture-grant"),
                  ("receipt", "fixture-policy", str(uuid4()))}
        for item in denied:
            fence.revoke(*item, deadline())
        snapshot = fence.inspect()
        self.assertFalse(snapshot["ready"])
        self.assertTrue(snapshot["state"]["pending"])
        self.assertEqual(v.keys(snapshot["state"]["revoked"]), denied)
        store.close()
        store, fence = self.opened()
        self.assertEqual(fence.inspect()["state"], snapshot["state"])
        self.reader.cp = checkpoint(self.binding, 2, denied)
        fence.reconcile(deadline())
        self.assertTrue(fence.inspect()["ready"])
        self.assertEqual(v.keys(fence.inspect()["state"]["revoked"]), denied)

    def test_stale_or_missing_revocation_checkpoint_cannot_clear_pending(self):
        store, fence = self.opened()
        fence.reconcile(deadline())
        fence.revoke("grant", "fixture-policy", "fixture-grant", deadline())
        snapshot = store.snapshot()
        for candidate in (checkpoint(self.binding, 1),
                          checkpoint(self.binding, 2)):
            store.close()
            store, fence = self.opened()
            self.reader.cp = candidate
            with self.assertRaises(v.RevocationError):
                fence.reconcile(deadline())
            self.assertFalse(fence.inspect()["ready"])
            self.assertEqual(store.snapshot(), snapshot)

    def test_checkpoint_regression_and_same_sequence_equivocation(self):
        self.reader.cp = checkpoint(self.binding, 7)
        store, fence = self.opened()
        fence.reconcile(deadline())
        for candidate in (checkpoint(self.binding, 6),
                          checkpoint(self.binding, 7, {("grant", "fixture-policy", "other")})):
            store.close()
            store, fence = self.opened()
            self.reader.cp = candidate
            with self.assertRaises(v.RevocationError):
                fence.reconcile(deadline())
            self.assertEqual(store.snapshot()["checkpoint"]["sequence"], 7)
            self.assertFalse(fence.inspect()["ready"])

    def test_invalidate_requires_new_checkpoint_even_if_denials_unchanged(self):
        store, fence = self.opened()
        fence.reconcile(deadline())
        fence.invalidate(deadline())
        self.assertTrue(store.snapshot()["pending"])
        store.close()
        store, fence = self.opened()
        with self.assertRaises(v.RevocationError):
            fence.reconcile(deadline())
        store.close()
        store, fence = self.opened()
        self.reader.cp = checkpoint(self.binding, 2)
        self.assertTrue(fence.reconcile(deadline())["ready"])

    def test_offline_challenge_and_binding_mismatch_fail_closed(self):
        store, fence = self.opened()
        self.reader.available = False
        with self.assertRaises(t.AuthorityUnavailable):
            fence.reconcile(deadline())
        self.assertFalse(fence.inspect()["ready"])
        self.reader.available = True
        # A faulted in-process fence is not reset by a subsequent positive result.
        with self.assertRaises(t.AuthorityUnavailable):
            fence.reconcile(deadline())
        for kind in ("challenge", "binding", "shape"):
            store.close()
            store, fence = self.opened()
            self.reader.cp = checkpoint(self.binding)
            self.reader.challenge_override = str(uuid4()) if kind == "challenge" else None
            if kind == "binding":
                self.reader.cp["binding"]["lineage_id"] = str(uuid4())
            if kind == "shape":
                self.reader.cp["sequence"] = True
            with self.assertRaises(v.RevocationError):
                fence.reconcile(deadline())
            self.assertFalse(fence.inspect()["ready"])
            self.assertIsNone(store.snapshot()["checkpoint"])

    def test_checkpoint_contract_rejects_duplicate_unsorted_unknown_and_authority_claim(self):
        base = checkpoint(self.binding)
        row = v.denial("grant", "fixture-policy", "one")
        for cp in (dict(base, revoked=[row, row]),
                   dict(base, revoked=[v.denial("grant", "fixture-policy", "z"), row]),
                   dict(base, grants_authority=True),
                   dict(base, token="secret"),
                   dict(base, revoked=[dict(row, reference="UPPER")] ),
                   dict(base, sequence=1.0)):
            with self.assertRaises(v.RevocationError):
                v.validate_checkpoint(cp, self.binding)

    def test_receipt_uuid_accepts_numeric_and_alpha_first_hex(self):
        for receipt in ("01234567-89ab-4def-8abc-0123456789ab",
                        "a1234567-89ab-4def-8abc-0123456789ab"):
            cp = checkpoint(self.binding, 1, {("receipt", "fixture-policy", receipt)})
            self.assertEqual(v.validate_checkpoint(cp, self.binding), cp)
        cp = checkpoint(self.binding, 1, {("grant", "fixture-policy", "fixture-grant")})
        cp["revoked"][0]["reference"] = "01234567-89ab-4def-8abc-0123456789ab"
        with self.assertRaises(v.RevocationError):
            v.validate_checkpoint(cp, self.binding)

    def test_creation_only_lock_and_exact_binding(self):
        with self.assertRaises(FileExistsError):
            v.RevocationStore.initialize(self.path, self.binding)
        store, fence = self.opened()
        with self.assertRaises(OSError):
            v.RevocationStore(self.path, self.binding)
        with self.assertRaises(v.RevocationError):
            v.DurableFence(store, self.reader)
        store.close()
        with self.assertRaises(v.RevocationError):
            v.RevocationStore(self.path, replace(self.binding, audit_ledger_id=str(uuid4())))

    def test_missing_corrupt_unsafe_state_refuses_reopen(self):
        path = self.path / v.STATE
        original = path.read_bytes()
        path.chmod(0o644)
        with self.assertRaises(v.RevocationError):
            v.RevocationStore(self.path, self.binding)
        path.chmod(0o600)
        path.write_bytes(b'{"payload":{}}\n')
        with self.assertRaises(v.RevocationError):
            v.RevocationStore(self.path, self.binding)
        path.write_bytes(original)
        path.unlink()
        with self.assertRaises(OSError):
            v.RevocationStore(self.path, self.binding)

    def test_store_rejects_denial_removal_and_in_process_replacement(self):
        store, fence = self.opened()
        fence.reconcile(deadline())
        fence.revoke("grant", "fixture-policy", "fixture-grant", deadline())
        state = store.snapshot()
        state["revoked"] = []
        state["generation"] += 1
        with self.assertRaises(v.RevocationError):
            store.commit(state)
        self.assertFalse(store.healthy)
        store.close()
        store, fence = self.opened()
        (self.path / v.STATE).unlink()
        with self.assertRaises(t.AuthorityUnavailable):
            fence.generation()
        self.assertFalse(store.healthy)

    def test_write_failure_before_and_after_atomic_replace_never_acknowledged(self):
        original = v.atomic
        for after in (False, True):
            store, fence = self.opened()
            self.reader.cp = checkpoint(self.binding, 1)
            fence.reconcile(deadline())
            def fail(fd, state, **owner_context):
                if after:
                    original(fd, state, **owner_context)
                raise OSError("fixture_write_failure")
            with patch.object(v, "atomic", side_effect=fail):
                with self.assertRaises(OSError):
                    fence.revoke("grant", "fixture-policy", "fixture-grant", deadline())
            with self.assertRaises(t.AuthorityUnavailable):
                fence.generation()
            store.close()
            with v.RevocationStore(self.path, self.binding) as reopened:
                snapshot = reopened.snapshot()
                self.assertEqual(snapshot["pending"], after)
                self.assertEqual(len(snapshot["revoked"]), int(after))

    def test_process_exit_after_durable_revocation_preserves_denial(self):
        program = """
import os,sys,json,time
from authorization_candidate.durable_revocation import Binding,RevocationStore,DurableFence
class Reader:
    def current(self,*args):
        raise RuntimeError("unused")
binding=Binding(**json.loads(sys.argv[2]))
store=RevocationStore(sys.argv[1],binding)
fence=DurableFence(store,Reader())
fence.revoke("grant","fixture-policy","fixture-grant",time.monotonic()+3)
os._exit(0)
"""
        subprocess.run([sys.executable, "-c", program, str(self.path), json.dumps(self.binding.record())],
                       check=True, timeout=10)
        store, fence = self.opened()
        state = store.snapshot()
        self.assertTrue(state["pending"])
        self.assertIn(("grant", "fixture-policy", "fixture-grant"), v.keys(state["revoked"]))
        self.assertFalse(fence.inspect()["ready"])

    def test_blocked_and_capacity_exhausted_state_persists(self):
        self.reader.cp = checkpoint(self.binding, 1, {("grant", "fixture-policy", "one")})
        store, fence = self.opened()
        with patch.object(v, "MAX_DENIALS", 1):
            fence.reconcile(deadline())
            with self.assertRaises(t.AuthorityUnavailable):
                fence.revoke("grant", "fixture-policy", "two", deadline())
        self.assertTrue(store.snapshot()["blocked"])
        store.close()
        store, fence = self.opened()
        with self.assertRaises(t.AuthorityUnavailable):
            fence.reconcile(deadline())
        self.assertFalse(fence.inspect()["ready"])


class DurableRevocationBoundary(OwnerFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        audit.DurableAuditLedger.initialize(root / "audit", 64)
        self.audit = audit.DurableAuditLedger(root / "audit")
        self.addCleanup(self.audit.close)
        self.binding = make_binding(self.audit.header["ledger_id"])
        self.path = root / "revocation"
        v.RevocationStore.initialize(self.path, self.binding)
        self.reader = FixtureReader(checkpoint(self.binding))
        self.reopen()
        # Explicit synthetic probe. No host or hardware I/O.
        def runner(argv, **kwargs):
            from types import SimpleNamespace
            self.calls.append(list(argv))
            if argv[:3] != [h.SYSTEMCTL, "--user", "show"]:
                raise AssertionError("unexpected host command")
            return SimpleNamespace(returncode=0, stdout=(
                "LoadState=loaded\nActiveState=active\nUnitFileState=disabled\nSubState=running\n"),
                stderr="")
        self.owner = a.RestrictedOwner(h.Broker,
            {"schema_version": h.ALLOWLIST_SCHEMA, "services": [deepcopy(SERVICE)]},
            runner, "fixture-host")

    def reopen(self):
        self.store = v.RevocationStore(self.path, self.binding)
        self.addCleanup(self.store.close)
        self.fence = v.DurableFence(self.store, self.reader)

    def inputs_live(self):
        request, fixture = self.status_inputs()
        return request, ChangingAuthority(fixture)

    def exchange(self, request, authority, *, client="client"):
        profile = v.DurableStatusProfile(self.owner, self.audit, authority, self.fence)
        def handler(left, context):
            profile.serve_connected(left, context, peer_pins={self.pin("client"): "fixture-client"}, timeout=3)
        return super().exchange(request, authority, client=client, handler=handler)

    def test_tls_restarts_block_before_reconcile_and_deny_revoked_after_reconcile(self):
        request, authority = self.inputs_live()
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])
        self.fence.reconcile(deadline())
        request, authority = self.inputs_live()
        self.outcome(request, authority, "observed")
        self.assertEqual(len(self.calls), 1)
        self.fence.revoke("grant", "fixture-policy", "fixture-grant", deadline())
        self.store.close()
        self.reopen()
        request, authority = self.inputs_live()
        self.outcome(request, authority, "authority_unavailable")
        self.reader.cp = checkpoint(self.binding, 2, {("grant", "fixture-policy", "fixture-grant")})
        self.fence.reconcile(deadline())
        # Deliberately stale positive identity resolver; persistent local denial wins.
        request, authority = self.inputs_live()
        self.outcome(request, authority, "denied")
        self.assertEqual(len(self.calls), 1)

    def test_durable_profile_rejects_volatile_fence_and_wrong_audit_lineage(self):
        _, authority = self.inputs_live()
        with self.assertRaises(v.RevocationError):
            v.DurableStatusProfile(self.owner, self.audit, authority, a.LocalFence())
        other_path = self.path.parent / "other-audit"
        audit.DurableAuditLedger.initialize(other_path)
        with audit.DurableAuditLedger(other_path) as other:
            with self.assertRaises(v.RevocationError):
                v.DurableStatusProfile(self.owner, other, authority, self.fence)

    def test_consumed_receipt_stays_denied_after_store_and_audit_reopen(self):
        self.fence.reconcile(deadline())
        request, authority = self.inputs_live()
        self.outcome(request, authority, "observed")
        self.store.close()
        audit_path = self.audit.path
        self.audit.close()
        self.audit = audit.DurableAuditLedger(audit_path)
        self.addCleanup(self.audit.close)
        self.reopen()
        self.fence.reconcile(deadline())
        authority.fixture.used = False
        self.outcome(request, authority, "denied")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.audit.inspect()["events"][-1]["event"]["outcome"], "replay_denied")


if __name__ == "__main__":
    unittest.main()
