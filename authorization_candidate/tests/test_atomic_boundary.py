"""C.3 local fence, real TLS and SQLite, actual owner with mock probes."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import socket
import threading
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from authorization_candidate import atomic_boundary as a
from authorization_candidate import durable_audit as d
from authorization_candidate import restricted_broker as r
from authorization_candidate import transport as t
from test_restricted_broker import OwnerFixture, SERVICE, h


class ChangingAuthority:
    """Mutable independent fixture authority: no actual external IdP."""
    def __init__(self, fixture):
        self.fixture = fixture
        self.current = deepcopy(fixture.resolved)
        self.refresh_calls = 0
        self.change_at = None
        self.change = None

    def resolve(self, *args):
        return self.fixture.resolve(*args)

    def refresh(self, peer, intent, receipt, deadline):
        t.remaining(deadline)
        self.refresh_calls += 1
        if self.change_at == self.refresh_calls and self.change:
            self.change(self)
        return deepcopy(self.current)


class FencedBoundary(OwnerFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "audit"
        d.DurableAuditLedger.initialize(path, 64)
        self.audit = d.DurableAuditLedger(path)
        self.addCleanup(self.audit.close)
        self.fence = a.LocalFence()

        def runner(argv, **kwargs):
            self.calls.append(list(argv))
            if argv[:3] != [h.SYSTEMCTL, "--user", "show"] or argv[3] != SERVICE["service_ref"]:
                raise AssertionError("unexpected host action")
            return SimpleNamespace(returncode=0, stdout=(
                "LoadState=loaded\nActiveState=active\nUnitFileState=disabled\nSubState=running\n"),
                stderr="")
        self.owner = a.RestrictedOwner(h.Broker,
                                       {"schema_version": h.ALLOWLIST_SCHEMA, "services": [deepcopy(SERVICE)]},
                                       runner, "fixture-host")
        self.ledger_path = path

    def inputs_live(self, **changes):
        request, fixture = self.status_inputs(**changes)
        return request, ChangingAuthority(fixture)

    def exchange(self, request, authority, *, client="client"):
        profile = a.FencedStatusProfile(self.owner, self.audit, authority, self.fence)
        def handler(left, context):
            profile.serve_connected(left, context, peer_pins={self.pin("client"): "fixture-client"}, timeout=3)
        return super().exchange(request, authority, client=client, handler=handler)

    def phases(self):
        return [x["event"]["outcome"] for x in self.audit.inspect()["events"]]

    def test_real_tls_requires_durable_admission_current_authority_and_release(self):
        request, authority = self.inputs_live()
        self.outcome(request, authority, "observed")
        self.assertEqual(authority.refresh_calls, 4)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.phases(), ["admitted_read", "observed", "release_allowed"])

    def test_revoked_between_resolve_and_admission_no_owner_read(self):
        request, authority = self.inputs_live()
        authority.change_at = 1
        authority.change = lambda x: setattr(x, "current", None)
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.phases(), ["authority_unavailable"])

    def test_revoked_after_commit_no_probe_receipt_remains_consumed(self):
        request, authority = self.inputs_live()
        original = deepcopy(authority.current)
        authority.change_at = 2
        authority.change = lambda x: setattr(x, "current", None)
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.phases(), ["admitted_read", "authority_unavailable"])
        authority.current = original
        authority.fixture.used = False
        self.outcome(request, authority, "denied")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.phases()[-1], "replay_denied")

    def test_revoked_after_probe_no_disclosure(self):
        request, authority = self.inputs_live()
        authority.change_at = 3
        authority.change = lambda x: setattr(x, "current", None)
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.phases(), ["admitted_read", "observed", "authority_unavailable"])

    def test_revocation_after_release_commit_before_send_withholds(self):
        request, authority = self.inputs_live()
        authority.change_at = 4
        authority.change = lambda x: setattr(x, "current", None)
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.phases(), ["admitted_read", "observed", "release_allowed"])

    def test_changed_same_revision_policy_and_receipt_are_not_reusable(self):
        for variant in ("policy", "receipt", "principal", "clock"):
            request, authority = self.inputs_live()
            current = authority.current
            if variant == "policy":
                policy = deepcopy(current.context.verified_policy)
                policy["expires_ms"] -= 1
                authority.current = replace(current, context=replace(current.context, verified_policy=policy))
            elif variant == "receipt":
                authority.current = replace(current, receipt_id=str(uuid4()))
            elif variant == "principal":
                principal = replace(current.context.principal, subject_id="other")
                authority.current = replace(current, context=replace(current.context, principal=principal))
            else:
                authority.current = replace(current, context=replace(current.context, clock_domain="other"))
            self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])

    def test_local_revoked_grant_session_or_receipt_overrides_stale_positive_resolver(self):
        for kind in ("session", "grant", "receipt"):
            request, authority = self.inputs_live()
            self.fence = a.LocalFence()
            c = authority.current.context
            owner = c.principal.issuer_id if kind == "session" else c.policy_authority_id
            ref = (c.principal.session_id if kind == "session" else
                   request["intent"]["grant_id"] if kind == "grant" else authority.current.receipt_id)
            self.fence.revoke(kind, owner, ref, time.monotonic()+2)
            self.outcome(request, authority, "denied")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.phases(), ["denied"] * 3)

    def test_local_revocation_between_regions_withholds_observation(self):
        request, authority = self.inputs_live()
        released = threading.Event()
        invalidated = threading.Event()
        original_guard = self.fence.guard
        count = [0]

        @contextmanager
        def coordinated(deadline):
            with original_guard(deadline) as lock:
                count[0] += 1
                yield lock
            # First region has completed and relinquished the actual lock.
            if count[0] == 1:
                released.set()
                if not invalidated.wait(2):
                    raise AssertionError("revocation did not complete")

        def revoke():
            if released.wait(2):
                self.fence.revoke("grant", "fixture-policy", "fixture-grant", time.monotonic()+2)
                invalidated.set()

        thread = threading.Thread(target=revoke, daemon=True)
        thread.start()
        try:
            with patch.object(self.fence, "guard", coordinated):
                self.outcome(request, authority, "authority_unavailable")
        finally:
            thread.join(3)
        self.assertTrue(invalidated.is_set())
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.phases(), ["admitted_read", "observed", "authority_unavailable"])

    def test_real_local_fence_serializes_revocation_with_guard(self):
        started = threading.Event()
        finished = threading.Event()
        def revoke():
            started.set()
            self.fence.revoke("grant", "fixture-policy", "fixture-grant", time.monotonic()+2)
            finished.set()
        with self.fence.guard(time.monotonic()+2):
            thread = threading.Thread(target=revoke, daemon=True)
            thread.start()
            self.assertTrue(started.wait(1))
            self.assertFalse(finished.is_set())
            self.assertEqual(self.fence.generation(), 0)
        thread.join(3)
        self.assertTrue(finished.is_set())
        with self.fence.guard(time.monotonic()+2):
            self.assertEqual(self.fence.generation(), 1)

    def test_missing_refresh_volatile_audit_and_failed_fence_are_not_permitted(self):
        request, authority = self.inputs_live()
        with self.assertRaises(t.ReviewError):
            a.FencedStatusProfile(self.owner, object(), authority, self.fence)
        with self.assertRaises(t.ReviewError):
            a.FencedStatusProfile(self.owner, self.audit, authority.fixture, self.fence)
        self.fence.fail_closed(time.monotonic()+2)
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])

    def test_raw_legacy_dispatch_and_c1_port_cannot_use_restricted_owner(self):
        request, authority = self.inputs_live()
        raw = r.owner_request(request["intent"])
        for action in ("status", "acquisition.start", "acquisition.stop"):
            row = dict(raw, action=action)
            if action != "status":
                row["expected_status_revision"] = 42
            reply = self.owner._broker.process(row)
            self.assertEqual(reply["disposition"], "rejected")
            self.assertEqual(reply["error_code"], "restricted_profile")
        old = r.OwnerStatusPort(self.owner._broker, "fixture-host")
        with self.assertRaises(t.ReviewError):
            old.read(request["intent"], time.monotonic()+2)
        self.assertEqual(self.calls, [])

    def test_actual_legacy_socket_handler_rejects_raw_status_and_lifecycle(self):
        import json
        request, authority = self.inputs_live()
        for action in ("status", "acquisition.start"):
            row = dict(r.owner_request(request["intent"]), action=action)
            if action != "status":
                row["expected_status_revision"] = 42
            left, right = socket.socketpair()
            def worker():
                with left:
                    h.handle_connection(self.owner._broker, left)
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            try:
                with right:
                    right.settimeout(2)
                    right.sendall(json.dumps(row).encode() + b"\n")
                    data = b""
                    while b"\n" not in data:
                        chunk = right.recv(2048)
                        if not chunk:
                            break
                        data += chunk
                    reply = json.loads(data)
                    self.assertEqual(reply["disposition"], "rejected")
                    self.assertEqual(reply["error_code"], "restricted_profile")
            finally:
                thread.join(3)
                self.assertFalse(thread.is_alive())
        self.assertEqual(self.calls, [])

    def test_replay_after_reopen_stays_denied_with_fresh_authority(self):
        request, authority = self.inputs_live()
        self.outcome(request, authority, "observed")
        self.audit.close()
        self.audit = d.DurableAuditLedger(self.ledger_path)
        self.addCleanup(self.audit.close)
        self.fence = a.LocalFence()
        authority.fixture.used = False
        self.outcome(request, authority, "denied")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.phases()[-1], "replay_denied")

    def test_unserialized_revocation_poison_blocks_later_requests(self):
        outcomes = []
        def notify():
            try:
                self.fence.revoke("grant", "fixture-policy", "fixture-grant",
                                  time.monotonic()+0.05)
            except TimeoutError:
                outcomes.append("timeout")
        with self.fence.guard(time.monotonic()+2):
            thread = threading.Thread(target=notify)
            thread.start()
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(outcomes, ["timeout"])
            with self.assertRaises(t.AuthorityUnavailable):
                self.fence.generation()
        request, authority = self.inputs_live()
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])

    def test_local_revocation_overflow_fails_closed(self):
        with patch.object(a, "MAX_REVOCATIONS", 1):
            self.fence.revoke("grant", "fixture-policy", "first", time.monotonic()+2)
            with self.assertRaises(t.AuthorityUnavailable):
                self.fence.revoke("grant", "fixture-policy", "second", time.monotonic()+2)
        request, authority = self.inputs_live()
        self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
