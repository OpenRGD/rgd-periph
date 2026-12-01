"""Actual TLS/HTTP authority peer, independent synthetic records, no IdP or listener."""
from copy import deepcopy
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socket
import threading
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from urllib.parse import parse_qs
import unittest
from uuid import uuid4

from authorization_candidate import atomic_boundary as a
from authorization_candidate import durable_audit as d
from authorization_candidate import durable_revocation as v
from authorization_candidate import external_authority as e
from authorization_candidate import transport as t
from authorization_candidate.evaluate import STATUS
from test_durable_revocation import checkpoint, make_binding
from test_restricted_broker import OwnerFixture, SERVICE, h


class AuthorityPeer:
    """Test-only endpoint: no issuance, independently provisioned records.

    Real HTTPS over fresh socketpairs, distinct certs, no network bind/listener.
    Never prints forms, tokens or remote response content.
    """
    def __init__(self, test, binding):
        self.test = test
        self.binding = binding
        self.cp = checkpoint(binding)
        self.calls = []
        self.threads = []
        self.record = None
        self.handle = None
        self.active = True
        self.mutate = None
        self.override = None
        self.refresh_count = 0

    def provision(self, handle, resolved, actor_kind="human"):
        self.handle = handle
        c = resolved.context
        self.record = {"active": True, "iss": "https://issuer-lab.invalid",
                       "sub": c.principal.subject_id, "client_id": c.principal.client_id,
                       "aud": c.audience, "scope": STATUS,
                       "iat": 99990, "nbf": 99990, "exp": 100060,
                       "cnf": {"x5t#S256": e.certificate_thumbprint(resolved.peer.certificate_sha256)},
                       "rgd_review": {
                           "challenge": "", "intent_sha256": d.digest(resolved.intent),
                           "receipt_id": resolved.receipt_id, "session_id": c.principal.session_id,
                           "actor_kind": actor_kind, "clock_domain": c.clock_domain,
                           "session_expires_ms": c.session_expires_ms,
                           "policy": deepcopy(c.verified_policy), "checkpoint_sequence": 0,
                           "checkpoint_sha256": ""}}

    def answer(self, path, fields):
        self.calls.append(path)
        if path == "/lab/checkpoint":
            if set(fields) != {"challenge", "binding"} or fields["binding"] != d.canonical(self.binding.record()):
                return {"active": False}
            row = {"challenge": fields["challenge"], "checkpoint": deepcopy(self.cp)}
        else:
            extra = {"rgd_challenge", "rgd_intent_sha256", "rgd_peer_thumbprint", "rgd_audience"}
            expected = extra | ({"token", "token_type_hint"} if path == "/introspect" else {"receipt_id"})
            if (path not in ("/introspect", "/lab/refresh") or set(fields) != expected
                    or not self.active or self.record is None):
                return {"active": False}
            if path == "/introspect" and (fields["token"] != self.handle
                                        or fields["token_type_hint"] != "access_token"):
                return {"active": False}
            if path == "/lab/refresh":
                self.refresh_count += 1
                if fields["receipt_id"] != self.record["rgd_review"]["receipt_id"]:
                    return {"active": False}
            row = deepcopy(self.record)
            if (fields["rgd_intent_sha256"] != row["rgd_review"]["intent_sha256"]
                    or fields["rgd_peer_thumbprint"] != row["cnf"]["x5t#S256"]
                    or fields["rgd_audience"] != row["aud"]):
                return {"active": False}
            row["rgd_review"].update(challenge=fields["rgd_challenge"],
                                      checkpoint_sequence=self.cp["sequence"],
                                      checkpoint_sha256=d.digest(self.cp))
        if self.mutate:
            row = self.mutate(path, row)
        return row

    def dial(self, deadline):
        left, right = socket.socketpair()
        peer = self
        root = self.test.root
        ctx = t.server_context(root / "lab-ca.pem", root / "authority-server.pem",
                               root / "authority-server.key")

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                self.close_connection = True
                size = int(self.headers["Content-Length"])
                if not 0 < size <= 4096:
                    return
                form = parse_qs(self.rfile.read(size).decode("ascii"), strict_parsing=True)
                if any(len(values) != 1 for values in form.values()):
                    return
                fields = {key: values[0] for key, values in form.items()}
                row = peer.answer(self.path, fields)
                raw = json.dumps(row, separators=(",", ":")).encode("utf-8")
                status, headers = 200, [("Content-Type", "application/json"),
                                        ("Content-Length", str(len(raw)))]
                if peer.override is not None:
                    status, headers, raw = peer.override
                self.send_response(status)
                self.send_header("Connection", "close")
                for key, value in headers:
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)

        def serve():
            try:
                with right:
                    with t.handshake(right, ctx, server_side=True, deadline=deadline) as stream:
                        if t.peer_pin(stream) != self.test.pin("authority-reader"):
                            return
                        stream.settimeout(t.remaining(deadline))
                        Handler(stream, ("local", 0), SimpleNamespace())
            except (OSError, ValueError):
                pass

        thread = threading.Thread(target=serve, daemon=True)
        self.threads.append(thread)
        thread.start()
        return left

    def close(self):
        for thread in self.threads:
            thread.join(4)
            if thread.is_alive():
                raise AssertionError("authority fixture thread did not exit")


class ExternalAuthorityBoundary(OwnerFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        d.DurableAuditLedger.initialize(root / "audit", 128)
        self.audit = d.DurableAuditLedger(root / "audit")
        self.addCleanup(self.audit.close)
        self.binding = make_binding(self.audit.header["ledger_id"])
        self.path = root / "revocations"
        v.RevocationStore.initialize(self.path, self.binding)
        self.service = AuthorityPeer(self, self.binding)
        self.addCleanup(self.service.close)
        self.wall_lower = 100000
        self.wall_upper = 100001
        self.clock_domain = "fixture-boot"
        self.now_ms = 1000
        self.local_available = True

        def runner(argv, **kwargs):
            self.calls.append(list(argv))
            if argv[:3] != [h.SYSTEMCTL, "--user", "show"] or argv[3] != SERVICE["service_ref"]:
                raise AssertionError("unexpected host operation")
            return SimpleNamespace(returncode=0, stdout=(
                "LoadState=loaded\nActiveState=active\nUnitFileState=disabled\nSubState=running\n"),
                stderr="")

        self.owner = a.RestrictedOwner(h.Broker,
            {"schema_version": h.ALLOWLIST_SCHEMA, "services": [deepcopy(SERVICE)]},
            runner, "fixture-host")
        self.reopen()

    def clock(self):
        return e.ReceiverTime(self.clock_domain, self.now_ms, self.wall_lower, self.wall_upper)

    def local_facts(self, scope):
        return e.LocalFacts(scope, self.local_available and
                            self.owner._port.service_for(scope.record()) is not None,
                            self.audit.healthy, "sensor_observation", frozenset((STATUS,)))

    def checkpoint_local(self):
        state = self.store.snapshot()
        return state["checkpoint"] if not state["pending"] and not state["blocked"] else None

    def http(self, *, name="authority-reader", hostname="authority-lab.invalid", pin=None):
        return e.AuthorityHTTP(self.service.dial, self.client(name), hostname,
                               pin or self.pin("authority-server"))

    def reopen(self, actor_kind="human"):
        self.store = v.RevocationStore(self.path, self.binding)
        self.addCleanup(self.store.close)
        profile = e.AuthorityProfile("https://issuer-lab.invalid", "fixture-issuer",
                                     "fixture-policy", actor_kind, self.binding)
        self.authority = e.ExternalAuthority(self.http(), profile, clock=self.clock,
                                             facts=self.local_facts, current_checkpoint=self.checkpoint_local)
        self.fence = v.DurableFence(self.store, self.authority)

    def reconcile(self):
        return self.fence.reconcile(time.monotonic()+3)

    def provision(self, actor_kind="human"):
        request, fixture = self.status_inputs()
        request["intent"]["request_id"] = str(uuid4())
        resolved = replace(fixture.resolved, intent=deepcopy(request["intent"]))
        self.service.provision(fixture.handle, resolved, actor_kind)
        return request, resolved

    def exchange(self, request, authority=None, *, client="client"):
        profile = v.DurableStatusProfile(self.owner, self.audit, self.authority, self.fence)
        def handler(left, context):
            profile.serve_connected(left, context, peer_pins={self.pin("client"): "fixture-client"}, timeout=3)
        return super().exchange(request, self.authority, client=client, handler=handler)

    def test_actual_https_checkpoint_introspection_refresh_owner_audit(self):
        request, resolved = self.provision()
        self.outcome(request, self.authority, "authority_unavailable")
        self.assertEqual(self.service.calls, [])
        self.assertTrue(self.reconcile()["ready"])
        self.outcome(request, self.authority, "observed")
        self.assertEqual(self.service.calls, ["/lab/checkpoint", "/introspect"] + ["/lab/refresh"] * 4)
        self.assertEqual(len(self.calls), 1)
        events = self.audit.inspect()["events"]
        self.assertEqual([row["event"]["outcome"] for row in events[-3:]],
                         ["admitted_read", "observed", "release_allowed"])
        self.assertEqual(events[-3]["event"]["receipt_id"], resolved.receipt_id)
        self.assertNotIn(request["session_handle"], json.dumps(events))

    def test_no_token_cache_inactive_and_replayed_receipt_denied(self):
        self.reconcile()
        request, resolved = self.provision()
        self.service.active = False
        self.outcome(request, self.authority, "denied")
        self.assertEqual(self.calls, [])
        self.service.active = True
        self.outcome(request, self.authority, "observed")
        self.outcome(request, self.authority, "denied")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.audit.inspect()["events"][-1]["event"]["outcome"], "replay_denied")

    def test_independent_certificate_binding_and_exact_active_claims(self):
        self.reconcile()
        for field, value in (("iss", "https://other.invalid"), ("aud", "other-audience"),
                             ("scope", "acquisition.start"), ("client_id", "other-client"),
                             ("sub", "other-subject"), ("active", 1),
                             ("cnf", {"x5t#S256": e.certificate_thumbprint(self.pin("unapproved"))})):
            request, resolved = self.provision()
            def change(path, row):
                return dict(row, **{field: value})
            self.service.mutate = change
            self.outcome(request, self.authority, "denied")
        self.assertEqual(self.calls, [])

    def test_challenge_receipt_and_exact_intent_not_caller_echo(self):
        self.reconcile()
        for key, value in (("challenge", str(uuid4())), ("intent_sha256", "0"*64),
                           ("receipt_id", "not-a-receipt"), ("actor_kind", "workload")):
            request, resolved = self.provision()
            def change(path, row):
                row["rgd_review"][key] = value
                return row
            self.service.mutate = change
            self.outcome(request, self.authority, "denied")
        self.service.mutate = None
        request, resolved = self.provision()
        request["intent"]["request_id"] = str(uuid4())
        self.outcome(request, self.authority, "denied")
        self.assertEqual(self.calls, [])

    def test_clock_interval_and_local_registration_not_remote_boolean(self):
        self.reconcile()
        for key, value in (("nbf", self.wall_lower+1), ("iat", self.wall_lower+1),
                           ("exp", self.wall_upper), ("exp", self.wall_upper+2)):
            request, resolved = self.provision()
            self.service.mutate = lambda path, row, k=key, val=value: dict(row, **{k: val})
            self.outcome(request, self.authority, "denied")
        self.service.mutate = None
        request, resolved = self.provision()
        self.clock_domain = "foreign-boot"
        self.outcome(request, self.authority, "denied")
        self.clock_domain = "fixture-boot"
        self.local_available = False
        self.outcome(request, self.authority, "denied")
        self.assertEqual(self.calls, [])

    def test_same_revision_policy_change_on_refresh_withholds(self):
        self.reconcile()
        request, resolved = self.provision()
        def change(path, row):
            if path == "/lab/refresh":
                row["rgd_review"]["policy"]["expires_ms"] -= 1
            return row
        self.service.mutate = change
        self.outcome(request, self.authority, "authority_unavailable")
        self.assertEqual(self.calls, [])

    def test_remote_revocation_during_refresh_withholds_and_consumes(self):
        self.reconcile()
        request, resolved = self.provision()
        def change(path, row):
            if path == "/lab/refresh" and self.service.refresh_count == 2:
                return {"active": False}
            return row
        self.service.mutate = change
        self.outcome(request, self.authority, "authority_unavailable")
        self.assertEqual(self.calls, [])
        self.service.mutate = None
        self.outcome(request, self.authority, "denied")
        self.assertEqual(self.audit.inspect()["events"][-1]["event"]["outcome"], "replay_denied")

    def test_new_checkpoint_after_read_blocks_release_and_requires_reconciliation(self):
        self.reconcile()
        request, resolved = self.provision()
        old = deepcopy(self.service.cp)
        new = checkpoint(self.binding, 2, {("grant", "fixture-policy", "fixture-grant")})
        def change(path, row):
            if path == "/lab/refresh" and self.service.refresh_count == 3:
                self.service.cp = deepcopy(new)
                row["rgd_review"].update(checkpoint_sequence=2, checkpoint_sha256=d.digest(new))
            return row
        self.service.mutate = change
        self.outcome(request, self.authority, "authority_unavailable")
        self.assertEqual(len(self.calls), 1)
        self.service.mutate = None
        self.service.cp = old
        request, _ = self.provision()
        self.outcome(request, self.authority, "authority_unavailable")
        self.service.cp = new
        self.reconcile()
        request, _ = self.provision()
        self.outcome(request, self.authority, "denied")
        self.assertEqual(len(self.calls), 1)

    def test_restart_checkpoint_authority_cannot_omit_persisted_denial(self):
        self.reconcile()
        self.fence.revoke("grant", "fixture-policy", "fixture-grant", time.monotonic()+3)
        self.store.close()
        self.reopen()
        request, _ = self.provision()
        self.outcome(request, self.authority, "authority_unavailable")
        self.service.cp = checkpoint(self.binding, 2)
        with self.assertRaises(v.RevocationError):
            self.reconcile()
        self.assertFalse(self.fence.inspect()["ready"])
        self.store.close()
        self.reopen()
        self.service.cp = checkpoint(self.binding, 2, {("grant", "fixture-policy", "fixture-grant")})
        self.reconcile()
        request, _ = self.provision()
        self.outcome(request, self.authority, "denied")
        self.assertEqual(self.calls, [])

    def test_workload_profile_is_distinct_and_does_not_grant_lifecycle(self):
        self.store.close()
        self.reopen(actor_kind="workload")
        self.reconcile()
        request, _ = self.provision(actor_kind="workload")
        self.outcome(request, self.authority, "observed")
        request, resolved = self.provision(actor_kind="workload")
        request["intent"]["capability"] = "acquisition.start"
        request["intent"]["expected_status_revision"] = 42
        calls = len(self.service.calls)
        self.assertIsNone(self.authority.resolve(request["session_handle"], resolved.peer,
                                                 request["intent"], time.monotonic()+3))
        self.assertEqual(len(self.service.calls), calls)
        self.assertEqual(len(self.calls), 1)

    def test_tls_authority_wrong_pin_hostname_or_resource_cert(self):
        fields = {"binding": d.canonical(self.binding.record()), "challenge": str(uuid4())}
        for kwargs in ({"pin": "0"*64}, {"hostname": "other.invalid"},
                       {"name": None}, {"name": "client"}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(t.AuthorityUnavailable):
                    self.http(**kwargs).post("checkpoint", fields, time.monotonic()+3)
        self.assertEqual(self.service.calls, [])

    def test_http_redirect_duplicate_length_bad_json_and_oversized_fail_closed(self):
        fields = {"binding": d.canonical(self.binding.record()), "challenge": str(uuid4())}
        base = [("Content-Type", "application/json")]
        for status, headers, raw in (
                (302, base+[("Content-Length", "2"), ("Location", "https://other.invalid")], b"{}"),
                (200, base+[("Content-Length", "2"), ("Content-Length", "2")], b"{}"),
                (200, base+[("Content-Length", str(e.MAX_BODY+1))], b"{}"),
                (200, base+[("Content-Length", "2"), ("Transfer-Encoding", "chunked")], b"{}"),
                (200, base+[("Content-Length", "29")], b'{"active":true,"active":false}'),
                (200, base+[("Content-Length", "2")], b"\xff\n")):
            self.service.override = (status, headers, raw)
            with self.assertRaises(t.AuthorityUnavailable):
                self.http().post("checkpoint", fields, time.monotonic()+3)
        self.assertEqual(len(self.service.calls), 6)

    def test_checkpoint_wrong_challenge_and_equivocation_fail_closed(self):
        self.service.mutate = lambda path, row: dict(row, challenge=str(uuid4()))
        with self.assertRaises(t.AuthorityUnavailable):
            self.reconcile()
        self.assertFalse(self.fence.inspect()["ready"])
        self.store.close()
        self.reopen()
        self.service.mutate = None
        self.reconcile()
        self.service.cp = checkpoint(self.binding, 1, {("grant", "fixture-policy", "other")})
        request, _ = self.provision()
        self.outcome(request, self.authority, "authority_unavailable")
        self.service.cp = checkpoint(self.binding, 1)
        request, _ = self.provision()
        self.outcome(request, self.authority, "authority_unavailable")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
