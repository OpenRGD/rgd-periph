"""Real TLS 1.3 socketpair tests, synthetic authority only; no listener or devices."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from uuid import uuid4

from authorization_candidate import transport as t
from authorization_candidate.evaluate import TrustedContext, validator as auth_validator
from test_authorization import fixture


class FixtureAuthority:
    """Independent test-owned resolution; no production identity or minting."""
    def __init__(self, handle, resolved):
        self.handle = handle
        self.resolved = resolved
        self.calls = 0
        self.used = False
        self.unavailable = False

    def resolve(self, handle, peer, intent, deadline):
        t.remaining(deadline)
        self.calls += 1
        if self.unavailable:
            raise t.AuthorityUnavailable()
        if (self.used or handle != self.handle or peer != self.resolved.peer
                or intent != self.resolved.intent):
            return None
        self.used = True
        return self.resolved


class TLSFixture:
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.root, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=20)

        def ca(name):
            openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", name + ".key", "-out", name + ".pem",
                    "-days", "1", "-sha256", "-subj", "/CN=" + name,
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")

        def leaf(name, issuer, purpose, hostname="periph-lab.invalid"):
            openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", name + ".key", "-out", name + ".csr",
                    "-subj", "/CN=" + name)
            extension = ("basicConstraints=critical,CA:FALSE\n"
                         "keyUsage=critical,digitalSignature,keyEncipherment\n"
                         "extendedKeyUsage=" + purpose + "\n")
            if purpose == "serverAuth":
                extension += "subjectAltName=DNS:" + hostname + "\n"
            (cls.root / (name + ".ext")).write_text(extension, encoding="ascii")
            openssl("x509", "-req", "-in", name + ".csr", "-CA", issuer + ".pem",
                    "-CAkey", issuer + ".key", "-CAcreateserial",
                    "-out", name + ".pem", "-days", "1", "-sha256",
                    "-extfile", name + ".ext")

        ca("lab-ca")
        ca("other-ca")
        leaf("server", "lab-ca", "serverAuth")
        leaf("client", "lab-ca", "clientAuth")
        leaf("unapproved", "lab-ca", "clientAuth")
        leaf("untrusted", "other-ca", "clientAuth")
        leaf("authority-server", "lab-ca", "serverAuth", "authority-lab.invalid")
        leaf("authority-reader", "lab-ca", "clientAuth")
        for path in cls.root.glob("*.key"):
            path.chmod(0o600)

    @classmethod
    def pin(cls, name):
        der = ssl.PEM_cert_to_DER_cert((cls.root / (name + ".pem")).read_text())
        return hashlib.sha256(der).hexdigest()

    def server(self):
        return t.server_context(self.root / "lab-ca.pem", self.root / "server.pem",
                                self.root / "server.key")

    def client(self, name="client"):
        return t.client_context(self.root / "lab-ca.pem",
                                self.root / (name + ".pem") if name else None,
                                self.root / (name + ".key") if name else None)

    def inputs(self, **changes):
        intent, policy, context = fixture(cap="peripheral.status.read", mode="delegated")
        # Real socketpair/SQLite labs may be scheduled slowly on shared runners.
        # Keep synthetic status lifetime above the 3s exchange budget; explicit
        # expiry tests still override context and the production TTL is unchanged.
        intent["expires_ms"] = 6000
        policy["expires_ms"] = 7000
        policy["grants"][0]["expires_ms"] = 8000
        context = replace(context, session_expires_ms=6500)
        context = replace(context, verified_policy=deepcopy(policy), **changes)
        handle = secrets.token_hex(32)
        peer = t.Peer(context.principal.client_id, self.pin("client"))
        resolved = t.ResolvedSession(peer, deepcopy(intent), context, str(uuid4()))
        authority = FixtureAuthority(handle, resolved)
        request = {"schema_version": "openrgd.periph.review-request.v0.1-candidate",
                   "session_handle": handle, "intent": intent}
        return request, authority

class TransportCandidate(TLSFixture, unittest.TestCase):
    def exchange(self, request, authority, *, client="client", hostname="periph-lab.invalid",
                 pin=None, handler=None):
        left, right = socket.socketpair()
        errors = []
        server = self.server()
        pins = {self.pin("client"): "fixture-client"}
        def worker():
            try:
                with left:
                    if handler:
                        handler(left, server)
                    else:
                        t.serve_connected(left, server, peer_pins=pins, resolver=authority, timeout=3)
            except (OSError, ValueError, ssl.SSLError) as error:
                errors.append(type(error).__name__)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            with right:
                result = t.exchange_connected(right, self.client(client), hostname=hostname,
                                              server_pin=pin or self.pin("server"),
                                              request=request, timeout=3)
            return result, errors
        finally:
            thread.join(4)
            self.assertFalse(thread.is_alive(), "lab TLS worker did not exit")

    def check_outcome(self, request, authority, outcome):
        response, errors = self.exchange(request, authority)
        self.assertEqual(errors, [])
        self.assertEqual(response["outcome"], outcome)
        self.assertEqual(response["request_id"], request["intent"]["request_id"])
        self.assertEqual(response["scope"], request["intent"]["scope"])
        for key in ("status_observed", "grants_authority", "actuation_enabled"):
            self.assertIs(response[key], False)

    def test_real_mutual_tls_and_independently_resolved_status_review(self):
        request, authority = self.inputs()
        self.check_outcome(request, authority, "eligible_for_host_review")
        self.assertEqual(authority.calls, 1)

    def test_replay_and_unknown_handle_deny(self):
        request, authority = self.inputs()
        self.check_outcome(request, authority, "eligible_for_host_review")
        self.check_outcome(request, authority, "denied")
        request, authority = self.inputs()
        request["session_handle"] = secrets.token_hex(32)
        self.check_outcome(request, authority, "denied")

    def test_exact_request_scope_and_audience_binding(self):
        for field, value in (("audience", "other-broker"), ("grant_id", "other-grant"),
                             ("scope", {"host_id": "other", "robot_id": "other",
                                        "peripheral_id": "other"})):
            with self.subTest(field=field):
                request, authority = self.inputs()
                request["intent"][field] = value
                self.check_outcome(request, authority, "denied")

    def test_revoked_session_or_unavailable_authority(self):
        request, authority = self.inputs(session_active=False)
        self.check_outcome(request, authority, "denied")
        request, authority = self.inputs(session_expires_ms=1000)
        self.check_outcome(request, authority, "denied")
        request, authority = self.inputs()
        authority.unavailable = True
        self.check_outcome(request, authority, "authority_unavailable")

    def test_independent_policy_revocation_and_exact_policy_context(self):
        request, authority = self.inputs()
        context = authority.resolved.context
        policy = deepcopy(context.verified_policy)
        policy["revoked_grant_ids"] = ["fixture-grant"]
        authority.resolved = replace(authority.resolved,
                                     context=replace(context, verified_policy=policy))
        self.check_outcome(request, authority, "denied")
        request, authority = self.inputs(current_policy_revision=8)
        self.check_outcome(request, authority, "denied")

    def test_resolver_response_not_trusted_solely_because_of_shape(self):
        for change in ("peer", "intent", "client", "mode"):
            with self.subTest(change=change):
                request, authority = self.inputs()
                resolved = authority.resolved
                if change == "peer":
                    bad = replace(resolved, peer=t.Peer("other-client", resolved.peer.certificate_sha256))
                elif change == "intent":
                    bad = replace(resolved, intent=dict(resolved.intent, audience="other"))
                elif change == "client":
                    bad = replace(resolved, context=replace(resolved.context, principal=replace(
                        resolved.context.principal, client_id="other-client")))
                else:
                    bad = replace(resolved, context=replace(resolved.context, mode="direct"))
                # Bypass the fixture's own checks to exercise receiver-side validation.
                authority.resolve = lambda *args, value=bad: value
                self.check_outcome(request, authority, "denied")

    def test_wrong_server_hostname_or_pin_fails_before_resolver(self):
        for kwargs in ({"hostname": "wrong.invalid"}, {"pin": "0" * 64}):
            with self.subTest(kwargs=kwargs):
                request, authority = self.inputs()
                with self.assertRaises((OSError, t.ReviewError)):
                    self.exchange(request, authority, **kwargs)
                self.assertEqual(authority.calls, 0)

    def test_missing_untrusted_or_unapproved_client_certificate(self):
        for client in (None, "untrusted", "unapproved"):
            with self.subTest(client=client):
                request, authority = self.inputs()
                with self.assertRaises((OSError, t.ReviewError)):
                    self.exchange(request, authority, client=client)
                self.assertEqual(authority.calls, 0)

    def send_unvalidated(self, raw, authority):
        """Use actual TLS with an intentionally malformed request frame."""
        left, right = socket.socketpair()
        errors = []
        def worker():
            try:
                with left:
                    t.serve_connected(left, self.server(),
                                      peer_pins={self.pin("client"): "fixture-client"},
                                      resolver=authority, timeout=3)
            except (OSError, t.ReviewError) as error:
                errors.append(type(error).__name__)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            with right:
                with t.handshake(right, self.client(), server_side=False,
                                 deadline=time.monotonic()+3, hostname="periph-lab.invalid") as stream:
                    try:
                        stream.sendall(raw)
                        stream.settimeout(3)
                        self.assertEqual(stream.recv(2048), b"")
                    except (OSError, ssl.SSLError):
                        pass
        finally:
            thread.join(4)
            self.assertFalse(thread.is_alive())
        self.assertTrue(errors)
        self.assertEqual(authority.calls, 0)

    def test_malformed_or_lifecycle_frames_rejected_before_resolution(self):
        for case in ("start", "stop", "forged_context", "duplicate", "too_large",
                     "multiple", "invalid_utf8", "fractional"):
            with self.subTest(case=case):
                request, authority = self.inputs()
                if case == "start":
                    request["intent"].update(capability="acquisition.start", expected_status_revision=42)
                elif case == "stop":
                    request["intent"].update(capability="acquisition.stop", expected_status_revision=42)
                elif case == "forged_context":
                    request["context"] = {"session_active": True}
                elif case == "fractional":
                    request["intent"]["policy_revision"] = 7.0
                raw = json.dumps(request, separators=(",", ":")).encode() + b"\n"
                if case == "duplicate":
                    raw = b'{"session_handle":"forged",' + raw[1:]
                elif case == "too_large":
                    raw = b"x" * 2048 + b"\n"
                elif case == "multiple":
                    raw += b"{}\n"
                elif case == "invalid_utf8":
                    raw = b"\xff\n"
                self.send_unvalidated(raw, authority)

    def test_response_scope_and_request_id_correlation(self):
        for field in ("scope", "request_id"):
            with self.subTest(field=field):
                request, authority = self.inputs()
                def bad_server(raw, ctx):
                    deadline = time.monotonic()+3
                    with t.handshake(raw, ctx, server_side=True, deadline=deadline) as stream:
                        incoming = t.read_frame(stream, deadline)
                        reply = t.report(incoming["intent"], "eligible_for_host_review")
                        if field == "scope":
                            reply["scope"]["robot_id"] = "other"
                        else:
                            reply["request_id"] = "572ce555-19b5-45af-8845-3562072632f2"
                        t.send_frame(stream, reply, deadline)
                with self.assertRaisesRegex(t.ReviewError, "review_reply_mismatch"):
                    self.exchange(request, authority, handler=bad_server)

    def test_deadline_and_schema_projection(self):
        request, authority = self.inputs()
        with self.assertRaises(TimeoutError):
            t.remaining(time.monotonic() - 1)
        with self.assertRaises(t.ReviewError):
            t.check("request", dict(request, context={"verified": True}))
        expected = deepcopy(auth_validator("intent").schema)
        expected["properties"]["capability"] = {"const": "peripheral.status.read"}
        expected["properties"]["expected_status_revision"] = {"type": "null"}
        actual = t.validator("request").schema["properties"]["intent"]
        self.assertEqual(actual["properties"], expected["properties"])
        self.assertEqual(actual["required"], expected["required"])
        self.assertFalse(actual["additionalProperties"])

    def test_unsafe_tls_context_rejected(self):
        context = self.client()
        context.check_hostname = False
        with self.assertRaises(t.ReviewError):
            t._assert_tls_context(context, False)
        context = self.server()
        context.verify_mode = ssl.CERT_NONE
        with self.assertRaises(t.ReviewError):
            t._assert_tls_context(context, True)


if __name__ == "__main__":
    unittest.main()
