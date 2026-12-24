"""C.4B.2C actual TLS, durable source/receiver and failure/restart tests."""
from copy import deepcopy
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
from test_durable_revocation import make_binding, FixtureReader, checkpoint
from test_transport import TLSFixture


def deadline():
    return time.monotonic()+4


class DeliveryFixture(TLSFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.binding = make_binding()
        self.source_path = self.directory / "feed"
        self.receiver_path = self.directory / "receiver"
        d.FeedStore.initialize(self.source_path, self.binding)
        v.RevocationStore.initialize(self.receiver_path, self.binding)
        self.threads = []
        self.errors = []
        self.source_check = lambda feed, limit: t.remaining(limit)
        self.handler = None
        self.client_name = "client"
        self.server_pin = self.pin("server")
        self.consumer_pin = self.pin("client")
        self.open_source()
        self.open_receiver()
        self.addCleanup(self.join)

    def open_source(self):
        self.feed = d.FeedStore(self.source_path, self.binding)
        self.addCleanup(self.feed.close)

    def open_receiver(self):
        self.store = v.RevocationStore(self.receiver_path, self.binding)
        self.addCleanup(self.store.close)
        self.reader = d.DeliveryReader(self.store, self.dial, self.client(self.client_name),
                                       "periph-lab.invalid", self.server_pin)
        self.fence = v.DurableFence(self.store, self.reader)

    def dial(self, limit):
        left, right = socket.socketpair()
        feed, binding = self.feed, self.binding
        handler = self.handler
        def serve():
            try:
                with left:
                    if handler is None:
                        d.serve_connected(left, self.server(), consumer_pin=self.consumer_pin,
                                          feed=feed, source_check=self.source_check, deadline=limit)
                    else:
                        with t.handshake(left, self.server(), server_side=True, deadline=limit) as stream:
                            if t.peer_pin(stream) != self.consumer_pin:
                                raise d.DeliveryError("bad_test_peer")
                            handler(stream, binding, limit)
            except Exception as error:
                self.errors.append(error)
        thread = threading.Thread(target=serve, daemon=True)
        self.threads.append(thread)
        thread.start()
        return right

    def join(self):
        for thread in self.threads:
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.threads.clear()

    def sync(self):
        try:
            return self.reader.reconcile(self.fence, deadline())
        finally:
            self.join()

    def denied_sync(self):
        with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
            self.sync()
        self.assertFalse(self.fence.inspect()["ready"])

    def append(self, kind="grant", authority="fixture-policy", ref="fixture-grant"):
        return self.feed.append_denial(kind, authority, ref, deadline())

    def test_initial_sync_durable_ack_and_gap_reconciliation(self):
        self.assertFalse(self.fence.inspect()["ready"])
        self.assertTrue(self.feed.inspect(deadline())["pending"])
        self.assertTrue(self.sync()["ready"])
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.append()
        self.append("session", "fixture-issuer", "fixture-session")
        self.assertTrue(self.feed.inspect(deadline())["pending"])
        ready = self.sync()
        self.assertEqual(ready["state"]["checkpoint"]["sequence"], 3)
        self.assertEqual(v.keys(ready["state"]["revoked"]), {
            ("grant", "fixture-policy", "fixture-grant"),
            ("session", "fixture-issuer", "fixture-session")})
        self.assertEqual(self.feed.inspect(deadline())["acked"], 3)
        request, fixture = self.inputs()
        context = fixture.resolved.context
        with self.fence.guard(deadline()):
            self.assertFalse(self.fence.allowed(context, request["intent"], fixture.resolved.receipt_id))
        self.assertEqual(self.errors, [])

    def test_repeated_delivery_is_idempotent_for_denial_and_ack(self):
        self.sync()
        cp = self.append()
        self.assertEqual(self.append(), cp)
        self.sync()
        snapshot = self.store.snapshot()
        self.sync()
        self.assertEqual(self.store.snapshot()["checkpoint"], snapshot["checkpoint"])
        self.assertEqual(self.store.snapshot()["revoked"], snapshot["revoked"])
        self.assertGreater(self.store.snapshot()["generation"], snapshot["generation"])
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_ack_lost_after_receiver_commit_reopen_both_and_replay(self):
        self.sync()
        self.append()
        with patch.object(self.reader, "after_commit", side_effect=OSError("lost_ack")):
            self.denied_sync()
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.assertTrue(self.feed.inspect(deadline())["pending"])
        self.store.close()
        self.feed.close()
        self.open_source()
        self.open_receiver()
        self.assertFalse(self.fence.inspect()["ready"])
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)

    def test_confirmation_lost_after_sender_commit_requires_reopen_and_reconcile(self):
        self.sync()
        self.append()
        def handler(stream, bound, limit):
            req = d.checked(d.receive(stream, limit), "pull", bound)
            cp = self.feed.offer(req["known"], limit)
            challenge = req["challenge"]
            d.send(stream, d.message("notification", bound, challenge, checkpoint=cp), limit)
            ack = d.checked(d.receive(stream, limit), "ack", bound, challenge)
            self.assertEqual(ack["committed"], d.reference(cp))
            self.feed.acknowledge(ack["committed"], limit)
            # Sender dies/disconnects before confirmation; no success reply.
        self.handler = handler
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)
        self.store.close()
        self.feed.close()
        self.open_source()
        self.open_receiver()
        self.handler = None
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_receiver_commit_failure_never_acks(self):
        self.sync()
        self.append()
        with patch.object(self.store, "commit", side_effect=OSError("receiver_write_failed")):
            self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 1)
        self.store.close()
        self.open_receiver()
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_sender_ack_commit_failure_never_confirms(self):
        self.sync()
        self.append()
        with patch.object(self.feed, "_commit", side_effect=OSError("sender_write_failed")):
            self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)
        self.store.close()
        self.open_receiver()
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_source_advances_before_ack_confirmation_withholds_readiness(self):
        self.sync()
        self.append()
        count = [0]
        def current(feed, limit):
            count[0] += 1
            if count[0] == 2:
                feed.append_denial("session", "fixture-issuer", "fixture-session", limit)
        self.source_check = current
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)
        self.assertTrue(self.feed.inspect(deadline())["pending"])
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)
        self.store.close()
        self.open_receiver()
        self.source_check = lambda feed, limit: t.remaining(limit)
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 3)

    def test_upstream_unavailable_no_cached_checkpoint_or_ack(self):
        self.sync()
        self.append()
        def unavailable(feed, limit):
            raise t.AuthorityUnavailable("fixture_provider_offline")
        self.source_check = unavailable
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 1)

    def test_wrong_consumer_certificate_and_wrong_source_pin(self):
        self.sync()
        self.store.close()
        self.client_name = "unapproved"
        self.open_receiver()
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.store.close()
        self.client_name = "client"
        self.server_pin = "0"*64
        self.open_receiver()
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)

    def test_rotated_consumer_pin_requires_explicit_reviewed_configuration(self):
        self.sync()
        self.append()
        self.store.close()
        self.client_name = "unapproved"
        self.open_receiver()
        self.denied_sync()
        self.store.close()
        # Explicit test operator-provisioned next cert; not auto trust by CA.
        self.consumer_pin = self.pin("unapproved")
        self.open_receiver()
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)
        self.store.close()
        self.client_name = "client"
        self.open_receiver()
        self.denied_sync()

    def test_old_challenge_and_foreign_lineage_rejected(self):
        for foreign in (False, True):
            def handler(stream, bound, limit):
                req = d.checked(d.receive(stream, limit), "pull", bound)
                if foreign:
                    from dataclasses import replace
                    target = replace(bound, lineage_id=str(uuid4()))
                    cp = d.checkpoint(target, [])
                    challenge = req["challenge"]
                else:
                    target = bound
                    cp = self.feed.offer(req["known"], limit)
                    challenge = str(uuid4())
                d.send(stream, d.message("notification", target, challenge, checkpoint=cp), limit)
            self.handler = handler
            self.denied_sync()
            self.assertEqual(self.feed.inspect(deadline())["acked"], 0)
            self.store.close()
            self.open_receiver()

    def test_receiver_rollback_after_ack_rejected_by_sender(self):
        initial = (self.receiver_path / v.STATE).read_bytes()
        self.sync()
        self.append()
        self.sync()
        self.store.close()
        (self.receiver_path / v.STATE).write_bytes(initial)
        self.open_receiver()
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)
        self.assertIsNone(self.store.snapshot()["checkpoint"])

    def test_ack_not_for_offer_is_rejected(self):
        left = self.dial(deadline())
        limit = deadline()
        with left:
            with t.handshake(left, self.client(), server_side=False, deadline=limit,
                             hostname="periph-lab.invalid") as stream:
                challenge = str(uuid4())
                d.send(stream, d.message("pull", self.binding, challenge, known=None), limit)
                d.checked(d.receive(stream, limit), "notification", self.binding, challenge)
                d.send(stream, d.message("ack", self.binding, challenge,
                        committed={"sequence": 1, "sha256": "0"*64}), limit)
                with self.assertRaises((OSError, ValueError)):
                    d.receive(stream, limit)
        self.join()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 0)

    def test_direct_fence_reconcile_cannot_bypass_delivery_ack(self):
        with self.assertRaises(d.DeliveryError):
            self.fence.reconcile(deadline())
        self.assertFalse(self.fence.inspect()["ready"])
        self.assertEqual(self.feed.inspect(deadline())["acked"], 0)

    def test_local_pending_denial_must_be_present_in_complete_checkpoint(self):
        self.sync()
        self.fence.revoke("grant", "fixture-policy", "fixture-grant", deadline())
        self.append("grant", "fixture-policy", "other")
        self.denied_sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.store.close()
        self.open_receiver()
        self.append()
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 3)
        self.assertIn(("grant", "fixture-policy", "fixture-grant"), v.keys(self.store.snapshot()["revoked"]))

    def test_feed_capacity_exhaustion_persists_block(self):
        with patch.object(v, "MAX_DENIALS", 1):
            self.append()
            with self.assertRaises(t.AuthorityUnavailable):
                self.append(ref="second")
        self.feed.close()
        self.open_source()
        self.assertTrue(self.feed.inspect(deadline())["blocked"])
        self.denied_sync()

    def test_feed_missing_or_corrupt_state_and_second_owner_rejected(self):
        with self.assertRaises(OSError):
            d.FeedStore(self.source_path, self.binding)
        self.feed.close()
        path = self.source_path / v.STATE
        path.write_bytes(b'{"payload":{}}\n')
        with self.assertRaises(d.DeliveryError):
            d.FeedStore(self.source_path, self.binding)
        path.unlink()
        with self.assertRaises(OSError):
            d.FeedStore(self.source_path, self.binding)

    def test_source_append_survives_abrupt_process_exit(self):
        self.feed.close()
        program = """
import json, os, sys, time
from authorization_candidate.durable_revocation import Binding
from authorization_candidate.revocation_delivery import FeedStore
feed = FeedStore(sys.argv[1], Binding(**json.loads(sys.argv[2])))
feed.append_denial("grant", "fixture-policy", "fixture-grant", time.monotonic()+4)
os._exit(0)
"""
        import json
        subprocess.run([sys.executable, "-c", program, str(self.source_path),
                        json.dumps(self.binding.record())], check=True, timeout=10)
        self.open_source()
        self.assertTrue(self.feed.inspect(deadline())["pending"])
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_receiver_process_exit_after_checkpoint_commit_before_ack(self):
        self.sync()
        self.append()
        self.store.close()
        limit = time.monotonic()+15
        raw = self.dial(limit)
        program = """
import json, os, socket, sys
from pathlib import Path
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
path, binding_json, root, pin, fd, limit = sys.argv[1:]
binding = v.Binding(**json.loads(binding_json))
root = Path(root)
store = v.RevocationStore(path, binding)
client = t.client_context(root / "lab-ca.pem", root / "client.pem", root / "client.key")
reader = d.DeliveryReader(store, lambda deadline: socket.socket(fileno=int(fd)),
                          client, "periph-lab.invalid", pin)
fence = v.DurableFence(store, reader)
# Actual TLS exchange and fsync/rename, then process death before ACK.
reader.after_commit = lambda cp, deadline: os._exit(0)
reader.reconcile(fence, float(limit))
os._exit(9)
"""
        import json
        with raw:
            subprocess.run([sys.executable, "-c", program, str(self.receiver_path),
                            json.dumps(self.binding.record()), str(self.root),
                            self.pin("server"), str(raw.fileno()), str(limit)],
                           pass_fds=(raw.fileno(),), check=True, timeout=15)
        self.join()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 1)
        self.open_receiver()
        self.assertFalse(self.fence.inspect()["ready"])
        self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], 2)
        self.sync()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 2)

    def test_malformed_and_oversized_frames_never_mutate_feed(self):
        for payload in (struct.pack("!I", d.MAX_FRAME+1),
                        struct.pack("!I", 13)+b'{"x":1,"x":2}'):
            left = self.dial(deadline())
            limit = deadline()
            with left:
                with t.handshake(left, self.client(), server_side=False, deadline=limit,
                                 hostname="periph-lab.invalid") as stream:
                    stream.sendall(payload)
                    with self.assertRaises((ValueError, OSError)):
                        d.receive(stream, limit)
            self.join()
        self.assertEqual(self.feed.inspect(deadline())["acked"], 0)


    def test_late_notification_and_confirmation_never_release_readiness(self):
        # Actual TLS and durable owner exchange. Inject a late return from the
        # client's real recv after its full notification/confirmation body.
        # The source thread's clock and underlying socket remain real.
        from types import SimpleNamespace
        for late_frame in (1, 2):
            self.sync()
            old_sequence = self.store.snapshot()["checkpoint"]["sequence"]
            self.append(ref="late-frame-"+str(late_frame))
            original_handshake = t.handshake
            client_thread = threading.get_ident()
            clock = [None]
            def monotonic():
                if threading.get_ident() == client_thread and clock[0] is not None:
                    return clock[0]
                return time.monotonic()
            class LateRead:
                def __init__(self, stream, limit):
                    self.stream, self.limit = stream, limit
                    self.header, self.left, self.frame = bytearray(), None, 0
                def __getattr__(self, name):
                    return getattr(self.stream, name)
                def recv(self, count):
                    raw = self.stream.recv(count)
                    if self.left is None:
                        self.header.extend(raw)
                        if len(self.header) == 4:
                            self.left = struct.unpack("!I", self.header)[0]
                            self.header.clear()
                    else:
                        self.left -= len(raw)
                        if self.left == 0:
                            self.frame += 1
                            self.left = None
                            if self.frame == late_frame:
                                clock[0] = self.limit
                    return raw
            def handshake(raw, context, **kw):
                stream = original_handshake(raw, context, **kw)
                return stream if kw["server_side"] else LateRead(stream, kw["deadline"])
            with patch.object(t, "handshake", side_effect=handshake), patch.object(
                    t, "time", SimpleNamespace(monotonic=monotonic)):
                with self.assertRaises(TimeoutError):
                    self.sync()
            self.assertIsNotNone(clock[0])
            self.assertFalse(self.fence.inspect()["ready"])
            expected = old_sequence + (1 if late_frame == 2 else 0)
            self.assertEqual(self.store.snapshot()["checkpoint"]["sequence"], expected)
            self.assertEqual(self.feed.inspect(deadline())["acked"], expected)
            self.store.close()
            self.feed.close()
            self.open_source()
            self.open_receiver()
            self.assertFalse(self.fence.inspect()["ready"])
            self.sync()


if __name__ == "__main__":
    unittest.main()
