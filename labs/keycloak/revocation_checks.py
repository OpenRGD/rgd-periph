"""Actual Keycloak inactivity -> explicit deny-only lab binding -> mTLS ACK.

Only the two known tokens of this disposable realm are observed. This is not
a Keycloak event listener, a production policy authority or a complete provider
revocation feed. Tokens remain in trusted fixture memory, never on disk/wire
of the delivery protocol. No inference of session/subject/Life revocation.
"""
from dataclasses import dataclass, field
from pathlib import Path
import socket
import threading
import time
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from authorization_candidate import durable_audit as audit
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
from authorization_candidate.provider_identity import AuthenticatedIdentity
from provider_checks import pin, require, exact


@dataclass(frozen=True)
class WatchedToken:
    access: str = field(repr=False)
    expectation: object
    cert_name: str
    grant_ref: str
    identity: AuthenticatedIdentity


class ProviderRevocationLab:
    def __init__(self, private, inspect, project, entries):
        self.private, self.inspect, self.project = private, inspect, project
        # Independently provisioned explicit token -> lab grant association.
        # Validate active identities before binding; a new token is not a
        # replacement for one of these immutable token bindings.
        self.watches = tuple(WatchedToken(access, exp, cert, ref,
                                         project(inspect(access), exp, cert))
                             for access, exp, cert, ref in entries)
        exact(len(self.watches) == 2 and len({w.access for w in self.watches}) == 2
              and len({w.grant_ref for w in self.watches}) == 2
              and {w.identity.actor_kind for w in self.watches} == {"human", "workload"},
              "invalid_lab_token_bindings")
        self.tmp = TemporaryDirectory(prefix="rgd-revocation-feed-")
        self.root = Path(self.tmp.name)
        self.feed_path = self.root / "source"
        self.store_path = self.root / "receiver"
        self.audit = None
        self.feed = self.store = None
        self.threads = []
        self.errors = []
        try:
            audit.DurableAuditLedger.initialize(self.root / "audit", 16)
            self.audit = audit.DurableAuditLedger(self.root / "audit")
            self.binding = v.Binding("fixture-feed", str(uuid4()), "fixture-host",
                                     "fixture-broker", self.audit.header["ledger_id"])
            d.FeedStore.initialize(self.feed_path, self.binding)
            v.RevocationStore.initialize(self.store_path, self.binding)
            self.open()
        except BaseException:
            self.close()
            raise

    def open(self):
        self.feed = d.FeedStore(self.feed_path, self.binding)
        self.store = v.RevocationStore(self.store_path, self.binding)
        client = t.client_context(self.private / "ca.pem", self.private / "feed-consumer.pem",
                                  self.private / "feed-consumer.key")
        self.reader = d.DeliveryReader(self.store, self.dial, client, "localhost",
                                       pin(self.private, "feed-server"))
        self.fence = v.DurableFence(self.store, self.reader)

    def close_stores(self):
        if self.store is not None:
            self.store.close()
            self.store = None
        if self.feed is not None:
            self.feed.close()
            self.feed = None

    def reopen(self):
        self.close_stores()
        self.open()

    def source_check(self, feed, deadline):
        """Fresh authenticated introspection for *each original tracked token*.

        Active=false is token inactivity, not necessarily a revocation cause.
        Unknown/unavailable response fails the exchange. No fresh authority
        from disk alone. Same-process fixture knows exact prior associations;
        source process restart needs independent re-establishment upstream.
        """
        for watch in self.watches:
            t.remaining(deadline)
            row = self.inspect(watch.access)
            t.remaining(deadline)
            if row == {"active": False} and row.get("active") is False:
                feed.append_denial("grant", "fixture-policy", watch.grant_ref, deadline)
            else:
                current = self.project(row, watch.expectation, watch.cert_name)
                if current != watch.identity:
                    raise t.AuthorityUnavailable("tracked_identity_changed")

    def dial(self, deadline):
        left, right = socket.socketpair()
        feed = self.feed
        context = t.server_context(self.private / "ca.pem", self.private / "feed-server.pem",
                                   self.private / "feed-server.key")
        def serve():
            try:
                with left:
                    d.serve_connected(left, context, consumer_pin=pin(self.private, "feed-consumer"),
                                      feed=feed, source_check=self.source_check, deadline=deadline)
            except Exception as error:
                self.errors.append(type(error).__name__)
        thread = threading.Thread(target=serve, daemon=True)
        self.threads.append(thread)
        thread.start()
        return right

    def join(self):
        for thread in self.threads:
            thread.join(30)
            exact(not thread.is_alive(), "revocation_delivery_thread")
        self.threads.clear()

    def sync(self):
        self.errors.clear()
        try:
            ready = self.reader.reconcile(self.fence, time.monotonic()+25)
        finally:
            self.join()
        exact(not self.errors, "revocation_delivery_source_error")
        return ready

    def head(self):
        return self.feed.inspect(time.monotonic()+3)

    def denials(self):
        return v.keys(self.store.snapshot()["revoked"])

    def initial(self):
        require(self.sync()["ready"] and self.head()["acked"] == 1 and not self.denials(),
                "C01 real provider active bindings, authenticated initial checkpoint and ACK")

    def human_inactive_lost_ack(self):
        # Drop after receiver's actual fsync/rename, before any ACK bytes.
        with patch.object(self.reader, "after_commit", side_effect=OSError("fixture_lost_ack")):
            try:
                self.sync()
            except OSError:
                pass
            else:
                raise RuntimeError("lost_ack_accepted")
        require(not self.fence.inspect()["ready"] and self.head()["acked"] == 1
                and self.head()["pending"] and self.denials() == {
                    ("grant", "fixture-policy", "fixture-human-grant")},
                "C02 actual inactive human token -> durable scoped deny; lost ACK leaves sender pending")
        self.reopen()
        require(not self.fence.inspect()["ready"], "C03 receiver restart stays unreconciled")
        require(self.sync()["ready"] and self.head()["acked"] == 2
                and not self.head()["pending"] and self.denials() == {
                    ("grant", "fixture-policy", "fixture-human-grant")},
                "C04 fresh provider recheck after store reopen and idempotent ACK recovery")

    def workload_inactive_disconnected(self):
        # Receiver is disconnected, source persists actual observation.
        self.store.close()
        self.store = None
        self.source_check(self.feed, time.monotonic()+20)
        require(self.head()["head"]["sequence"] == 3 and self.head()["acked"] == 2
                and self.head()["pending"], "C05 actual inactive workload token queued while receiver offline")
        self.reopen()
        require(self.sync()["ready"] and self.head()["acked"] == 3 and not self.head()["pending"]
                and self.denials() == {("grant", "fixture-policy", "fixture-human-grant"),
                                       ("grant", "fixture-policy", "fixture-workload-grant")},
                "C06 complete current checkpoint reconciles both exact denials after interruption")

    def close(self):
        self.join()
        self.close_stores()
        if self.audit is not None:
            self.audit.close()
            self.audit = None
        self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
