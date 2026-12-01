"""C.3 single-owner fenced read-only source lab; never a production listener.

Trusted authority adapter + local deny-only fence + mandatory durable audit.
The lock orders local revocation and read/release; it cannot order an external
issuer's remote revocation without a reviewed authority protocol.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import math
import threading
import time
from typing import Protocol

from . import restricted_broker as r
from . import transport as t
from .audit_contract import ReplayDenied
from .durable_audit import DurableAuditLedger
from .evaluate import UUID, context_ok, evaluate, valid_token

MAX_FENCE = (1 << 53) - 1
MAX_REVOCATIONS = 256


class LiveResolver(t.IdentityResolver, Protocol):
    def refresh(self, peer, intent, receipt_id, deadline) -> t.ResolvedSession | None:
        """Independently re-resolve current issuer, session, policy and receipt.

        No cached ALLOW or handle re-consumption; None is denial. Implementations
        must honor deadline, authenticate the authority and report unavailability.
        External linearization, trust and clock projection are owner gates.
        """
        ...


class LocalFence:
    """Deny-only process-local fencing, no grants, no credential minting.

    New process must independently establish external authority again. Local
    invalidation state is NOT a durable revocation registry; only receipt
    consumption is durable in C.2. No reset method.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._generation = 0
        self._available = True
        self._revoked = set()
        self._fault = threading.Event()

    @contextmanager
    def guard(self, deadline):
        if not self._lock.acquire(timeout=t.remaining(deadline)):
            raise TimeoutError("authority_fence_deadline")
        try:
            t.remaining(deadline)
            yield self
        finally:
            self._lock.release()

    def _advance(self):
        if self._generation == MAX_FENCE:
            self._available = False
            raise t.AuthorityUnavailable("fence_exhausted")
        self._generation += 1

    @contextmanager
    def _notification_guard(self, deadline):
        # A notification that could not be serialized is not acknowledged.
        # Poison the profile so subsequent probes/releases cannot rely on it.
        try:
            with self.guard(deadline):
                yield
        except BaseException:
            self._fault.set()
            raise

    def invalidate(self, deadline):
        """Trusted authority notification only, never an RPC/JSON operation."""
        with self._notification_guard(deadline):
            self._advance()

    def revoke(self, kind, authority, reference, deadline):
        """Trusted local deny notification; not a remotely exposed API."""
        if (kind not in ("session", "grant", "receipt") or not valid_token(authority)
                or not (valid_token(reference, UUID) if kind == "receipt" else valid_token(reference))):
            raise t.ReviewError("invalid_revocation_reference")
        with self._notification_guard(deadline):
            key = (kind, authority, reference)
            if key in self._revoked:
                return
            if len(self._revoked) >= MAX_REVOCATIONS:
                self._available = False
                raise t.AuthorityUnavailable("revocation_capacity_exhausted")
            self._advance()
            self._revoked.add(key)

    def allowed(self, context, intent, receipt):
        return self._available and not self._fault.is_set() and not any(key in self._revoked for key in (
            ("session", context.principal.issuer_id, context.principal.session_id),
            ("grant", context.policy_authority_id, intent["grant_id"]),
            ("receipt", context.policy_authority_id, receipt),
        ))

    def fail_closed(self, deadline):
        with self._notification_guard(deadline):
            self._available = False

    def generation(self):
        # Called only while guard is held.
        if not self._available or self._fault.is_set():
            raise t.AuthorityUnavailable("fence_unavailable")
        return self._generation


class RestrictedOwner:
    """Construct one lab owner with the inherited raw process path disabled.

    The actual owner implementation is injected by the trusted lab runner.
    Its narrow private status adapter calls the base implementation with
    action=status and may_dispatch=False. No raw socket, CLI or lifecycle
    endpoint is exposed by this profile. This is not a Python sandbox.
    """
    def __init__(self, broker_class, config, runner, host_id, *, recovery=None):
        if not callable(runner):
            raise t.ReviewError("explicit_lab_runner_required")

        class ReadOnlyBroker(broker_class):
            def process(self, req, *, may_dispatch=None):
                # Reject even raw status; the only accepted path is the
                # independently authenticated profile.
                return self._reply(req if type(req) is dict else {}, None,
                                   "rejected", "restricted_profile")

        self._broker = ReadOnlyBroker(deepcopy(config), runner=runner, recovery=recovery)
        broker = self._broker

        class FixedStatus:
            @property
            def services(self):
                return broker.services

            def process(self, req, *, may_dispatch=None):
                if (type(req) is not dict or set(req) != {
                        "schema_version", "request_id", "robot_id", "peripheral_id", "action"}
                        or req["schema_version"] != r.HOST_REQUEST or req["action"] != "status"):
                    raise t.ReviewError("restricted_profile")
                return broker_class.process(broker, req, may_dispatch=lambda: False)

        self._port = r.OwnerStatusPort(FixedStatus(), host_id)


def _refresh(resolver, peer, intent, context, receipt, since, deadline):
    """Compare exact independently supplied current binding and policy bytes."""
    try:
        t.remaining(deadline)
        refreshed = resolver.refresh(peer, deepcopy(intent), receipt, deadline)
        t.remaining(deadline)
        if refreshed is None:
            return False
        if (type(refreshed) is not t.ResolvedSession or refreshed.peer != peer
                or refreshed.intent != intent or refreshed.receipt_id != receipt
                or not context_ok(refreshed.context)):
            return False
        current = deepcopy(refreshed.context)
        # A changed identity, scope, clock, policy (even same revision with
        # different bytes), receipt or session lifetime invalidates the read.
        if (current.principal != context.principal or current.scope != context.scope
                or current.mode != "delegated" or current.audience != context.audience
                or current.clock_domain != context.clock_domain
                or current.policy_authority_id != context.policy_authority_id
                or current.current_policy_revision != context.current_policy_revision
                or current.verified_policy != context.verified_policy
                or current.session_expires_ms != context.session_expires_ms
                or current.now_ms < context.now_ms):
            return False
        # Do not let a refreshed but frozen clock extend the original lifetime.
        elapsed = max(0, math.ceil((time.monotonic() - since) * 1000))
        current = replace(current, now_ms=max(current.now_ms, context.now_ms + elapsed))
        allowed = evaluate(intent, current.verified_policy, current)["decision"] == "eligible_for_host_review"
        t.remaining(deadline)
        return allowed
    except Exception:
        return False


class FencedStatusProfile:
    """Source-lab entrypoint; no generic port/audit injection or listener."""

    def __init__(self, owner, audit, resolver, fence):
        if type(owner) is not RestrictedOwner or type(audit) is not DurableAuditLedger:
            raise t.ReviewError("restricted_owner_and_durable_audit_required")
        # Late import keeps the C.3 comparison profile available and avoids a cycle.
        from .durable_revocation import DurableFence
        if type(fence) not in (LocalFence, DurableFence) or not callable(getattr(resolver, "refresh", None)):
            raise t.ReviewError("live_authority_fence_required")
        if type(fence) is DurableFence:
            fence.check_profile_binding(owner, audit)
        self._owner = owner
        self._audit = audit
        self._resolver = resolver
        self._fence = fence

    def _emit(self, stream, intent, outcome, deadline, status=None):
        t.send_frame(stream, r.check("response", r.response(intent, outcome, status)), deadline)

    def _serve(self, stream, request, peer, deadline):
        intent = deepcopy(request["intent"])
        audit, resolver, fence = self._audit, self._resolver, self._fence
        port = self._owner._port
        # Linearization region 1: resolution, independent refresh, durable
        # receipt consumption and owner probe, ordered with local invalidation.
        with fence.guard(deadline):
            try:
                generation = fence.generation()
            except t.AuthorityUnavailable:
                outcome = "authority_unavailable" if r.record(audit, intent, peer, "decision", "authority_unavailable", deadline) else "audit_unavailable"
                self._emit(stream, intent, outcome, deadline)
                return
            since = time.monotonic()
            outcome, context, receipt = t.resolve_review(r.review_request(request), peer, resolver, deadline)
            if outcome == "eligible_for_host_review" and receipt is None:
                outcome = "denied"
            if outcome != "eligible_for_host_review":
                if not r.record(audit, intent, peer, "decision", outcome, deadline):
                    outcome = "audit_unavailable"
                self._emit(stream, intent, outcome, deadline)
                return
            if not fence.allowed(context, intent, receipt):
                outcome = "denied" if r.record(audit, intent, peer, "decision", "denied", deadline) else "audit_unavailable"
                self._emit(stream, intent, outcome, deadline)
                return
            if (not _refresh(resolver, peer, intent, context, receipt, since, deadline)
                    or not fence.allowed(context, intent, receipt)):
                outcome = "authority_unavailable"
                if not r.record(audit, intent, peer, "decision", outcome, deadline):
                    outcome = "audit_unavailable"
                self._emit(stream, intent, outcome, deadline)
                return
            refs = {"context": context, "receipt_id": receipt}
            try:
                if not r.record(audit, intent, peer, "decision", "admitted_read", deadline, **refs):
                    self._emit(stream, intent, "audit_unavailable", deadline)
                    return
            except ReplayDenied:
                self._emit(stream, intent, "denied", deadline)
                return
            # Recheck after the durable commit before any probe. A receipt
            # remains consumed even if the authority/clock fails here.
            if (not _refresh(resolver, peer, intent, context, receipt, since, deadline)
                    or not fence.allowed(context, intent, receipt)):
                status, outcome = None, "authority_unavailable"
            else:
                try:
                    status = port.read(intent, deadline)
                    r.check_status_reply(r.response(intent, "observed", status), intent,
                                         port.service_for(intent["scope"]))
                    outcome = "observed"
                except Exception:
                    status, outcome = None, "status_unavailable"
            revision = status["status_revision"] if outcome == "observed" else None
            if not r.record(audit, intent, peer, "result", outcome, deadline,
                            observed_revision=revision, **refs):
                self._emit(stream, intent, "audit_unavailable", deadline)
                return
        if outcome != "observed":
            self._emit(stream, intent, outcome, deadline)
            return
        # Linearization region 2: check again against live authority and local
        # generation, commit release decision, then send while holding fence.
        # A revocation already ordered before this region suppresses status.
        with fence.guard(deadline):
            try:
                unchanged = fence.generation() == generation and fence.allowed(context, intent, receipt)
            except t.AuthorityUnavailable:
                unchanged = False
            release = "release_allowed" if unchanged and _refresh(
                resolver, peer, intent, context, receipt, since, deadline) else "authority_unavailable"
            if not r.record(audit, intent, peer, "release", release, deadline, **refs):
                self._emit(stream, intent, "audit_unavailable", deadline)
                return
            if (release != "release_allowed" or not _refresh(
                    resolver, peer, intent, context, receipt, since, deadline)
                    or not fence.allowed(context, intent, receipt)):
                # A committed release decision is not proof of transmission.
                self._emit(stream, intent, "authority_unavailable", deadline)
                return
            self._emit(stream, intent, "observed", deadline, status)

    def serve_connected(self, raw, context, *, peer_pins, timeout=t.DEADLINE_SEC):
        deadline = time.monotonic() + min(timeout, t.DEADLINE_SEC)
        with raw:
            with t.handshake(raw, context, server_side=True, deadline=deadline) as stream:
                pin = t.peer_pin(stream)
                client_id = peer_pins.get(pin)
                if not valid_token(client_id) or not t.PIN.fullmatch(pin):
                    raise t.ReviewError("unapproved_transport_peer")
                request = r.check("request", t.read_frame(stream, deadline))
                self._serve(stream, request, t.Peer(client_id, pin), deadline)
