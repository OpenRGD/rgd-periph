"""C.4B lab candidate: authenticated external authority HTTP client.

Uses standard TLS 1.3 and HTTP POST. RFC 7662 introspection and RFC 8705
certificate confirmation are the standards-based portion; rgd_* form fields
and the refresh/checkpoint operations are NON-NORMATIVE lab extensions.
No dialer, listener, issuer, credentials, or production endpoint supplied.
"""
import base64
from copy import deepcopy
from dataclasses import dataclass
import http.client
import io
import json
import re
import threading
from urllib.parse import urlencode
from uuid import uuid4

from . import transport as t
from .durable_audit import canonical, digest
from .durable_revocation import Binding, VerifiedCheckpoint, validate_checkpoint
from .evaluate import (Principal, Scope, TrustedContext, UUID, STATUS,
                       context_ok, evaluate, exact_int, valid, valid_token)

MAX_BODY = 128 * 1024
MAX_HTTP = MAX_BODY + 8192
PATHS = {"introspect": "/introspect", "refresh": "/lab/refresh",
         "checkpoint": "/lab/checkpoint"}
DNS = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
HEX = re.compile(r"[a-f0-9]{64}")


def certificate_thumbprint(pin):
    """RFC 8705: base64url unpadded SHA-256 of DER client certificate."""
    if not isinstance(pin, str) or not HEX.fullmatch(pin):
        raise t.ReviewError("invalid_peer_thumbprint")
    return base64.urlsafe_b64encode(bytes.fromhex(pin)).rstrip(b"=").decode("ascii")


class _BoundedReader(io.RawIOBase):
    def __init__(self, stream, deadline):
        self.stream = stream
        self.deadline = deadline
        self.left = MAX_HTTP

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.left <= 0:
            raise t.ReviewError("authority_http_limit")
        self.stream.settimeout(t.remaining(self.deadline))
        data = self.stream.recv(min(len(buffer), self.left, 8192))
        buffer[:len(data)] = data
        self.left -= len(data)
        return len(data)


class _ResponseSocket:
    def __init__(self, stream, deadline):
        self.stream, self.deadline = stream, deadline

    def makefile(self, mode):
        if mode != "rb":
            raise t.ReviewError("authority_http_mode")
        return io.BufferedReader(_BoundedReader(self.stream, self.deadline))


class AuthorityHTTP:
    """Trusted dialer supplies fresh connected sockets, never a caller URL.

    Per call: pinned TLS server + dedicated client cert, fixed method/path,
    bounded JSON, absolute deadline. No redirects, proxy, retry or cache.
    """
    def __init__(self, dial, tls_context, hostname, server_pin):
        if (not callable(dial) or not isinstance(hostname, str)
                or not DNS.fullmatch(hostname) or not isinstance(server_pin, str)
                or not HEX.fullmatch(server_pin)):
            raise t.ReviewError("invalid_authority_endpoint")
        self._dial = dial
        self._tls = tls_context
        self._hostname = hostname
        self._pin = server_pin

    def post(self, operation, fields, deadline):
        try:
            path = PATHS[operation]
            if type(fields) is not dict or any(type(k) is not str or type(v) is not str
                                                for k, v in fields.items()):
                raise t.ReviewError("invalid_authority_request")
            body = urlencode(fields).encode("ascii")
            if len(body) > 4096:
                raise t.ReviewError("authority_request_limit")
            t.remaining(deadline)
            with self._dial(deadline) as raw:
                with t.handshake(raw, self._tls, server_side=False,
                                 hostname=self._hostname, deadline=deadline) as stream:
                    if t.peer_pin(stream) != self._pin:
                        raise t.ReviewError("authority_peer_mismatch")
                    conn = http.client.HTTPConnection(self._hostname, timeout=t.remaining(deadline))
                    conn.auto_open = 0
                    conn.sock = stream
                    stream.settimeout(t.remaining(deadline))
                    conn.request("POST", path, body=body, headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json", "Cache-Control": "no-store",
                        "Connection": "close",
                    })
                    response = http.client.HTTPResponse(_ResponseSocket(stream, deadline))
                    try:
                        response.begin()
                        lengths = response.headers.get_all("Content-Length", [])
                        types = response.headers.get_all("Content-Type", [])
                        if (response.status != 200 or response.version != 11
                                or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0])
                                or not 0 < int(lengths[0]) <= MAX_BODY
                                or types != ["application/json"]
                                or response.headers.get_all("Transfer-Encoding")
                                or response.headers.get_all("Content-Encoding")):
                            raise t.ReviewError("authority_http_response")
                        raw_body = response.read(int(lengths[0]))
                        if len(raw_body) != int(lengths[0]):
                            raise t.ReviewError("authority_incomplete_body")
                        t.remaining(deadline)
                        row = json.loads(raw_body.decode("utf-8"), object_pairs_hook=t._unique,
                                         parse_float=t._reject_number, parse_constant=t._reject_number)
                        if type(row) is not dict:
                            raise t.ReviewError("invalid_authority_json")
                        return row
                    finally:
                        response.close()
        except Exception:
            # Do not leak tokens, remote payload, endpoint diagnostics or exceptions.
            raise t.AuthorityUnavailable("external_authority_unavailable") from None


@dataclass(frozen=True)
class AuthorityProfile:
    """Local trusted configuration; not discovered from a token or response."""
    issuer: str
    issuer_id: str
    policy_authority_id: str
    actor_kind: str
    checkpoint_binding: Binding

    def validate(self):
        if (type(self.issuer) is not str or not self.issuer.startswith("https://")
                or len(self.issuer) > 256 or not valid_token(self.issuer_id)
                or not valid_token(self.policy_authority_id)
                or self.actor_kind not in ("human", "workload")
                or type(self.checkpoint_binding) is not Binding):
            raise t.ReviewError("invalid_authority_profile")
        self.checkpoint_binding.record()


@dataclass(frozen=True)
class LocalFacts:
    """Host-owned registration/readiness, never supplied by identity authority."""
    scope: Scope
    resource_available: bool
    audit_ready: bool
    privacy_class: str
    resource_capabilities: frozenset


@dataclass(frozen=True)
class ReceiverTime:
    """Trusted local qualified clock adapter, not a network timestamp claim.

    UTC interval is independently qualified; use lower bound for not-before
    and upper for expiration. Monotonic time is receiver-qualified.
    """
    clock_domain: str
    monotonic_ms: int
    utc_lower_seconds: int
    utc_upper_seconds: int


class ExternalAuthority:
    """Authenticated external projection adapter for status only.

    Identity authority does not supply local facts, clock, raw permissions or
    broker context. No token cache; refresh uses a non-secret receipt reference
    only at an independently authenticated, approved resource-server endpoint.
    """
    def __init__(self, http, profile, *, clock, facts, current_checkpoint):
        if type(http) is not AuthorityHTTP or type(profile) is not AuthorityProfile:
            raise t.ReviewError("external_authority_configuration")
        profile.validate()
        if not all(callable(x) for x in (clock, facts, current_checkpoint)):
            raise t.ReviewError("independent_local_context_required")
        self._http, self._profile = http, profile
        self._clock, self._facts, self._checkpoint = clock, facts, current_checkpoint
        self._reference_lock = threading.Lock()
        self._seen = None
        self._fault = False

    def _observe_checkpoint(self, sequence, sha, deadline):
        # Authenticated reference high-water within this adapter lifetime.
        # Not a durable/independent anchor. New process requires fresh C.4A
        # reconciliation. Same-sequence equivocation faults this adapter.
        if not exact_int(sequence) or sequence < 1 or not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise t.AuthorityUnavailable("invalid_checkpoint_reference")
        if not self._reference_lock.acquire(timeout=t.remaining(deadline)):
            raise t.AuthorityUnavailable("checkpoint_reference_timeout")
        try:
            if self._fault:
                raise t.AuthorityUnavailable("checkpoint_reference_fault")
            if self._seen is not None:
                old_seq, old_sha = self._seen
                if sequence < old_seq:
                    raise t.AuthorityUnavailable("checkpoint_reference_regression")
                if sequence == old_seq and sha != old_sha:
                    self._fault = True
                    raise t.AuthorityUnavailable("checkpoint_reference_conflict")
            self._seen = (sequence, sha)
        finally:
            self._reference_lock.release()

    def current(self, binding, challenge, deadline):
        """C.4A reader: authenticated fresh complete checkpoint, no cached allow."""
        if binding != self._profile.checkpoint_binding or not valid_token(challenge, UUID):
            raise t.AuthorityUnavailable("checkpoint_binding_mismatch")
        row = self._http.post("checkpoint", {"binding": canonical(binding.record()),
                                             "challenge": challenge}, deadline)
        if set(row) != {"challenge", "checkpoint"} or row["challenge"] != challenge:
            raise t.AuthorityUnavailable("checkpoint_correlation")
        try:
            cp = validate_checkpoint(row["checkpoint"], binding)
        except Exception:
            raise t.AuthorityUnavailable("invalid_external_checkpoint") from None
        self._observe_checkpoint(cp["sequence"], digest(cp), deadline)
        return VerifiedCheckpoint(challenge, deepcopy(cp))

    def resolve(self, handle, peer, intent, deadline):
        if not isinstance(handle, str) or not t.HANDLE.fullmatch(handle):
            return None
        return self._resolve("introspect", {"token": handle, "token_type_hint": "access_token"},
                             peer, intent, None, deadline)

    def refresh(self, peer, intent, receipt_id, deadline):
        if not valid_token(receipt_id, UUID):
            return None
        return self._resolve("refresh", {"receipt_id": receipt_id}, peer, intent, receipt_id, deadline)

    def _resolve(self, operation, fields, peer, intent, receipt, deadline):
        try:
            p = self._profile
            bound = p.checkpoint_binding
            if (type(peer) is not t.Peer or not valid_token(peer.client_id)
                    or not valid("intent", intent) or intent["capability"] != STATUS
                    or intent["audience"] != bound.audience or intent["scope"]["host_id"] != bound.host_id):
                return None
            thumb = certificate_thumbprint(peer.certificate_sha256)
            challenge = str(uuid4())
            fingerprint = digest(intent)
            fields.update(rgd_challenge=challenge, rgd_intent_sha256=fingerprint,
                          rgd_peer_thumbprint=thumb, rgd_audience=bound.audience)
            row = self._http.post(operation, fields, deadline)
            if row == {"active": False} and row["active"] is False:
                return None
            if (set(row) != {"active", "iss", "sub", "client_id", "aud", "scope",
                             "iat", "nbf", "exp", "cnf", "rgd_review"}
                    or row["active"] is not True or row["iss"] != p.issuer
                    or row["client_id"] != peer.client_id or row["aud"] != bound.audience
                    or row["scope"] != STATUS or row["cnf"] != {"x5t#S256": thumb}
                    or not valid_token(row["sub"]) or not all(exact_int(row[x]) for x in ("iat", "nbf", "exp"))):
                return None
            ext = row["rgd_review"]
            if (type(ext) is not dict or set(ext) != {
                    "challenge", "intent_sha256", "receipt_id", "session_id", "actor_kind",
                    "clock_domain", "session_expires_ms", "policy", "checkpoint_sequence", "checkpoint_sha256"}
                    or ext["challenge"] != challenge or ext["intent_sha256"] != fingerprint
                    or not valid_token(ext["receipt_id"], UUID)
                    or (receipt is not None and ext["receipt_id"] != receipt)
                    or not valid_token(ext["session_id"]) or ext["actor_kind"] != p.actor_kind
                    or not exact_int(ext["session_expires_ms"]) or not exact_int(ext["checkpoint_sequence"])):
                return None
            # Checkpoint reference from live authority must match the already
            # reconciled private local checkpoint; no positive fallback.
            self._observe_checkpoint(ext["checkpoint_sequence"], ext["checkpoint_sha256"], deadline)
            cp = validate_checkpoint(self._checkpoint(), bound)
            if (ext["checkpoint_sequence"] != cp["sequence"]
                    or ext["checkpoint_sha256"] != digest(cp)):
                raise t.AuthorityUnavailable("checkpoint_reconciliation_required")
            policy = ext["policy"]
            if (not valid("policy", policy) or policy["authority_id"] != p.policy_authority_id
                    or policy["revision"] != intent["policy_revision"]):
                return None
            # A qualified local clock supplies both times. No remote now_ms,
            # wall-clock guess or client-provided resource/ready Boolean.
            clock = self._clock()
            local = self._facts(Scope(**intent["scope"]))
            if (type(clock) is not ReceiverTime or not exact_int(clock.monotonic_ms)
                    or not exact_int(clock.utc_lower_seconds) or not exact_int(clock.utc_upper_seconds)
                    or clock.utc_lower_seconds > clock.utc_upper_seconds
                    or not valid_token(clock.clock_domain)
                    or clock.clock_domain != ext["clock_domain"]
                    or clock.clock_domain != intent["clock_domain"]
                    or not row["iat"] <= clock.utc_lower_seconds
                    or not row["nbf"] <= clock.utc_lower_seconds
                    or not clock.utc_upper_seconds < row["exp"]
                    or not clock.monotonic_ms < ext["session_expires_ms"]
                    or ext["session_expires_ms"] > clock.monotonic_ms +
                        max(0, row["exp"] - clock.utc_upper_seconds - 1) * 1000
                    or type(local) is not LocalFacts or local.scope.record() != intent["scope"]
                    or local.resource_capabilities != frozenset((STATUS,))):
                return None
            context = TrustedContext(
                Principal(p.issuer_id, row["sub"], ext["session_id"], peer.client_id),
                "delegated", bound.audience, clock.clock_domain, clock.monotonic_ms,
                ext["session_expires_ms"], True, p.policy_authority_id,
                policy["revision"], local.scope, local.resource_available,
                local.resource_capabilities, local.privacy_class, 0, local.audit_ready,
                False, verified_policy=deepcopy(policy))
            if (not context_ok(context)
                    or evaluate(intent, context.verified_policy, context)["decision"] != "eligible_for_host_review"):
                return None
            t.remaining(deadline)
            return t.ResolvedSession(peer, deepcopy(intent), context, ext["receipt_id"])
        except t.AuthorityUnavailable:
            raise
        except Exception:
            raise t.AuthorityUnavailable("external_authority_unavailable") from None
