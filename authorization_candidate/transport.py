"""0.3B lab-only mutually authenticated review transport.

There is deliberately no listener, port, CLI, broker import, device access,
credential issuer or production resolver. A caller supplies an already
connected socket in a controlled lab. Use standard Python/OpenSSL TLS 1.3.
"""
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import re
import ssl
import time
from typing import Protocol

from .evaluate import TrustedContext, UUID, context_ok, evaluate, exact_tree, valid, valid_token

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
MAX_FRAME = 2048
DEADLINE_SEC = 30
HANDLE = re.compile(r"[0-9a-f]{64}")
PIN = re.compile(r"[0-9a-f]{64}")


class ReviewError(ValueError):
    """Bounded sanitized local protocol failure."""


class AuthorityUnavailable(Exception):
    """Independent authority cannot establish a current decision context."""


@dataclass(frozen=True)
class Peer:
    client_id: str
    certificate_sha256: str


@dataclass(frozen=True)
class ResolvedSession:
    """Adapter-owned projection; not proof issuance or a wire object."""
    peer: Peer
    intent: dict
    context: TrustedContext
    # Non-secret receipt reference verified by the external resolver.
    # Review-only 0.3B may omit it; restricted status requires it.
    receipt_id: str | None = None


class IdentityResolver(Protocol):
    def resolve(self, handle: str, peer: Peer, intent: dict,
                deadline: float) -> ResolvedSession | None:
        """Resolve current external authority; None denies; timeout unavailable.

        Implementations must honor the remaining monotonic budget, authenticate
        the authority, verify handle binding, policy, clock and revocation,
        and never construct trusted context from unverified request fields.
        """
        ...


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("review_deadline")
    return seconds


class _FrameBudget:
    """Owner-local float-second deadline for ONE frame, not qualified time.

    Check every observed monotonic sample, including after the final syscall
    and after parsing. An expired or regressed clock never releases bytes.
    A socket timeout is a best-effort blocking bound, not a preemption proof.
    """
    def __init__(self, deadline):
        self.deadline = self._finite(deadline)
        self.last = None

    @staticmethod
    def _finite(value):
        try:
            if type(value) in (int, float) and math.isfinite(value) and value >= 0:
                return value
        except OverflowError:
            pass
        raise ReviewError("invalid_io_clock")

    def remaining(self):
        now = self._finite(time.monotonic())
        if self.last is not None and now < self.last:
            raise ReviewError("invalid_io_clock")
        self.last = now
        seconds = self.deadline - now
        if seconds <= 0:
            raise TimeoutError("review_deadline")
        return seconds

    def prepare(self, stream):
        stream.settimeout(self.remaining())
        self.remaining()

    def recv(self, stream, limit):
        self.prepare(stream)
        data = stream.recv(limit)
        self.remaining()
        if type(data) is not bytes or len(data) > limit:
            raise ReviewError("invalid_io_progress")
        return data

    def sendall(self, stream, data):
        self.prepare(stream)
        # sendall has opaque progress on exception. Never retry or infer
        # peer receipt, even if the kernel may have delivered the full frame.
        result = stream.sendall(data)
        self.remaining()
        if result is not None:
            raise ReviewError("invalid_io_progress")


@lru_cache(maxsize=2)
def validator(kind):
    if kind not in ("request", "response"):
        raise ReviewError("unsupported_review_contract")
    path = ROOT / "contracts/transport/v0.1-candidate" / (kind + ".schema.json")
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def check(kind, row):
    if not exact_tree(row) or not validator(kind).is_valid(row):
        raise ReviewError("invalid_review_contract")
    if kind == "request" and (not HANDLE.fullmatch(row["session_handle"])
                              or not valid("intent", row["intent"])):
        raise ReviewError("invalid_review_intent")
    return row


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError("duplicate_review_key")
        result[key] = value
    return result


def _reject_number(_):
    raise ReviewError("invalid_review_number")


def read_frame(stream, deadline):
    budget = _FrameBudget(deadline)
    data = bytearray()
    while len(data) < MAX_FRAME:
        chunk = budget.recv(stream, min(512, MAX_FRAME - len(data)))
        if not chunk:
            raise ReviewError("incomplete_review_frame")
        data.extend(chunk)
        if b"\n" in chunk:
            if data.count(b"\n") != 1 or not data.endswith(b"\n"):
                raise ReviewError("invalid_review_frame")
            try:
                row = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                                 parse_constant=_reject_number, parse_float=_reject_number)
            except (UnicodeError, ValueError, RecursionError) as error:
                raise ReviewError("invalid_review_json") from error
            budget.remaining()
            return row
    raise ReviewError("review_frame_too_large")


def send_frame(stream, row, deadline):
    budget = _FrameBudget(deadline)
    raw = json.dumps(row, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(raw) > MAX_FRAME:
        raise ReviewError("review_frame_too_large")
    budget.sendall(stream, raw)


def server_context(ca_file, cert_file, key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca_file))
    context.load_cert_chain(str(cert_file), str(key_file))
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    return context


def client_context(ca_file, cert_file=None, key_file=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=str(ca_file))
    if cert_file is not None:
        context.load_cert_chain(str(cert_file), str(key_file))
    context.options |= ssl.OP_NO_TICKET
    return context


def _assert_tls_context(context, server_side):
    if (context.verify_mode != ssl.CERT_REQUIRED
            or context.minimum_version != ssl.TLSVersion.TLSv1_3
            or context.maximum_version != ssl.TLSVersion.TLSv1_3
            or (not server_side and (not context.check_hostname
                                     or context.hostname_checks_common_name))):
        raise ReviewError("insecure_review_context")


def handshake(raw, context, *, server_side, deadline, hostname=None):
    _assert_tls_context(context, server_side)
    stream = context.wrap_socket(raw, server_side=server_side, server_hostname=hostname,
                                 do_handshake_on_connect=False)
    try:
        stream.settimeout(remaining(deadline))
        stream.do_handshake()
        if stream.version() != "TLSv1.3" or not stream.getpeercert(binary_form=True):
            raise ReviewError("unverified_tls_peer")
        return stream
    except BaseException:
        stream.close()
        raise


def peer_pin(stream):
    return hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest()


def report(intent, outcome):
    return {"schema_version": "openrgd.periph.review-response.v0.1-candidate",
            "request_id": intent["request_id"], "scope": deepcopy(intent["scope"]),
            "outcome": outcome,
            "reason": "eligible" if outcome == "eligible_for_host_review" else outcome,
            "status_observed": False, "grants_authority": False, "actuation_enabled": False}


def resolve_review(request, peer, resolver, deadline):
    """Resolve once, return adapter-owned context, never a reusable decision token."""
    check("request", request)
    intent = deepcopy(request["intent"])
    try:
        remaining(deadline)
        resolved = resolver.resolve(request["session_handle"], peer, deepcopy(intent), deadline)
        remaining(deadline)
        if (type(resolved) is not ResolvedSession or resolved.peer != peer
                or resolved.intent != intent or not context_ok(resolved.context)
                or resolved.context.principal.client_id != peer.client_id
                or resolved.context.mode != "delegated"):
            return "denied", None, None
        # Detach the mutable fixture policy/receipt contents before evaluating.
        context = deepcopy(resolved.context)
        decision = evaluate(intent, context.verified_policy, context)
        remaining(deadline)
        if decision["decision"] != "eligible_for_host_review":
            return "denied", None, None
        receipt = resolved.receipt_id
        if receipt is not None and not valid_token(receipt, UUID):
            return "denied", None, None
        return "eligible_for_host_review", context, receipt
    except Exception:
        # Authority/validation failure is not an invitation to use cached grants.
        # Never include callback exceptions, raw credentials or policy in a reply.
        return "authority_unavailable", None, None


def review(request, peer, resolver, deadline):
    """Status metadata eligibility only. Never calls the host broker."""
    outcome, _, _ = resolve_review(request, peer, resolver, deadline)
    return report(request["intent"], outcome)


def serve_connected(raw, context, *, peer_pins, resolver, timeout=DEADLINE_SEC):
    """Handle precisely one connected lab socket; no bind/listen/accept."""
    deadline = time.monotonic() + min(timeout, DEADLINE_SEC)
    with raw:
        with handshake(raw, context, server_side=True, deadline=deadline) as stream:
            pin = peer_pin(stream)
            client_id = peer_pins.get(pin)
            if not valid_token(client_id) or not PIN.fullmatch(pin):
                raise ReviewError("unapproved_transport_peer")
            request = check("request", read_frame(stream, deadline))
            reply = check("response", review(request, Peer(client_id, pin), resolver, deadline))
            send_frame(stream, reply, deadline)


def exchange_connected(raw, context, *, hostname, server_pin, request, timeout=DEADLINE_SEC):
    """No retries; require verified server name/chain AND configured exact pin."""
    check("request", request)
    if not isinstance(server_pin, str) or not PIN.fullmatch(server_pin):
        raise ReviewError("invalid_server_pin")
    deadline = time.monotonic() + min(timeout, DEADLINE_SEC)
    with raw:
        with handshake(raw, context, server_side=False, deadline=deadline,
                       hostname=hostname) as stream:
            if peer_pin(stream) != server_pin:
                raise ReviewError("unapproved_server_peer")
            send_frame(stream, request, deadline)
            reply = check("response", read_frame(stream, deadline))
            if (reply["request_id"] != request["intent"]["request_id"]
                    or reply["scope"] != request["intent"]["scope"]):
                raise ReviewError("review_reply_mismatch")
            return reply
