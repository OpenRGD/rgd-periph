"""0.3C.1 restricted status-only broker boundary (source lab, never a daemon).

The existing owner Broker remains the only lifecycle/state implementation.
No caller can choose its raw action or service path through this interface.
Trusted injected adapters are not a Python sandbox or production authority.
"""
from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
import json
import math
import re
import time
from typing import Protocol

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from . import transport as t
from .audit_contract import VERSION as AUDIT_VERSION, ReplayDenied, validate_event
from .evaluate import SCOPE_ID, evaluate, exact_tree, valid_token

REQUEST = "openrgd.periph.status-request.v0.1-candidate"
RESPONSE = "openrgd.periph.status-response.v0.1-candidate"
HOST_REQUEST = "openrgd.peripheral-host-request.v0.1-candidate"
UNIT = re.compile(r"openrgd-[a-z0-9-]{1,62}\.service")
HOST_SCHEMA = t.ROOT / "contracts/console/v1/peripheral-host-response.v0.1-candidate.schema.json"
FORMAT = FormatChecker()
if "date-time" not in FORMAT.checkers:
    raise RuntimeError("required_rfc3339_format_checker_unavailable")


class AuditSink(Protocol):
    def append(self, record: dict, deadline: float) -> bool:
        """Commit minimal audit metadata or fail; C.2 supplies a durable sink."""
        ...


@lru_cache(maxsize=2)
def validator(kind):
    if kind not in ("request", "response"):
        raise t.ReviewError("unsupported_status_contract")
    path = t.ROOT / "contracts/transport/v0.1-candidate" / ("status-" + kind + ".schema.json")
    schema = json.loads(path.read_text(encoding="utf-8"))
    original = json.loads(HOST_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(original)
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resource(original["$id"], Resource.from_contents(original))
    return Draft202012Validator(schema, registry=registry, format_checker=FORMAT)


def check(kind, row):
    if not exact_tree(row) or not validator(kind).is_valid(row):
        raise t.ReviewError("invalid_status_contract")
    if kind == "request":
        t.check("request", review_request(row))
    return row


def review_request(row):
    # Closed projection into the existing review-only authorization envelope.
    return {"schema_version": "openrgd.periph.review-request.v0.1-candidate",
            "session_handle": row["session_handle"], "intent": deepcopy(row["intent"])}


def owner_request(intent):
    # No passthrough of any client-selected operation, revision, service or path.
    return {"schema_version": HOST_REQUEST, "request_id": intent["request_id"],
            "robot_id": intent["scope"]["robot_id"],
            "peripheral_id": intent["scope"]["peripheral_id"], "action": "status"}


def response(intent, outcome, status=None):
    return {"schema_version": RESPONSE, "request_id": intent["request_id"],
            "scope": deepcopy(intent["scope"]), "outcome": outcome,
            "status": deepcopy(status), "source_kind": "synthetic_lab",
            "status_observed": outcome == "observed",
            "physical_observation": False, "lineage_verified": False,
            "grants_authority": False, "actuation_enabled": False}


def check_status_reply(reply, intent, service_ref):
    check("response", reply)
    if reply["request_id"] != intent["request_id"] or reply["scope"] != intent["scope"]:
        raise t.ReviewError("status_reply_scope_mismatch")
    if reply["outcome"] != "observed":
        return reply
    status = reply["status"]
    scope = intent["scope"]
    if (not isinstance(service_ref, str) or not UNIT.fullmatch(service_ref)
            or status["request_id"] != intent["request_id"]
            or status["robot_id"] != scope["robot_id"]
            or status["peripheral_id"] != scope["peripheral_id"]
            or status["disposition"] != "status"
            or type(status["status_revision"]) is not int
            or not 0 < status["status_revision"] <= (1 << 53) - 1
            or status["publisher"]["service_ref"] != service_ref
            or status["error_code"] not in (None, "reconciliation_required", "recovery_unavailable")
            or (status["device"]["binding_verified"] and status["device"]["presence"] != "present")
            or (not status["publisher"]["manager_available"] and
                (status["publisher"]["lifecycle"] != "unknown" or
                 status["publisher"]["enabled_on_boot"] is not None))):
        raise t.ReviewError("invalid_owner_status")
    return reply


class OwnerStatusPort:
    """Narrow adapter to one existing owner; only a fixed status projection.

    The trusted host supplies the in-process Broker and the independently
    verified local host identity. No socket discovery, new Broker construction,
    direct host subprocess or client-provided configuration.
    """
    def __init__(self, broker, host_id):
        if not valid_token(host_id, SCOPE_ID):
            raise t.ReviewError("invalid_owner_host")
        self._broker = broker
        self._host_id = host_id

    def service_for(self, scope):
        if scope["host_id"] != self._host_id:
            return None
        key = (scope["robot_id"], scope["peripheral_id"])
        service = self._broker.services.get(key)
        if not service:
            return None
        if service.get("robot_id") != key[0] or service.get("peripheral_id") != key[1]:
            return None
        unit = service.get("service_ref")
        return unit if isinstance(unit, str) and UNIT.fullmatch(unit) else None

    def read(self, intent, deadline):
        # Defense in depth: never admit a lifecycle intent even via local caller.
        if (intent.get("capability") != "peripheral.status.read"
                or intent.get("expected_status_revision") is not None):
            raise t.ReviewError("status_only")
        t.remaining(deadline)
        service = self.service_for(intent["scope"])
        if service is None:
            raise t.ReviewError("unregistered_status_scope")
        request = owner_request(intent)
        status = self._broker.process(request, may_dispatch=lambda: False)
        t.remaining(deadline)
        if self.service_for(intent["scope"]) != service:
            raise t.ReviewError("owner_scope_changed")
        # Validate actual owner result before returning it to the gate.
        check_status_reply(response(intent, "observed", status), intent, service)
        return deepcopy(status)


def record(audit, intent, peer, phase, outcome, deadline, *, context=None,
           receipt_id=None, observed_revision=None):
    """Minimal refs, not handle, certificate, payload, proof or exception."""
    row = {"schema_version": AUDIT_VERSION,
           "request_id": intent["request_id"], "scope": deepcopy(intent["scope"]),
           "client_id": peer.client_id, "capability": "peripheral.status.read",
           "policy_revision": intent["policy_revision"], "phase": phase,
           "outcome": outcome, "observed_revision": observed_revision,
           "principal": context.principal.record() if context else None,
           "grant_id": intent["grant_id"] if context else None,
           "authority_id": context.policy_authority_id if context else None,
           "receipt_id": receipt_id if context else None,
           "clock_domain": context.clock_domain if context else None,
           "grants_authority": False, "actuation_enabled": False}
    try:
        validate_event(row)
        t.remaining(deadline)
        accepted = audit is not None and audit.append(row, deadline) is True
        t.remaining(deadline)
        return accepted
    except ReplayDenied:
        if phase == "decision" and outcome == "admitted_read":
            raise
        return False
    except Exception:
        return False


def still_current(intent, context, resolved_at, deadline):
    """Check snapshot time budget locally; not independent live revocation."""
    try:
        t.remaining(deadline)
        elapsed = max(0, math.ceil((time.monotonic() - resolved_at) * 1000))
        updated = replace(context, now_ms=context.now_ms + elapsed)
        return evaluate(intent, updated.verified_policy, updated)["decision"] == "eligible_for_host_review"
    except Exception:
        return False


def read_status(request, peer, resolver, port, audit, deadline):
    """Enforce admission before owner read; withhold metadata if audit fails."""
    check("request", request)
    intent = deepcopy(request["intent"])
    # Count time spent resolving, conservatively, against the returned lifetime.
    resolved_at = time.monotonic()
    outcome, context, receipt_id = t.resolve_review(review_request(request), peer, resolver, deadline)
    if outcome == "eligible_for_host_review" and receipt_id is None:
        outcome, context = "denied", None
    if outcome != "eligible_for_host_review":
        if not record(audit, intent, peer, "decision", outcome, deadline):
            return response(intent, "audit_unavailable")
        return response(intent, outcome)
    refs = {"context": context, "receipt_id": receipt_id}
    try:
        if not record(audit, intent, peer, "decision", "admitted_read", deadline, **refs):
            return response(intent, "audit_unavailable")
    except ReplayDenied:
        return response(intent, "denied")
    if not still_current(intent, context, resolved_at, deadline):
        outcome = "authority_unavailable"
        status = None
    else:
        try:
            status = port.read(intent, deadline)
            # The trusted adapter remains independently responsible for binding.
            check_status_reply(response(intent, "observed", status), intent,
                               port.service_for(intent["scope"]))
            outcome = "observed"
        except Exception:
            outcome, status = "status_unavailable", None
        if not still_current(intent, context, resolved_at, deadline):
            outcome, status = "authority_unavailable", None
    revision = status["status_revision"] if outcome == "observed" else None
    if not record(audit, intent, peer, "result", outcome, deadline,
                  observed_revision=revision, **refs):
        return response(intent, "audit_unavailable")
    if outcome == "observed":
        release = "release_allowed" if still_current(intent, context, resolved_at, deadline) else "authority_unavailable"
        if not record(audit, intent, peer, "release", release, deadline, **refs):
            return response(intent, "audit_unavailable")
        # Release record is a local decision, never evidence of delivery.
        if release != "release_allowed" or not still_current(intent, context, resolved_at, deadline):
            return response(intent, "authority_unavailable")
    return check("response", response(intent, outcome, status))


def serve_connected(raw, context, *, peer_pins, resolver, port, audit, timeout=t.DEADLINE_SEC):
    """One connected lab socket, no listener, no raw broker socket or fallback."""
    deadline = time.monotonic() + min(timeout, t.DEADLINE_SEC)
    with raw:
        with t.handshake(raw, context, server_side=True, deadline=deadline) as stream:
            pin = t.peer_pin(stream)
            client_id = peer_pins.get(pin)
            if not valid_token(client_id) or not t.PIN.fullmatch(pin):
                raise t.ReviewError("unapproved_transport_peer")
            request = check("request", t.read_frame(stream, deadline))
            reply = read_status(request, t.Peer(client_id, pin), resolver, port, audit, deadline)
            t.send_frame(stream, check("response", reply), deadline)


def exchange_connected(raw, context, *, hostname, server_pin, request,
                       expected_service, timeout=t.DEADLINE_SEC):
    check("request", request)
    if not isinstance(server_pin, str) or not t.PIN.fullmatch(server_pin):
        raise t.ReviewError("invalid_server_pin")
    if not isinstance(expected_service, str) or not UNIT.fullmatch(expected_service):
        raise t.ReviewError("invalid_expected_service")
    deadline = time.monotonic() + min(timeout, t.DEADLINE_SEC)
    with raw:
        with t.handshake(raw, context, server_side=False, deadline=deadline,
                         hostname=hostname) as stream:
            if t.peer_pin(stream) != server_pin:
                raise t.ReviewError("unapproved_server_peer")
            t.send_frame(stream, request, deadline)
            reply = t.read_frame(stream, deadline)
            return check_status_reply(reply, request["intent"], expected_service)
