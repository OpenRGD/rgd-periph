"""Closed audit metadata profile, independent of persistence and host effects."""
from functools import lru_cache
import json

from jsonschema import Draft202012Validator

from .evaluate import exact_tree
from .transport import ROOT, ReviewError

VERSION = "openrgd.periph.audit-event.v0.1-candidate"
PHASES = {
    "decision": {"admitted_read", "denied", "authority_unavailable", "replay_denied"},
    "result": {"observed", "status_unavailable", "authority_unavailable"},
    "release": {"release_allowed", "authority_unavailable"},
}
IDENTITY = ("principal", "grant_id", "authority_id", "receipt_id", "clock_domain")
BINDING = ("request_id", "scope", "client_id", "capability", "policy_revision", *IDENTITY)


class ReplayDenied(ReviewError):
    """An already-consumed receipt or request; no owner read permitted."""


@lru_cache(maxsize=1)
def validator():
    path = ROOT / "contracts/authorization/v0.1-candidate/audit-event.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_event(event):
    if not exact_tree(event) or not validator().is_valid(event):
        raise ReviewError("invalid_audit_event")
    phase, outcome = event["phase"], event["outcome"]
    if outcome not in PHASES[phase]:
        raise ReviewError("invalid_audit_transition")
    identified = outcome in ("admitted_read", "replay_denied") or phase != "decision"
    if identified:
        if any(event[key] is None for key in IDENTITY):
            raise ReviewError("missing_verified_audit_references")
        if event["principal"]["client_id"] != event["client_id"]:
            raise ReviewError("audit_client_mismatch")
    elif any(event[key] is not None for key in IDENTITY):
        raise ReviewError("unverified_actor_claim")
    if (event["observed_revision"] is not None) != (phase == "result" and outcome == "observed"):
        raise ReviewError("invalid_audit_observation_revision")
    return event


def binding(event):
    return {key: event[key] for key in BINDING}
