"""Provider-neutral identity projection from authenticated current introspection.

SOURCE LAB ONLY. No grants, policy, receipt issuance, robot/Life mapping or
legacy C.4B protocol widening. Caller must establish TLS peer proof and
authenticate the introspection endpoint independently; JSON is never proof.
"""
from dataclasses import dataclass
import hmac
import re

from .external_authority import certificate_thumbprint
from .evaluate import exact_int

MAX_TTL = 300
MAX_TEXT = 512
MAX_SCOPE = 32


class IdentityDenied(ValueError):
    pass


def opaque(value):
    # Preserve exact issuer-qualified IDs, no case folding or truncated hash.
    return (type(value) is str and 0 < len(value) <= MAX_TEXT and value.isascii()
            and all(33 <= ord(ch) <= 126 for ch in value))


def strings(value):
    values = [value] if type(value) is str else value
    if (type(values) is not list or not 0 < len(values) <= MAX_SCOPE
            or not all(opaque(x) for x in values) or len(set(values)) != len(values)):
        raise IdentityDenied("invalid_string_set")
    return frozenset(values)


@dataclass(frozen=True)
class ExpectedIdentity:
    issuer: str
    client_id: str
    actor_kind: str
    audience: str
    required_scope: str
    # Optional independently enrolled subject; never inferred from a username.
    subject: str | None = None


@dataclass(frozen=True)
class AuthenticatedIdentity:
    issuer: str
    subject: str
    client_id: str
    actor_kind: str
    audience: frozenset
    scopes: frozenset
    session: str | None
    issued_at: int
    not_before: int | None
    expires_at: int
    peer_thumbprint: str
    grants_authority: bool = False
    actuation_enabled: bool = False


def project_current(row, expected, peer_sha256, *, utc_lower, utc_upper):
    """Only from independently authenticated *access-token* introspection.

    No claim that a provider subject is enrolled, that a workload has a human
    session, or that a valid token permits any RGD operation. Missing optional
    nbf/session is preserved, not manufactured. Human profile requires sid.
    """
    if (type(expected) is not ExpectedIdentity or not all(opaque(x) for x in (
            expected.issuer, expected.client_id, expected.audience, expected.required_scope))
            or expected.actor_kind not in ("human", "workload")
            or (expected.subject is not None and not opaque(expected.subject))
            or not exact_int(utc_lower) or not exact_int(utc_upper) or utc_lower > utc_upper):
        raise IdentityDenied("invalid_local_expectation")
    if type(row) is not dict or row.get("active") is not True:
        raise IdentityDenied("inactive")
    if "act" in row or "may_act" in row:
        raise IdentityDenied("delegated_or_impersonated_profile_unsupported")
    if (row.get("iss") != expected.issuer or not opaque(row.get("sub"))
            or (expected.subject is not None and row["sub"] != expected.subject)
            or row.get("client_id") != expected.client_id
            or ("azp" in row and row["azp"] != expected.client_id)
            or row.get("token_type") != "Bearer"
            or ("typ" in row and row["typ"] != "Bearer")):
        raise IdentityDenied("identity_or_access_type_mismatch")
    aud = strings(row.get("aud"))
    if aud != frozenset((expected.audience,)):
        raise IdentityDenied("audience_mismatch")
    scope = row.get("scope")
    if type(scope) is not str or len(scope) > 2048:
        raise IdentityDenied("invalid_scope")
    scopes = strings(scope.split(" "))
    if expected.required_scope not in scopes:
        raise IdentityDenied("scope_mismatch")
    cnf = row.get("cnf")
    thumbprint = certificate_thumbprint(peer_sha256)
    if (type(cnf) is not dict or set(cnf) != {"x5t#S256"}
            or type(cnf["x5t#S256"]) is not str
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", cnf["x5t#S256"])
            or not hmac.compare_digest(cnf["x5t#S256"], thumbprint)):
        raise IdentityDenied("certificate_binding_mismatch")
    iat, exp, nbf = row.get("iat"), row.get("exp"), row.get("nbf")
    if (not exact_int(iat) or not exact_int(exp) or not iat <= utc_lower <= utc_upper < exp
            or not 0 < exp - iat <= MAX_TTL
            or ("nbf" in row and (not exact_int(nbf) or nbf > utc_lower or nbf >= exp))):
        raise IdentityDenied("time_unavailable")
    sid = row.get("sid")
    legacy_sid = row.get("session_state")
    if (("sid" in row and not opaque(sid)) or ("session_state" in row and not opaque(legacy_sid))
            or (sid is not None and legacy_sid is not None and sid != legacy_sid)):
        raise IdentityDenied("session_mismatch")
    session = sid if sid is not None else legacy_sid
    if expected.actor_kind == "human" and session is None:
        raise IdentityDenied("human_session_required")
    return AuthenticatedIdentity(expected.issuer, row["sub"], expected.client_id,
                                 expected.actor_kind, aud, scopes, session, iat, nbf, exp,
                                 thumbprint)
