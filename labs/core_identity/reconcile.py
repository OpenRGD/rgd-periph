"""Isolated cross-owner source lab. Inputs are synthetic, NOT authenticated network evidence."""
import json
import os
from pathlib import Path
import sys
import unittest
from dataclasses import replace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(os.environ["CORE_CHECKOUT"]).resolve()
                       / "contracts/identity/principal-binding/v0.1.0"))
from principal_binding import PrincipalProjection, ReviewError, compare_claim, digest, exact_ref
from authorization_candidate.provider_identity import ExpectedIdentity, IdentityDenied, project_current
from authorization_candidate.external_authority import certificate_thumbprint

def review(row, expected, peer, *, profile, claim, commitment, lower=100, upper=101,
           agent=None, runtime=None):
    """Review only; caller-supplied synthetic endpoint/peer context is not actual authentication."""
    view = project_current(row, expected, peer, utc_lower=lower, utc_upper=upper)
    if expected.subject is None:
        raise ReviewError("NO_INDEPENDENT_SUBJECT_MAPPING")
    if (view.grants_authority is not False or view.actuation_enabled is not False
            or len(view.audience) != 1):
        raise ReviewError("NON_INERT_PROJECTION")
    projection = PrincipalProjection({"human": "HUMAN", "workload": "WORKLOAD"}[view.actor_kind],
        view.issuer, view.subject, profile, view.client_id, next(iter(view.audience)))
    report = compare_claim(claim, projection, expected_claim_sha256=commitment,
                           agent_raw=agent, runtime_raw=runtime)
    if (report.get("status") != "MATCHED_DECLARATIONS_ONLY" or
        any(report.get(k) is not False for k in ("identity_verified", "target_verified",
            "current_authority_verified", "grants_authority", "actuation_enabled"))):
        raise ReviewError("NON_INERT_RESULT")
    return report

PEER = "ab" * 32
PROFILE = "lab:periph-direct"
HUMAN = ExpectedIdentity("https://issuer.invalid/realm", "operator-client", "human",
                         "identity-reader", "identity.review", "Operator-A")
WORK = ExpectedIdentity(HUMAN.issuer, "worker-client", "workload",
                        HUMAN.audience, HUMAN.required_scope, "Worker-A")

def raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def row_for(expected):
    row = dict(active=True, iss=expected.issuer, sub=expected.subject, client_id=expected.client_id,
               aud=[expected.audience], scope=expected.required_scope, token_type="Bearer",
               iat=90, exp=200, cnf={"x5t#S256": certificate_thumbprint(PEER)})
    if expected.actor_kind == "human":
        row["sid"] = "provider-session-distinct"
    return row

def declaration(expected, target=None):
    if expected.subject is None:
        raise ReviewError("NO_INDEPENDENT_SUBJECT_MAPPING")
    if target is None:
        if expected.actor_kind == "human":
            target = {"kind": "HUMAN_APPOINTMENT", "appointment":
                      {"record_id": "lab:appointment", "sha256": "sha256:" + "1"*64}}
        else:
            target = {"kind": "WORKLOAD_SERVICE", "service":
                      {"record_id": "lab:service", "sha256": "sha256:" + "2"*64}}
    return dict(schema_version="openrgd_principal_binding_v0.1-candidate",
        record_type="PrincipalBindingClaim", record_id="lab:claim",
        binding_issuer_ref="lab:independent-governance", proof_refs=["lab:unverified-proof"],
        principal=dict(kind=expected.actor_kind.upper(), issuer=expected.issuer, subject=expected.subject),
        authentication_context=dict(profile_ref=PROFILE, client_ref=expected.client_id,
                                    audience_ref=expected.audience),
        target=target, state="DECLARED", grants_authority=False, identity_verified=False,
        actuation_enabled=False)

def records(life=False):
    shared = dict(schema_version="openrgd_identity_v0.1-candidate",
                  issuer_ref="lab:core-owner", proof_refs=["lab:proof"], grants_authority=False)
    agent = dict(shared, record_type="AgentDescriptor", record_id="lab:agent-record",
                 agent_id="lab:agent", life_id="lab:life" if life else None,
                 role="COGNITIVE_WORKER", requested_capability_refs=[])
    runtime = dict(shared, record_type="RuntimeInstance", record_id="lab:runtime-record",
        runtime_instance_id="lab:runtime", agent_id=agent["agent_id"], boot_id="lab:boot",
        session_id="lab:runtime-session", scope="LIFE_BOUND" if life else "SESSION_SCOPED",
        life_id=agent["life_id"], life_binding_ref="lab:binding" if life else None,
        life_activation_epoch=1 if life else None, source_root="sha256:"+"3"*64,
        policy_revision="lab:policy", model_revision="lab:model", transition="INITIALIZE",
        predecessor_runtime_ref=None, checkpoint_ref=None)
    ar, rr = raw(agent), raw(runtime)
    return ar, rr, {"kind":"AGENT_RUNTIME", "agent":exact_ref(agent, ar),
                    "runtime":exact_ref(runtime, rr)}

class Reconciliation(unittest.TestCase):
    def run_review(self, expected=HUMAN, row=None, claim=None, commitment=None,
                   peer=PEER, profile=PROFILE, **kw):
        data = raw(declaration(expected)) if claim is None else claim
        return review(row_for(expected) if row is None else row, expected, peer, profile=profile,
                      claim=data, commitment=digest(data) if commitment is None else commitment, **kw)

    def test_human_appointment_inert(self):
        self.assertEqual(self.run_review()["status"], "MATCHED_DECLARATIONS_ONLY")

    def test_workload_service_inert_no_provider_session(self):
        self.assertNotIn("sid", row_for(WORK))
        self.assertFalse(self.run_review(WORK)["target_verified"])

    def test_unprovisioned_workload_never_enrolled_from_token(self):
        with self.assertRaisesRegex(ReviewError, "NO_INDEPENDENT_SUBJECT_MAPPING"):
            self.run_review(replace(WORK, subject=None), row=row_for(WORK),
                            claim=raw(declaration(WORK)))

    def test_actor_kind_independent(self):
        with self.assertRaisesRegex(ReviewError, "PRINCIPAL_MISMATCH"):
            self.run_review(WORK, claim=raw(declaration(HUMAN)))

    def test_foreign_provider_context(self):
        for changes in ({"iss": HUMAN.issuer+"/"}, {"sub": HUMAN.subject.lower()},
                        {"client_id":"foreign"}, {"aud":[HUMAN.audience,"foreign"]},
                        {"scope":"foreign"}, {"token_type":"ID"}, {"sid":None}):
            with self.subTest(field=next(iter(changes))), self.assertRaises(IdentityDenied):
                self.run_review(row=dict(row_for(HUMAN), **changes))

    def test_foreign_profile_ref(self):
        with self.assertRaisesRegex(ReviewError, "AUTH_CONTEXT_MISMATCH"):
            self.run_review(profile="lab:foreign")

    def test_holder_expiry_inactive_and_delegation(self):
        with self.assertRaises(IdentityDenied):
            self.run_review(peer="cd"*32)
        with self.assertRaises(IdentityDenied):
            self.run_review(lower=199, upper=200)
        for changes in ({"active":False}, {"act":{"sub":"foreign"}}, {"may_act":{"sub":"foreign"}}):
            with self.subTest(field=next(iter(changes))), self.assertRaises(IdentityDenied):
                self.run_review(row=dict(row_for(HUMAN), **changes))

    def test_no_cached_match_after_inactivity(self):
        self.run_review()
        with self.assertRaises(IdentityDenied):
            self.run_review(row=dict(row_for(HUMAN), active=False))

    def test_changed_bytes_same_record_and_revoked(self):
        good = raw(declaration(HUMAN))
        with self.assertRaisesRegex(ReviewError, "CLAIM_COMMITMENT_MISMATCH"):
            self.run_review(claim=good+b"\n", commitment=digest(good))
        with self.assertRaisesRegex(ReviewError, "CLAIM_REVOKED"):
            self.run_review(claim=raw(dict(declaration(HUMAN), state="REVOKED")))

    def test_actual_core_agent_runtime_inert(self):
        ar, rr, target = records()
        result = self.run_review(WORK, claim=raw(declaration(WORK,target)), agent=ar, runtime=rr)
        self.assertFalse(result["identity_verified"])

    def test_changed_runtime_commitment(self):
        ar, rr, target = records()
        with self.assertRaisesRegex(ReviewError, "TARGET_COMMITMENT_MISMATCH"):
            self.run_review(WORK, claim=raw(declaration(WORK,target)), agent=ar,
                            runtime=raw(dict(json.loads(rr), boot_id="lab:new-boot")))

    def test_life_bound_rejected(self):
        ar, rr, target = records(life=True)
        with self.assertRaisesRegex(ReviewError, "LIFE_BOUND_NOT_SUPPORTED"):
            self.run_review(WORK, claim=raw(declaration(WORK,target)), agent=ar, runtime=rr)

    def test_no_role_or_robot_fields_in_claim(self):
        for field in ("robot_id","life_id","session_id","role_fencing_generation","token"):
            with self.subTest(field=field), self.assertRaisesRegex(ReviewError, "CLAIM_SHAPE"):
                self.run_review(claim=raw(dict(declaration(HUMAN), **{field:"lab:foreign"})))

if __name__ == "__main__":
    unittest.main(verbosity=2)
