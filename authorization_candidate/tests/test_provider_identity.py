"""Offline negative projection tests; actual provider tests run separately."""
from copy import deepcopy
from dataclasses import replace
import unittest
from authorization_candidate.provider_identity import ExpectedIdentity, IdentityDenied, project_current
from authorization_candidate.external_authority import certificate_thumbprint

PIN = "12" * 32
EXP = ExpectedIdentity("https://fixture.invalid/realms/lab", "human", "human", "reader",
                       "rgd.identity.review", "Case-Sensitive-Subject")


def claims():
    return {"active": True, "iss": EXP.issuer, "sub": EXP.subject, "client_id": "human",
            "azp": "human", "aud": ["reader"], "scope": "openid rgd.identity.review",
            "token_type": "Bearer", "typ": "Bearer", "iat": 90, "exp": 200,
            "sid": "session-a", "cnf": {"x5t#S256": certificate_thumbprint(PIN)}}


class ProviderProjection(unittest.TestCase):
    def project(self, row, expected=EXP, pin=PIN, lower=100, upper=101):
        return project_current(row, expected, pin, utc_lower=lower, utc_upper=upper)

    def test_identity_not_authority_preserves_exact_subject_optional_nbf(self):
        view = self.project(claims())
        self.assertEqual(view.subject, EXP.subject)
        self.assertIsNone(view.not_before)
        self.assertFalse(view.grants_authority)
        self.assertFalse(view.actuation_enabled)

    def test_audience_representation_and_no_extra_audience(self):
        row = claims()
        row["aud"] = "reader"
        self.assertEqual(self.project(row).audience, frozenset(("reader",)))
        for aud in (["reader", "other"], ["reader", "reader"], ["other"], None, True):
            with self.subTest(aud=aud), self.assertRaises(IdentityDenied):
                self.project(dict(row, aud=aud))

    def test_foreign_identity_client_scope_type_and_inactive(self):
        for field, value in (("active", 1), ("iss", "https://other.invalid"), ("sub", "case-sensitive-subject"),
                             ("client_id", "other"), ("azp", "other"), ("scope", "openid"),
                             ("token_type", "ID"), ("typ", "ID"), ("sid", None)):
            with self.subTest(field=field), self.assertRaises(IdentityDenied):
                self.project(dict(claims(), **{field: value}))

    def test_peer_and_time_fail_closed(self):
        with self.assertRaises(IdentityDenied):
            self.project(claims(), pin="34"*32)
        for fields in ({"iat": 102}, {"iat": True}, {"exp": 101}, {"exp": 391},
                       {"nbf": 101}, {"nbf": None}, {"cnf": {}}):
            with self.subTest(fields=fields), self.assertRaises(IdentityDenied):
                self.project(dict(claims(), **fields))

    def test_workload_without_session_not_human_and_no_implicit_mapping(self):
        row = claims()
        del row["sid"]
        with self.assertRaises(IdentityDenied):
            self.project(row)
        expected = replace(EXP, actor_kind="workload", subject=None)
        view = self.project(row, expected)
        self.assertEqual(view.actor_kind, "workload")
        self.assertIsNone(view.session)
        self.assertFalse(view.grants_authority)

    def test_legacy_session_claim_must_not_conflict(self):
        with self.assertRaises(IdentityDenied):
            self.project(dict(claims(), session_state="different"))

    def test_impersonation_or_token_exchange_claim_is_not_direct_identity(self):
        for field in ("act", "may_act"):
            with self.assertRaises(IdentityDenied):
                self.project(dict(claims(), **{field: {"sub": "other"}}))
