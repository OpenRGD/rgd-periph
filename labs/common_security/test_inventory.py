"""Negative engineering-inventory guards; no runtime security proof."""
import copy
import json
import unittest
from unittest.mock import patch
import verify

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(verify.INVENTORY.read_text(encoding="utf-8"))

    def reject(self, mutate, reason):
        data = copy.deepcopy(self.data)
        mutate(data)
        with self.assertRaisesRegex(verify.ReviewError, reason):
            verify.validate(data)

    def test_exact_inventory(self):
        self.assertIs(verify.validate(self.data), self.data)

    def test_no_promotion(self):
        for flag in verify.FALSE_FLAGS:
            with self.subTest(flag=flag):
                self.reject(lambda d: d.update({flag: True}), "PROMOTION")
                self.reject(lambda d: d.update({flag: 0}), "PROMOTION")

    def test_no_gate_waiver(self):
        self.reject(lambda d: d["gates"][0].update(status="PASS"), "GATE")

    def test_no_missing_gate(self):
        self.reject(lambda d: d["gates"].pop(), "IDS")

    def test_no_duplicate_domain(self):
        self.reject(lambda d: d["domains"][1].update(id=d["domains"][0]["id"]), "IDS")

    def test_no_missing_distinction(self):
        self.reject(lambda d: d["domains"][0].update(non_inference=""), "DOMAIN")

    def test_no_silent_repin(self):
        self.reject(lambda d: d["sources"][0].update(commit="a"*40), "SOURCE_SCOPE")

    def test_no_ci_substitution(self):
        self.reject(lambda d: d["sources"][0].update(ci_run=1), "SOURCE_SCOPE")

    def test_design_not_operational_evidence(self):
        def mutate(d):
            row = next(r for r in d["sources"] if r["id"] == "RI-LIVE-DESIGN")
            row["level"] = "ACTUAL_PROVIDER_LAB"
        self.reject(mutate, "SOURCE_SCOPE")

    def test_no_missing_blob(self):
        self.reject(lambda d: d["sources"][0]["blobs"].pop(
            "authorization_candidate/provider_identity.py"), "BLOB_COVERAGE")

    def test_no_path_traversal(self):
        self.reject(lambda d: d["sources"][0]["blobs"].update({"../foreign": "a"*40}), "BLOB_SCOPE")

    def test_no_unknown_evidence(self):
        self.reject(lambda d: d["invariants"][0]["evidence"].append("FORGED"), "EVIDENCE")

    def test_no_duplicate_evidence(self):
        self.reject(lambda d: d["invariants"][0]["evidence"].append(
            d["invariants"][0]["evidence"][0]), "EVIDENCE")

    def test_no_unreviewed_extraction_classification(self):
        self.reject(lambda d: d["invariants"][0].update(
            classification="EXTRACTION_CANDIDATE"), "CLASSIFICATION")

    def test_no_external_checkout_substitution(self):
        self.reject(lambda d: d["checkouts"]["core"].update(
            repository="Other/core"), "CHECKOUT_SCOPE")

    def test_no_tampered_blob(self):
        data = copy.deepcopy(self.data)
        path = "authorization_candidate/provider_identity.py"
        data["sources"][0]["blobs"][path] = "a"*40
        with self.assertRaisesRegex(verify.ReviewError, "BLOB_MISMATCH"):
            verify.review_sources(data, verify.ROOT/".upstream")

if __name__ == "__main__":
    unittest.main(verbosity=2)
