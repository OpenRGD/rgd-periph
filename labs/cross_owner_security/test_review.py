import copy
import json
import unittest
import verify

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.data=json.loads(verify.REGISTRY.read_text(encoding="utf-8"))
    def reject(self,fn,code):
        d=copy.deepcopy(self.data)
        fn(d)
        with self.assertRaisesRegex(verify.ReviewError,code):
            verify.validate(d)
    def test_exact(self):
        self.assertIs(verify.validate(self.data),self.data)
    def test_flags(self):
        for k in verify.FLAGS:
            with self.subTest(k=k):
                self.reject(lambda d:d.update({k:True}),"PROMOTION")
                self.reject(lambda d:d.update({k:0}),"PROMOTION")
    def test_no_joint_approval(self):
        self.reject(lambda d:d["decisions"][0].update(return_status="JOINT_ACCEPTED"),"DECISION_SCOPE")
    def test_no_operational_promotion(self):
        self.reject(lambda d:d["decisions"][0].update(operational="PASS"),"OPERATIONAL_PROMOTION")
    def test_no_gate_waiver(self):
        self.reject(lambda d:d["retained_gates"][0].update(status="PASS"),"GATE")
    def test_no_missing_gate(self):
        self.reject(lambda d:d["retained_gates"].pop(),"IDS")
    def test_no_duplicate_decision(self):
        self.reject(lambda d:d["decisions"][1].update(id=d["decisions"][0]["id"]),"IDS")
    def test_no_disposition_rewrite(self):
        self.reject(lambda d:d["decisions"][-1].update(disposition="ACCEPT"),"DECISION_SCOPE")
    def test_no_chronograf_return_fabrication(self):
        self.reject(lambda d:d["decisions"][6].update(return_status="BOUNDARY_RETURN_RECEIVED"),"DECISION_SCOPE")
    def test_no_unreviewed_evidence(self):
        self.reject(lambda d:d["decisions"][0]["evidence"].append("FORGED"),"DECISION_SCOPE")
    def test_no_repin(self):
        self.reject(lambda d:d["sources"][0].update(commit="a"*40),"SOURCE_SCOPE")
    def test_no_ci_substitution(self):
        self.reject(lambda d:d["sources"][0].update(ci_run=1),"SOURCE_SCOPE")
    def test_characterization_not_live(self):
        self.reject(lambda d:d["sources"][0].update(level="OPERATIONAL"),"SOURCE_SCOPE")
    def test_no_private_checkout_claim(self):
        self.reject(lambda d:d["private_owner_review"].update(public_ci_reexecution=True),"PRIVATE_SCOPE")
    def test_no_private_source_added(self):
        self.reject(lambda d:d["checkouts"].update(imu={"repository":"private","head":"a"*40}),"CHECKOUT_SCOPE")
    def test_no_path_traversal(self):
        self.reject(lambda d:d["sources"][0]["blobs"].update({"../foreign":"a"*40}),"BLOB_SHAPE")
    def test_no_missing_blob(self):
        self.reject(lambda d:d["sources"][0]["blobs"].pop(next(iter(d["sources"][0]["blobs"]))),"BLOB_COVERAGE")
    def test_no_tampered_blob(self):
        d=copy.deepcopy(self.data)
        p=next(iter(d["sources"][0]["blobs"]))
        d["sources"][0]["blobs"][p]="a"*40
        with self.assertRaisesRegex(verify.ReviewError,"BLOB_MISMATCH"):
            verify.review(d,verify.ROOT/".upstream")

if __name__=="__main__":
    unittest.main(verbosity=2)
