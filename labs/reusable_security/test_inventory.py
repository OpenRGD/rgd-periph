import copy
import json
import unittest
import verify

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.data=json.loads(verify.REGISTRY.read_text(encoding="utf-8"))
    def reject(self,fn,code):
        d=copy.deepcopy(self.data)
        fn(d)
        with self.assertRaisesRegex(verify.ReviewError,code):
            verify.validate(d)
    def test_exact(self):
        self.assertIs(verify.validate(self.data),self.data)
    def test_false_flags(self):
        for k in verify.FLAGS:
            with self.subTest(k=k):
                self.reject(lambda d:d.update({k:True}),"PROMOTION")
                self.reject(lambda d:d.update({k:0}),"PROMOTION")
    def test_no_runtime_import_approval(self):
        self.reject(lambda d:d["new_runtime_edges"].append(["RI","PERIPH"]),"RUNTIME_EDGE")
    def test_no_repin(self):
        self.reject(lambda d:d["checkouts"]["ri"].update(head="a"*40),"CHECKOUT_SCOPE")
    def test_no_missing_source(self):
        self.reject(lambda d:d["sources"].pop(),"IDS")
    def test_no_duplicate_source(self):
        self.reject(lambda d:d["sources"][1].update(id=d["sources"][0]["id"]),"IDS")
    def test_no_path_traversal(self):
        self.reject(lambda d:d["sources"][0].update(path="../foreign.py"),"BLOB_SHAPE")
    def test_no_symbol_invention(self):
        self.reject(lambda d:d["sources"][0]["symbols"].append("new_grant"),"INTERFACE_SCOPE")
    def test_no_import_invention(self):
        self.reject(lambda d:d["sources"][0]["imports"].append("imaginary"),"INTERFACE_SCOPE")
    def test_no_import_edge_promotion(self):
        self.reject(lambda d:d["observed_edges"][0].update(kind="APPROVED_RUNTIME"),"IMPORT_EDGE")
    def test_no_edge_removal(self):
        self.reject(lambda d:d["observed_edges"].pop(),"IMPORT_EDGE")
    def test_no_family_promotion(self):
        self.reject(lambda d:d["families"][0].update(classification="LEAF_EXTRACTION_CANDIDATE"),"FAMILY_SCOPE")
    def test_no_extraction(self):
        self.reject(lambda d:d["families"][2].update(extraction="APPROVED"),"EXTRACTION")
    def test_no_transport_substitution(self):
        self.reject(lambda d:d["transport_profiles"][1].update(interchangeable=True),"TRANSPORT_PROFILE")
    def test_no_leaf_approval(self):
        self.reject(lambda d:d["leaf_candidates"][0].update(status="PASS"),"LEAF_GATE")
    def test_no_gate_waiver(self):
        self.reject(lambda d:d["retained_gates"][0].update(status="PASS"),"GATE")
    def test_no_missing_gate(self):
        self.reject(lambda d:d["retained_gates"].pop(),"IDS")
    def test_actual_static_symbols_and_imports(self):
        names,imports=verify.source_facts(b"from . import leaf\nimport ssl\nclass Owner:\n def take(self): pass\n")
        self.assertIn("Owner.take",names)
        self.assertIn(".leaf",imports)
        self.assertIn("ssl",imports)
    def test_missing_symbol_refused(self):
        with self.assertRaisesRegex(verify.ReviewError,"SYMBOL_MISSING"):
            verify.check_source({"kind":"PYTHON","symbols":["missing"],"imports":[]},b"def present(): pass\n")
    def test_missing_import_refused(self):
        with self.assertRaisesRegex(verify.ReviewError,"IMPORT_MISSING"):
            verify.check_source({"kind":"PYTHON","symbols":[],"imports":["unknown"]},b"import ssl\n")
    def test_tampered_blob_refused(self):
        d=copy.deepcopy(self.data)
        d["sources"][0]["blob"]="a"*40
        with self.assertRaisesRegex(verify.ReviewError,"BLOB_MISMATCH"):
            verify.review(d,verify.ROOT/".upstream")

if __name__=="__main__":
    unittest.main(verbosity=2)
