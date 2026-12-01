import copy
import unittest

from oracle import TraceError, io_trace, file_trace
import verify

class VectorTests(unittest.TestCase):
    def setUp(self):
        self.data=verify.load(verify.REGISTRY.read_bytes())
    def reject(self,fn,code):
        d=copy.deepcopy(self.data)
        fn(d)
        with self.assertRaisesRegex(TraceError,code):
            verify.validate(d)
    def test_exact_registry(self):
        self.assertIs(verify.validate(self.data),self.data)
    def test_flags(self):
        for k in verify.FLAGS:
            with self.subTest(k=k):
                self.reject(lambda d:d.update({k:True}),"PROMOTION")
                self.reject(lambda d:d.update({k:0}),"PROMOTION")
    def test_trace_only(self):
        self.reject(lambda d:d.update(trace_only=False),"PROFILE")
    def test_no_gate_waiver(self):
        self.reject(lambda d:d["retained_gates"][0].update(status="PASS"),"HOLD_GATE")
    def test_no_extraction(self):
        self.reject(lambda d:d["leaf_status"][0].update(status="PASS"),"HOLD_GATE")
    def test_no_repin(self):
        self.reject(lambda d:d["checkouts"]["core"].update(head="a"*40),"SOURCE_SCOPE")
    def test_no_blob_substitution(self):
        self.reject(lambda d:d["sources"][0].update(blob="a"*40),"SOURCE_SCOPE")
    def test_no_vector_removal(self):
        self.reject(lambda d:d["io_vectors"].pop(),"VECTOR_COVERAGE")
    def test_no_vector_id_reuse(self):
        self.reject(lambda d:d["file_vectors"][1].update(id="FILE-01"),"VECTOR_IDS")
    def test_no_late_success(self):
        self.reject(lambda d:d["io_vectors"][13]["expected"].update(status="OK"),"EXPECTED_MISMATCH")
    def test_no_partial_data_disclosure(self):
        self.reject(lambda d:d["io_vectors"][10]["expected"].update(data_hex="0102"),"EXPECTED_MISMATCH")
    def test_zero_confirmed_not_zero_delivery(self):
        self.reject(lambda d:d["io_vectors"][24]["expected"].update(stream_effect="NO_IO"),"EXPECTED_MISMATCH")
    def test_bool_receipt_not_integer(self):
        self.reject(lambda d:d["file_vectors"][0]["expected"].update(local_sync_receipt=1),"EXPECTED_MISMATCH")
    def test_no_success_on_uncertain_replace(self):
        self.reject(lambda d:d["file_vectors"][18]["expected"].update(local_sync_receipt=True),"EXPECTED_MISMATCH")
    def test_no_receipt_on_crash_after_sync(self):
        self.reject(lambda d:d["file_vectors"][25]["expected"].update(local_sync_receipt=True),"EXPECTED_MISMATCH")
    def test_no_stage_cleanup_on_collision(self):
        self.reject(lambda d:d["file_vectors"][10]["steps"].append(dict(phase="CLEANUP",event="OK",count=None)),"EXTRA_STEPS")
    def test_no_cleanup_on_ambiguous_replace(self):
        self.reject(lambda d:d["file_vectors"][18]["steps"].append(dict(phase="CLEANUP",event="OK",count=None)),"EXTRA_STEPS")
    def test_no_replace_before_file_sync(self):
        self.reject(lambda d:d["file_vectors"][0]["steps"].pop(3),"PHASE_ORDER")
    def test_no_early_receipt(self):
        self.reject(lambda d:d["file_vectors"][0]["steps"].pop(5),"PHASE_ORDER")
    def test_no_retry_after_failed_read(self):
        self.reject(lambda d:d["io_vectors"][9]["steps"].append(dict(before_ns="102",after_ns="103",event="PROGRESS",value="01020304")),"EXTRA_STEPS")
    def test_no_call_after_deadline(self):
        self.reject(lambda d:d["io_vectors"][12]["steps"][1].update(event="PROGRESS",after_ns="201",value="020304"),"UNEXPECTED_IO")
    def test_no_duplicate_json_keys(self):
        with self.assertRaisesRegex(TraceError,"DUPLICATE_KEY"):
            verify.load(b'{"x":1,"x":2}')
    def test_no_nonfinite_json(self):
        with self.assertRaisesRegex(TraceError,"NONFINITE"):
            verify.load(b'{"x":NaN}')
    def test_incomplete_trace(self):
        r=self.data["io_vectors"][0]
        with self.assertRaisesRegex(TraceError,"INCOMPLETE_TRACE"):
            io_trace(r["request"],[])
    def test_incomplete_file(self):
        r=self.data["file_vectors"][0]
        with self.assertRaisesRegex(TraceError,"INCOMPLETE_TRACE"):
            file_trace(r["request"],r["steps"][:-1])
    def test_trace_limit(self):
        r=self.data["io_vectors"][0]
        with self.assertRaisesRegex(TraceError,"TRACE_LIMIT"):
            io_trace(r["request"],r["steps"]*65)

if __name__=="__main__":
    unittest.main(verbosity=2)
