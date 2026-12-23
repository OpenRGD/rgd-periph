"""Independent result comparison, not a Rust or Python runtime binding."""
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"labs/portable_security"))
from oracle import TraceError, io_trace, file_trace
from verify import load, validate

BASE=ROOT/"docs/portable-leaf-vectors-2026-12-01.json"
EXTRA=ROOT/"docs/cross-language-leaf-vectors-2026-12-06.json"

def need(ok,code):
    if not ok:
        raise ValueError(code)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)

def corpus():
    frozen=validate(load(BASE.read_bytes()))
    extra=load(EXTRA.read_bytes())
    need(set(extra)=={"format","maturity","trace_only","extraction_approved","operational_authority","cases"}
         and extra["format"]=="periph-cross-language-supplement-v1"
         and extra["maturity"]=="candidate" and extra["trace_only"] is True
         and extra["extraction_approved"] is False
         and extra["operational_authority"] is False,"SUPPLEMENT_SCOPE")
    rows=[(kind,row) for key,kind in (("io_vectors","IO"),("file_vectors","FILE")) for row in frozen[key]]
    need(type(extra["cases"]) is list and len(extra["cases"])==16,"SUPPLEMENT_COVERAGE")
    for i,row in enumerate(extra["cases"],1):
        need(set(row)=={"id","title","kind","request","steps","expected"} and
             row["id"]==f"XL-{i:02}" and row["kind"] in ("IO","FILE"),"SUPPLEMENT_ROW")
        rows.append((row["kind"],row))
    need(len(rows)==80 and len({r["id"] for _,r in rows})==80,"CORPUS")
    return rows

def python_rows():
    results={}
    for kind,row in corpus():
        fn=io_trace if kind=="IO" else file_trace
        try:
            result=fn(row["request"],row["steps"])
        except TraceError as exc:
            result={"error":str(exc)}
        need(canonical(result)==canonical(row["expected"]),"PY_EXPECTED:"+row["id"])
        results[row["id"]]=result
    return results

def rust_rows(path):
    results={}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        # cargo's harness may put the test name before the first row.
        if "XL_ROW " not in line:
            continue
        row=load(line.split("XL_ROW ",1)[1].encode("utf-8"))
        need(set(row)=={"id","result"} and type(row["id"]) is str,"RUST_ROW")
        need(row["id"] not in results,"RUST_DUPLICATE_ID")
        results[row["id"]]=row["result"]
    return results

def compare(left,right):
    need(set(left)==set(right),"RESULT_ID_SET")
    for key in left:
        need(canonical(left[key])==canonical(right[key]),"LANGUAGE_DIFFERENCE:"+key)
    return len(left)

class Guards(unittest.TestCase):
    def test_exact_corpus(self):
        self.assertEqual(len(python_rows()),80)
    def test_duplicate_nested_json(self):
        with self.assertRaisesRegex(TraceError,"DUPLICATE_KEY"):
            load(b'{"a":{"x":1,"x":2}}')
    def test_nonfinite_constants(self):
        for raw in (b'{"x":NaN}',b'{"x":Infinity}'):
            with self.assertRaisesRegex(TraceError,"NONFINITE"):
                load(raw)
    def test_size_cap(self):
        with self.assertRaisesRegex(TraceError,"VECTOR_SIZE"):
            load(b" "*(512*1024+1))
    def test_missing_result_rejected(self):
        with self.assertRaisesRegex(ValueError,"RESULT_ID_SET"):
            compare({"one":{"x":1}}, {})
    def test_result_type_not_coerced(self):
        with self.assertRaisesRegex(ValueError,"LANGUAGE_DIFFERENCE"):
            compare({"one":{"x":1}},{"one":{"x":True}})
    def test_result_not_just_status(self):
        with self.assertRaisesRegex(ValueError,"LANGUAGE_DIFFERENCE"):
            compare({"one":{"status":"OK","confirmed":1}},{"one":{"status":"OK","confirmed":2}})
    def test_duplicate_rust_result_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"log"
            p.write_text('XL_ROW {"id":"x","result":{}}\nXL_ROW {"id":"x","result":{}}\n')
            with self.assertRaisesRegex(ValueError,"RUST_DUPLICATE_ID"):
                rust_rows(p)

def main():
    if len(sys.argv)==2 and sys.argv[1]=="--guards":
        unittest.main(argv=[sys.argv[0]],verbosity=2)
        return
    need(len(sys.argv)==2,"RUST_LOG_REQUIRED")
    count=compare(python_rows(),rust_rows(sys.argv[1]))
    print(f"E3C3 CROSS-LANGUAGE PASS: {count} exact results (64 frozen + 16 supplemental); both leaves HOLD")
if __name__=="__main__":
    main()
