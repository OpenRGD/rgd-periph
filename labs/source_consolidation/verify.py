"""Exact source intake guard; not an authority or test substitute."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
BASE="a36c2d7c42b0bb3f4b2e4c78b42b999be0fac6cd"
TIP="bc898bf45f85ba5d77b0e0d9c34dff777a6f48e3"
PATHS=set(json.loads("[\"docs/PERIPH-CONS-01.md\",\"docs/periph-cons-01-source-inventory-2026-12-24.json\",\"labs/source_consolidation/verify.py\",\".github/workflows/periph-cons-01.yml\"]"))
STAGES=json.loads("[[3,\"a36c2d7c42b0bb3f4b2e4c78b42b999be0fac6cd\",\"47a27ab139922fe3dac774e8312cffa1a72a9f66\",\".github/workflows/core-identity-reconciliation.yml\",\"27c7fd5f857f092abb7e5183049391bfe6558855\",[46704812194,46704812216,46704812361,46704812142,46704812158,46704802946]],[4,\"47a27ab139922fe3dac774e8312cffa1a72a9f66\",\"f0ab5bb7edfb28c463879af02eeade53e5ba9baa\",\".github/workflows/ri-release-conformance.yml\",\"55c7f0d98efc02eb2b6f00b12abe921a2d7d76bc\",[46706062269,46706062300,46706047215]],[5,\"f0ab5bb7edfb28c463879af02eeade53e5ba9baa\",\"f72c037ca4dfaf9d5fe3b06ea7b9d495ac418fe6\",\".github/workflows/cog-work-conformance.yml\",\"f2f350767d7f0441a46d4313454348b505f77072\",[46710051542,46710051599,46710039577]],[6,\"f72c037ca4dfaf9d5fe3b06ea7b9d495ac418fe6\",\"c4bdb8a16a8e48583a3aff606ac598b9332bc075\",\".github/workflows/common-security-consolidation.yml\",\"8157381c85872e67275d5deca657e03a1e444a6d\",[46714153138,46714152889,46714137164]],[7,\"c4bdb8a16a8e48583a3aff606ac598b9332bc075\",\"fbc8b2f70b006e9a75f0742b6a64c6e49dc43e2c\",\".github/workflows/cross-owner-security-reconciliation.yml\",\"3f25a5eb19cbf9cba545c9232baacd08ab89f852\",[46761935650,46761935642,46761922750]],[8,\"fbc8b2f70b006e9a75f0742b6a64c6e49dc43e2c\",\"c6080c99a9c518b3372af966e91f17078bf49c5b\",\".github/workflows/reusable-security-interface-inventory.yml\",\"f7d3e8da48a5f06fed5645b8a25f869785545f07\",[46763383263,46763383244,46763372791]],[9,\"c6080c99a9c518b3372af966e91f17078bf49c5b\",\"f63436682dcadc9874d72a373b546570945a51ba\",\".github/workflows/portable-security-vectors.yml\",\"7aed3d58d13c79de7fe99f954f763f961fbc9325\",[46765072176,46765072135,46765063008]],[10,\"f63436682dcadc9874d72a373b546570945a51ba\",\"1dfb9aee11aaacf57a5f397896b1cf61c56b54e1\",\".github/workflows/independent-io-parity.yml\",\"e0167678ea9c1a83b3ab1db86abbd4bb45415b0e\",[46920816294,46920816091,46920798156]],[11,\"1dfb9aee11aaacf57a5f397896b1cf61c56b54e1\",\"6950697e5f1cc785800db2f5d82b4d5036e358a8\",\".github/workflows/independent-file-parity.yml\",\"f9e6f7f435f19268ff99c993d76e9c3800d8281d\",[47645704002,47645703911,47645699607]],[12,\"6950697e5f1cc785800db2f5d82b4d5036e358a8\",\"bc898bf45f85ba5d77b0e0d9c34dff777a6f48e3\",\".github/workflows/cross-language-leaf.yml\",\"949a1ea3442fa7802174af318b500dbffa59ec89\",[47647464229,47647464247,47647459579]]]")
REG=ROOT/"docs/periph-cons-01-source-inventory-2026-12-24.json"
FLAGS=("normative","accepted","extraction_approved","operational_authority","actuation_enabled","joint_signoff")
GATES=[dict(id=f"G-{i:02}",status="HOLD") for i in range(1,11)]
LEAVES=[dict(id="LEAF-IO",status="HOLD"),dict(id="LEAF-FILE",status="HOLD")]

class IntakeError(ValueError):
    pass
def need(ok,code):
    if not ok:
        raise IntakeError(code)
def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],stderr=subprocess.PIPE)
def tree(ref):
    result={}
    for line in git("ls-tree","-r","-z",ref).split(b"\0"):
        if not line:
            continue
        meta,path=line.split(b"\t",1)
        mode,kind,blob=meta.decode("ascii").split()
        need(kind=="blob" and mode in ("100644","100755"),"UNEXPECTED_TREE_TYPE")
        result[path.decode("utf-8")]=(mode,blob)
    return result
def ancestor(a,b):
    return subprocess.run(["git","-C",str(ROOT),"merge-base","--is-ancestor",a,b],
                          capture_output=True).returncode==0
def text_at(ref,path):
    return git("show",ref+":"+path).decode("utf-8")
def adaptation(original,head):
    target='          ref: ${{ github.event.pull_request.head.sha || github.sha }}'
    need(original.startswith("name: ") and original.count(target)==1,"ORIGINAL_WORKFLOW_SHAPE")
    first,rest=original.split("\n",1)
    return (first+" (historical exact-pin replay)\n"+rest).replace(
        target,"          # Frozen milestone checkout; integrated source parity is checked separately.\n          ref: "+head)
def tree_scope(before,frozen,actual,allowed):
    need(len(before)==50 and len(frozen)==156,"HISTORICAL_TREE_COUNT")
    need(set(before)<=set(frozen) and all(frozen[k]==v for k,v in before.items()),"MAIN_SOURCE_CHANGED")
    need(len(set(frozen)-set(before))==106,"HISTORICAL_DELTA")
    need(set(actual)==set(frozen)|PATHS,"UNEXPECTED_PATH")
    need(all(actual[k][0]==v[0] for k,v in frozen.items()),"MODE_CHANGE")
    need({k for k,v in frozen.items() if actual[k]!=v}==allowed,"UNEXPECTED_SOURCE_CHANGE")
def verify_registry(data):
    need(data["format"]=="periph-source-consolidation-v1" and data["maturity"]=="candidate"
         and data["base"]==BASE and data["tip"]==TIP,"PROFILE")
    need(all(data[k] is False for k in FLAGS),"PROMOTION")
    need(data["retained_gates"]==GATES and data["leaf_status"]==LEAVES,"HOLD_GATE")
    rows=[[r[k] for k in ("pr","base","head","workflow","workflow_blob","historical_runs")] for r in data["stages"]]
    need(rows==STAGES and sum(len(r[-1]) for r in rows)==33,"STAGE_PINS")
    need(data["historical_runs_observed_success"]==33 and data["historical_commits"]==30
         and data["base_blob_count"]==50 and data["tip_blob_count"]==156,"COUNTS")
    need(data["divergences"]==dict(io=dict(PASS=44,FAIL=20,UNSUPPORTED=32,UNOBSERVABLE=4),
         file=dict(PASS=44,FAIL=28,UNSUPPORTED=40,UNOBSERVABLE=8)),"CHARACTERIZATION")
def main():
    data=json.loads(REG.read_text(encoding="utf-8"))
    verify_registry(data)
    need(ancestor(TIP,"HEAD"),"TIP_NOT_ANCESTOR")
    need(int(git("rev-list","--count",BASE+".."+TIP))==30,"HISTORICAL_COMMITS")
    allowed={r[3] for r in STAGES}
    before,frozen,actual=tree(BASE),tree(TIP),tree("HEAD")
    tree_scope(before,frozen,actual,allowed)
    for _,parent,head,path,blob,_ in STAGES:
        need(ancestor(parent,head) and ancestor(head,TIP),"STAGE_ANCESTRY")
        need(frozen[path][1]==blob and tree(head)[path][1]==blob,"HISTORICAL_WORKFLOW_BLOB")
        need(text_at("HEAD",path)==adaptation(text_at(TIP,path),head),"WORKFLOW_LOGIC_CHANGE")
    for p in ("docs/portable-leaf-vectors-2026-12-01.json","docs/io-parity-baseline-2026-12-02.json","docs/file-parity-baseline-2026-12-06.json"):
        d=json.loads(text_at("HEAD",p))
        need(d["retained_gates"]==GATES and d["leaf_status"]==LEAVES and
             all(d[k] is False for k in FLAGS),"HISTORICAL_HOLD_GATE")
    # New review paths and current tracked worktree must match the candidate.
    need(not git("diff","--name-only","HEAD").strip(),"DIRTY_WORKTREE")
    print("PERIPH CONS-01 PASS: 30 historical commits; 50 base / 156 frozen / 160 integrated blobs; 146 frozen blobs identical; 10 historical replay adaptations; 33 historical success receipts; 2 HOLD leaves and 10 HOLD gates")

class NegativeGuards(unittest.TestCase):
    def data(self):
        return json.loads(REG.read_text(encoding="utf-8"))
    def test_exact_registry(self):
        verify_registry(self.data())
    def test_promotion(self):
        d=self.data();d["operational_authority"]=True
        with self.assertRaisesRegex(IntakeError,"PROMOTION"):
            verify_registry(d)
    def test_gate_waiver(self):
        d=self.data();d["retained_gates"][0]["status"]="PASS"
        with self.assertRaisesRegex(IntakeError,"HOLD_GATE"):
            verify_registry(d)
    def test_repin(self):
        d=self.data();d["stages"][0]["head"]="a"*40
        with self.assertRaisesRegex(IntakeError,"STAGE_PINS"):
            verify_registry(d)
    def test_no_hidden_source_change(self):
        b,t,a=tree(BASE),tree(TIP),tree("HEAD")
        p=next(iter(b));a[p]=(a[p][0],"a"*40)
        with self.assertRaisesRegex(IntakeError,"UNEXPECTED_SOURCE_CHANGE"):
            tree_scope(b,t,a,{r[3] for r in STAGES})
    def test_no_extra_path(self):
        b,t,a=tree(BASE),tree(TIP),tree("HEAD")
        a["unreviewed"]=("100644","a"*40)
        with self.assertRaisesRegex(IntakeError,"UNEXPECTED_PATH"):
            tree_scope(b,t,a,{r[3] for r in STAGES})
if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="--tests":
        unittest.main(argv=[sys.argv[0]],verbosity=2)
    else:
        main()
