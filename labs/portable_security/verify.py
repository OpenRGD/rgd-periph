"""Validate pinned design vectors and expected observations; no owner code execution."""
import hashlib
import json
from pathlib import Path
import subprocess

from oracle import TraceError, need, exact, io_trace, file_trace

ROOT=Path(__file__).resolve().parents[2]
REGISTRY=ROOT/"docs/portable-leaf-vectors-2026-12-01.json"
PREVIOUS="docs/reusable-security-interfaces-2026-12-01.json"
BASE="c6080c99a9c518b3372af966e91f17078bf49c5b"
PREV_BLOB="1644a9d076696ff166c6df9103444b7474353170"
CHECKOUTS=json.loads("{\"periph\":{\"repository\":\"OpenRGD/rgd-periph\",\"head\":\"c6080c99a9c518b3372af966e91f17078bf49c5b\"},\"core\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"03dddbae66e85a1b9745a0b23e564dbb7b1c4b4a\"},\"manager\":{\"repository\":\"OpenRGD/rgd-module-manager\",\"head\":\"acd89eb774e0223ce82df487902918bf9f06294b\"}}")
SOURCES=json.loads("[{\"id\":\"PERIPH-REVIEW\",\"checkout\":\"periph\",\"path\":\"authorization_candidate/transport.py\",\"blob\":\"c2d3de30b253bdf2387bdbb0a07555720f27a555\"},{\"id\":\"PERIPH-DENY\",\"checkout\":\"periph\",\"path\":\"authorization_candidate/revocation_delivery.py\",\"blob\":\"6ed17fa491674b35f562cb0d7a0108f2c9643f4b\"},{\"id\":\"PERIPH-STORE\",\"checkout\":\"periph\",\"path\":\"authorization_candidate/durable_revocation.py\",\"blob\":\"71cebe377e4f959dae1b7d0edf032b3c9cbe9669\"},{\"id\":\"PERIPH-HOST\",\"checkout\":\"periph\",\"path\":\"services/peripheral-manager/host_broker.py\",\"blob\":\"1f50197c5b9855e587430c21f1120d521fc2927c\"},{\"id\":\"CORE-STORE\",\"checkout\":\"core\",\"path\":\"contracts/identity/durable-trust-state/v0.1.0/durable_trust.py\",\"blob\":\"e752aca84199cf2f9dfeb2f6ca39269d3246cc6e\"},{\"id\":\"CORE-REGISTRATION\",\"checkout\":\"core\",\"path\":\"contracts/identity/durable-witness-registration/v0.1.0/durable_registration.py\",\"blob\":\"f6c0f2320cae9d6a449a5e02b9a46b8043b2bfc7\"},{\"id\":\"CORE-REG-STATUS\",\"checkout\":\"core\",\"path\":\"contracts/identity/durable-witness-registration/v0.1.0/STATUS.json\",\"blob\":\"5c91b4b5a8369903dccd64e92e2f2fb2a4472141\"},{\"id\":\"MANAGER-TRANSPORT\",\"checkout\":\"manager\",\"path\":\"src/rgd_module_manager/transport.py\",\"blob\":\"015627147568d5be4283cb70302366c8971cade6\"}]")
FLAGS=("normative","accepted","joint_signoff","extraction_approved","operational_authority","actuation_enabled")
GATES=[dict(id=f"G-{i:02}",status="HOLD") for i in range(1,11)]
LEAVES=[dict(id="LEAF-IO",status="HOLD"),dict(id="LEAF-FILE",status="HOLD")]

def unique_object(items):
    result={}
    for key,value in items:
        need(key not in result,"DUPLICATE_KEY")
        result[key]=value
    return result

def bad_constant(_):
    raise TraceError("NONFINITE")

def load(raw):
    need(type(raw) is bytes and 0<len(raw)<=512*1024,"VECTOR_SIZE")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique_object,parse_constant=bad_constant)

def validate(data):
    exact(data,"format date maturity parent previous_inventory_blob normative accepted joint_signoff extraction_approved operational_authority actuation_enabled trace_only checkouts sources retained_gates leaf_status io_vectors file_vectors")
    need(data["format"]=="periph-portable-leaf-vectors-v1" and data["date"]=="2026-12-01"
         and data["maturity"]=="candidate" and data["parent"]==BASE
         and data["previous_inventory_blob"]==PREV_BLOB and data["trace_only"] is True,"PROFILE")
    need(all(data[k] is False for k in FLAGS),"PROMOTION")
    need(data["checkouts"]==CHECKOUTS and data["sources"]==SOURCES,"SOURCE_SCOPE")
    need(data["retained_gates"]==GATES and data["leaf_status"]==LEAVES,"HOLD_GATE")
    for group,prefix,count,fn in (("io_vectors","IO",34,io_trace),("file_vectors","FILE",30,file_trace)):
        rows=data[group]
        need(type(rows) is list and len(rows)==count,"VECTOR_COVERAGE")
        ids=[]
        for r in rows:
            exact(r,"id title request steps expected")
            need(type(r["title"]) is str and bool(r["title"].strip()),"TITLE")
            ids.append(r["id"])
            actual=fn(r["request"],r["steps"])
            # Python bool == 1: compare JSON type as well as value.
            need(json.dumps(actual,sort_keys=True)==json.dumps(r["expected"],sort_keys=True),
                 "EXPECTED_MISMATCH:"+r["id"])
        need(ids==[f"{prefix}-{i:02}" for i in range(1,count+1)],"VECTOR_IDS")
    return data

def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],stderr=subprocess.PIPE)

def review_sources(data,upstream):
    validate(data)
    need(git(ROOT,"rev-parse","HEAD^").decode().strip()==BASE,"PARENT")
    need(git(ROOT,"rev-parse",BASE+":"+PREVIOUS).decode().strip()==PREV_BLOB
         and git(ROOT,"hash-object",PREVIOUS).decode().strip()==PREV_BLOB,"PREVIOUS_INVENTORY")
    old=json.loads(git(ROOT,"show",BASE+":"+PREVIOUS))
    need(old["retained_gates"]==GATES and
         [{k:r[k] for k in ("id","status")} for r in old["leaf_candidates"]]==LEAVES,
         "PREVIOUS_GATES")
    paths={}
    for key,info in CHECKOUTS.items():
        path=ROOT if key=="periph" else upstream/key
        paths[key]=path
        if key!="periph":
            need(git(path,"rev-parse","HEAD").decode().strip()==info["head"],"CHECKOUT_HEAD")
    for r in SOURCES:
        path=paths[r["checkout"]]
        ref=CHECKOUTS[r["checkout"]]["head"]+":"+r["path"]
        need(git(path,"rev-parse",ref).decode().strip()==r["blob"]
             and git(path,"cat-file","-t",ref).strip()==b"blob","BLOB_MISMATCH")
        if r["id"]=="CORE-REG-STATUS":
            s=json.loads(git(path,"show",ref))
            need(s["maturity"]=="candidate" and all(s.get(k) is False for k in
                ("normative","accepted","runtime_implemented","current_authority_verified",
                 "requester_verified","witness_durable_verified","disclosure_authorized",
                 "grants_authority","actuation_enabled")),"OWNER_PROMOTION")
    return len(SOURCES)

def main():
    data=load(REGISTRY.read_bytes())
    count=review_sources(data,ROOT/".upstream")
    print(f"E3B TRACE DESIGN PASS: {len(data['io_vectors'])} IO + {len(data['file_vectors'])} FILE vectors, "
          f"{count} exact source blobs, 2 HOLD leaves, 10 HOLD gates; no real I/O or extraction")
if __name__=="__main__":
    main()
