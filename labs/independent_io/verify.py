"""Exact source scope and historical gates; no operational trust inference."""
import json
from pathlib import Path
import os
import subprocess

ROOT=Path(__file__).resolve().parents[2]
BASE="f63436682dcadc9874d72a373b546570945a51ba"
PINS=json.loads("{\"periph\":\"f63436682dcadc9874d72a373b546570945a51ba\",\"manager\":\"acd89eb774e0223ce82df487902918bf9f06294b\",\"core\":\"9c313230fd16ab660f5d191d2379494cd1f706fc\",\"vector_blob\":\"59b16ab8910621b584e9198fffa39b710401faf4\",\"sources\":[[\"periph\",\"authorization_candidate/transport.py\",\"c2d3de30b253bdf2387bdbb0a07555720f27a555\"],[\"periph\",\"authorization_candidate/revocation_delivery.py\",\"6ed17fa491674b35f562cb0d7a0108f2c9643f4b\"],[\"periph\",\"services/peripheral-manager/host_broker.py\",\"1f50197c5b9855e587430c21f1120d521fc2927c\"],[\"periph\",\"authorization_candidate/tests/test_revocation_delivery.py\",\"d6787c4b3f9308e407d47141f7f6b551a2e599da\"],[\"manager\",\"src/rgd_module_manager/transport.py\",\"015627147568d5be4283cb70302366c8971cade6\"],[\"manager\",\"UPSTREAM_PINS.json\",\"cb40f85f39ece553fdb1bc3a8c7b9bc0d690a9a5\"],[\"core\",\"contracts/manager-service/v0.1.0/service_contract.py\",\"e0e68fe7e6d5862e2f850cd921e077821518c2fc\"],[\"core\",\"contracts/module-publication/v0.1.0/proposal.py\",\"74e9484e922c5bdbac92ff59a56d1c67b5966fea\"],[\"core\",\"contracts/module-planning/v0.1.0/planning_contract.py\",\"fe0b14901cf18cf0a4b0926cfe1320c99141ea78\"],[\"core\",\"contracts/release-admission/v0.1.0/catalog_contract.py\",\"2c2e7857f26bc0f77797dabf0434afa1664367cd\"],[\"core\",\"contracts/release-ledger/v0.1.0/ledger_contract.py\",\"d62fea74b38845d5417b01dc5d4c8fbf655414ab\"]]}")
FLAGS=("normative","accepted","joint_signoff","extraction_approved","operational_authority","actuation_enabled")
GATES=[dict(id=f"G-{i:02}",status="HOLD") for i in range(1,11)]
LEAVES=[dict(id="LEAF-IO",status="HOLD"),dict(id="LEAF-FILE",status="HOLD")]
def need(ok,code):
    if not ok:
        raise SystemExit(code)
def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],stderr=subprocess.PIPE).decode().strip()
def main():
    paths={"periph":ROOT,"manager":Path(os.environ["MANAGER_CHECKOUT"]),
           "core":Path(os.environ["CORE_CHECKOUT"])}
    need(git(ROOT,"rev-parse","HEAD^")==BASE,"PARENT")
    for k in ("manager","core"):
        need(git(paths[k],"rev-parse","HEAD")==PINS[k],"UPSTREAM_HEAD")
    v="docs/portable-leaf-vectors-2026-12-01.json"
    need(git(ROOT,"hash-object",v)==PINS["vector_blob"] and
         git(ROOT,"rev-parse",BASE+":"+v)==PINS["vector_blob"],"VECTORS_CHANGED")
    old=json.loads((ROOT/v).read_text())
    b=json.loads((ROOT/"docs/io-parity-baseline-2026-12-02.json").read_text())
    need(b["parent"]==BASE and b["trace_vector_blob"]==PINS["vector_blob"]
         and b["pins"]==PINS and b["maturity"]=="candidate","PROFILE")
    need(all(b[k] is False for k in FLAGS),"PROMOTION")
    need(old["retained_gates"]==b["retained_gates"]==GATES and
         old["leaf_status"]==b["leaf_status"]==LEAVES,"HOLD_GATE")
    need(len(old["io_vectors"])==34 and len(old["file_vectors"])==30,"COVERAGE")
    for owner,file,blob in PINS["sources"]:
        need(git(paths[owner],"rev-parse",PINS[owner]+":"+file)==blob and
             git(paths[owner],"hash-object",file)==blob,"OWNER_SOURCE_CHANGED")
    manager_pins=json.loads((paths["manager"]/"UPSTREAM_PINS.json").read_text())
    need(manager_pins["sources"]["core"]["commit"]==PINS["core"],"MANAGER_CORE_PIN")
    print("E3C1 PIN PASS: 11 owner source blobs, frozen E3B vectors, 2 HOLD leaves, 10 HOLD gates")
if __name__=="__main__":
    main()
