"""Exact owner sources, predecessor vectors and HOLD gates."""
import json
import os
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[2]
BASE="1dfb9aee11aaacf57a5f397896b1cf61c56b54e1"
PINS=json.loads("{\"periph\":\"1dfb9aee11aaacf57a5f397896b1cf61c56b54e1\",\"core\":\"1128bbf6b3b6c0b6a3959ee70b2b7a1af96f0289\",\"periph_historical\":\"a17c841a21755aa3c72fc8a4d3137937b52137c8\",\"core_b\":\"55a034ceb1cdaab8bed6848fcdde85c9436bc9e0\",\"vector_blob\":\"59b16ab8910621b584e9198fffa39b710401faf4\",\"sources\":[[\"periph\",\"authorization_candidate/durable_revocation.py\",\"71cebe377e4f959dae1b7d0edf032b3c9cbe9669\"],[\"periph\",\"authorization_candidate/revocation_delivery.py\",\"6ed17fa491674b35f562cb0d7a0108f2c9643f4b\"],[\"periph\",\"authorization_candidate/durable_audit.py\",\"91b959b9709b59b58d6d0b3bf88c6c6a65d7aada\"],[\"periph\",\"authorization_candidate/tests/test_durable_revocation.py\",\"42061932b7cef02fbf856720a91b690bfe301129\"],[\"periph\",\"authorization_candidate/tests/test_revocation_delivery.py\",\"d6787c4b3f9308e407d47141f7f6b551a2e599da\"],[\"periph\",\"authorization_candidate/provider_identity.py\",\"14246e84dd40e1fc6e32f6cdfe1ece29e0bd3127\"],[\"periph_historical\",\"authorization_candidate/provider_identity.py\",\"14246e84dd40e1fc6e32f6cdfe1ece29e0bd3127\"],[\"core\",\"contracts/identity/durable-trust-state/v0.1.0/durable_trust.py\",\"e752aca84199cf2f9dfeb2f6ca39269d3246cc6e\"],[\"core\",\"contracts/identity/durable-trust-state/v0.1.0/conformance.py\",\"9b8082961c8ffa1ca19fa71306780fcbcc21a462\"],[\"core\",\"contracts/identity/durable-trust-state/v0.1.0/STATUS.json\",\"13f8147c1448bbcb9905225c536e1b2317952ece\"],[\"core\",\"contracts/identity/durable-witness-registration/v0.1.0/durable_registration.py\",\"f6c0f2320cae9d6a449a5e02b9a46b8043b2bfc7\"],[\"core\",\"contracts/identity/durable-witness-registration/v0.1.0/conformance.py\",\"f67f04a30ebd22dcd9e375c2948bfe34fe990e0c\"],[\"core\",\"contracts/identity/durable-witness-registration/v0.1.0/STATUS.json\",\"5c91b4b5a8369903dccd64e92e2f2fb2a4472141\"],[\"core\",\"contracts/identity/witness-checkpoint-ledger/v0.1.0/checkpoint_ledger.py\",\"7f5af09aa3284540bd4d1135e340adc87efd4111\"],[\"core\",\"contracts/identity/witness-checkpoint-ledger/v0.1.0/conformance.py\",\"49611bf42f8d0e7add9159312d1f07bfee82c2b7\"],[\"core\",\"contracts/identity/witness-checkpoint-ledger/v0.1.0/STATUS.json\",\"a9b8bfaea75757476d5f0e00e168b38075cc72af\"]]}")
FLAGS=("normative","accepted","joint_signoff","extraction_approved","operational_authority","actuation_enabled")
GATES=[dict(id=f"G-{i:02}",status="HOLD") for i in range(1,11)]
LEAVES=[dict(id="LEAF-IO",status="HOLD"),dict(id="LEAF-FILE",status="HOLD")]
def need(ok,code):
    if not ok:raise SystemExit(code)
def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],stderr=subprocess.PIPE).decode().strip()
def main():
    paths={"periph":ROOT,"core":Path(os.environ["CORE_CHECKOUT"]),
           "periph_historical":Path(os.environ["HISTORICAL_PERIPH_CHECKOUT"]),
           "core_b":Path(os.environ["CORE_B_CHECKOUT"])}
    need(git(ROOT,"rev-parse","HEAD^")==BASE,"PARENT")
    for key in ("core","periph_historical","core_b"):
        need(git(paths[key],"rev-parse","HEAD")==PINS[key],"UPSTREAM_HEAD")
    file="docs/portable-leaf-vectors-2026-12-01.json"
    need(git(ROOT,"hash-object",file)==PINS["vector_blob"] and
         git(ROOT,"rev-parse",BASE+":"+file)==PINS["vector_blob"],"VECTORS_CHANGED")
    old=json.loads((ROOT/file).read_text())
    b=json.loads((ROOT/"docs/file-parity-baseline-2026-12-06.json").read_text())
    need(b["parent"]==BASE and b["pins"]==PINS and b["maturity"]=="candidate","PROFILE")
    need(all(b[k] is False for k in FLAGS),"PROMOTION")
    need(old["retained_gates"]==b["retained_gates"]==GATES and old["leaf_status"]==b["leaf_status"]==LEAVES,"HOLD_GATE")
    need(len(old["io_vectors"])==34 and len(old["file_vectors"])==30,"COVERAGE")
    for owner,path,blob in PINS["sources"]:
        need(git(paths[owner],"rev-parse",PINS[owner]+":"+path)==blob and
             git(paths[owner],"hash-object",path)==blob,"OWNER_SOURCE_CHANGED")
        if path.endswith("/STATUS.json"):
            s=json.loads((paths[owner]/path).read_text())
            need(s["maturity"]=="candidate" and all(s.get(k) is False for k in
                ("normative","accepted","runtime_implemented","current_authority_verified",
                 "identity_verified","grants_authority","actuation_enabled")),"OWNER_PROMOTION")
    print("E3C2 PIN PASS: 16 exact source/status blobs, frozen 64 vectors, 2 HOLD leaves, 10 HOLD gates")
if __name__=="__main__":
    main()
