"""Engineering review guard. No authorization, runtime or network."""
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "docs/cross-owner-security-review-2026-12-01.json"
PREVIOUS = "docs/common-security-review-2026-12-01.json"
BASE = "c4bdb8a16a8e48583a3aff606ac598b9332bc075"
PREV_BLOB = "596e7aa31081e000f8b8be9d37ba3da428ecf61e"
CHECKOUTS = json.loads("{\"core\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"5b733b6dd41d7bf157c2675c6fd2defc53cd8d05\"},\"ri\":{\"repository\":\"OpenRGD/rgd-reality-ingress\",\"head\":\"fa5a48b5bad41041ccb110a55b990ea9a46d9650\"},\"cal25\":{\"repository\":\"OpenRGD/rgd-calibration\",\"head\":\"f06b15b26af4b139bdc586caa504b55dae5b2ab7\"},\"cal26\":{\"repository\":\"OpenRGD/rgd-calibration\",\"head\":\"24fc143c8d962dfbfe57233788d70c70f89962dc\"},\"evol\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"74256e7b4e675f437d79a011a5ea04fd441aec01\"},\"manager\":{\"repository\":\"OpenRGD/rgd-module-manager\",\"head\":\"acd89eb774e0223ce82df487902918bf9f06294b\"},\"console\":{\"repository\":\"OpenRGD/rgd-console\",\"head\":\"b331dd32415eeda0d107676920a6dea91170cc4f\"}}")
SOURCE_SCOPE = json.loads("{\"CORE-54\":[\"core\",\"b2deb6e20cc48d2b92957843395772069b71addb\",46714008361,\"LIMIT_CHARACTERIZATION\",[\"docs/reconciliation/authority-witness/CORE_C_2D3A1.md\",\"docs/reconciliation/authority-witness/STATUS.json\",\"tests_identity/current_state/characterization.py\"]],\"CORE-55\":[\"core\",\"5b733b6dd41d7bf157c2675c6fd2defc53cd8d05\",46715888347,\"OFFLINE_SIGNED_COMPARISON\",[\"contracts/identity/current-witness-statements/v0.1.0/README.md\",\"contracts/identity/current-witness-statements/v0.1.0/STATUS.json\",\"contracts/identity/current-witness-statements/v0.1.0/current_witness.py\",\"contracts/identity/current-witness-statements/v0.1.0/conformance.py\"]],\"RI-18\":[\"ri\",\"fa5a48b5bad41041ccb110a55b990ea9a46d9650\",46713646322,\"SYNTHETIC_OWNER_PAIRING\",[\"docs/RI-LIVE-M21B2A-PAIRING.md\",\"src/reality_ingress/live_pairing.py\",\"tests_live_pairing_external/test_owner_pairing.py\"]],\"CAL-25\":[\"cal25\",\"f06b15b26af4b139bdc586caa504b55dae5b2ab7\",46710494149,\"OFFLINE_APPROVAL_READINESS\",[\"docs/handoffs/CAL-SCHEMA-01D3B2A-TO-OWNERS.md\"]],\"CAL-26\":[\"cal26\",\"24fc143c8d962dfbfe57233788d70c70f89962dc\",46714404194,\"SYNTHETIC_DECLARATION_REVIEW\",[\"docs/handoffs/CAL-SCHEMA-01E1-TO-CORE-EVOL.md\"]],\"EVOL-53\":[\"evol\",\"74256e7b4e675f437d79a011a5ea04fd441aec01\",46711229691,\"OFFLINE_DERIVED_READ\",[\"contracts/evolution/v0.2.0/EVOL_E3_OWNER_HANDOFF.md\"]],\"MANAGER-5\":[\"manager\",\"acd89eb774e0223ce82df487902918bf9f06294b\",46249119025,\"LOCAL_READ_ONLY_SERVICE\",[\"docs/SERVICE.md\"]],\"CONSOLE-22\":[\"console\",\"b331dd32415eeda0d107676920a6dea91170cc4f\",null,\"SOURCE_REVIEW_ONLY\",[\"services/api/src/imu.rs\",\"services/api/src/routes.rs\"]]}")
DEC_SCOPE = json.loads("{\"E2-01\":[\"ACCEPT\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7320867818\",[\"CORE-54\",\"CORE-55\"],[\"CS-01\",\"CS-07\",\"CS-10\"],[\"G-01\",\"G-07\"]],\"E2-02\":[\"CHANGE\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/6#issuecomment-7321120054\",[\"CORE-55\",\"CORE-54\"],[\"CS-02\",\"CS-04\",\"CS-05\",\"CS-06\"],[\"G-01\",\"G-06\",\"G-07\"]],\"E2-03\":[\"CHANGE\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7320867818\",[\"CORE-54\",\"CORE-55\"],[\"CS-07\",\"CS-08\",\"CS-10\"],[\"G-01\",\"G-02\",\"G-08\"]],\"E2-04\":[\"ACCEPT\",\"BOUNDARY_RETURN_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7320842902\",[\"RI-18\",\"CONSOLE-22\"],[\"CS-03\",\"CS-05\",\"CS-10\"],[\"G-03\",\"G-05\"]],\"E2-05\":[\"HOLD\",\"BOUNDARY_RETURN_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7320348541\",[\"RI-18\"],[\"CS-03\",\"CS-06\",\"CS-08\",\"CS-09\"],[\"G-02\",\"G-03\",\"G-06\"]],\"E2-06\":[\"HOLD\",\"BOUNDARY_RETURN_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/5#issuecomment-7320843758\",[\"RI-18\",\"CORE-55\"],[\"CS-03\",\"CS-05\",\"CS-08\"],[\"G-02\",\"G-04\",\"G-05\",\"G-06\"]],\"E2-07\":[\"HOLD\",\"AWAITING_INDEPENDENT_RETURN\",\"https://github.com/RobotChronograf/chronograf/issues/1#issuecomment-7320349533\",[\"RI-18\",\"CORE-55\",\"EVOL-53\",\"CAL-25\"],[\"CS-05\"],[\"G-05\",\"G-09\"]],\"E2-08\":[\"CHANGE\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7320414173\",[\"CAL-25\",\"CORE-55\"],[\"CS-01\",\"CS-03\",\"CS-04\",\"CS-10\"],[\"G-01\",\"G-02\",\"G-05\",\"G-09\"]],\"E2-09\":[\"HOLD\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/rgd-periph/pull/3#issuecomment-7320958034\",[\"CAL-26\",\"CONSOLE-22\"],[\"CS-02\",\"CS-03\",\"CS-10\"],[\"G-08\",\"G-09\",\"G-10\"]],\"E2-10\":[\"ACCEPT\",\"REQUEST_RECEIVED\",\"https://github.com/OpenRGD/openrgd/blob/74256e7b4e675f437d79a011a5ea04fd441aec01/contracts/evolution/v0.2.0/EVOL_E3_OWNER_HANDOFF.md\",[\"EVOL-53\",\"CORE-54\"],[\"CS-03\",\"CS-05\",\"CS-10\"],[\"G-05\",\"G-09\"]],\"E2-11\":[\"CHANGE\",\"AWAITING_INDEPENDENT_RETURN\",\"https://github.com/OpenRGD/rgd-module-manager/pull/5#issuecomment-7318189782\",[\"MANAGER-5\",\"CONSOLE-22\",\"CAL-26\"],[\"CS-02\",\"CS-03\",\"CS-06\",\"CS-08\"],[\"G-06\",\"G-08\",\"G-10\"]],\"E2-12\":[\"HOLD\",\"REVIEW_OPEN\",\"https://github.com/OpenRGD/rgd-periph/pull/6\",[\"CORE-55\",\"RI-18\",\"MANAGER-5\",\"CAL-25\"],[\"CS-01\",\"CS-06\",\"CS-07\",\"CS-10\"],[\"G-01\",\"G-03\",\"G-04\",\"G-05\",\"G-06\",\"G-07\",\"G-08\",\"G-09\",\"G-10\"]]}")
PRIVATE = json.loads("{\"owner\":\"IMU\",\"scope\":\"PRIVATE_OWNER_REHEARSAL_METADATA_ONLY\",\"result\":\"CI_SUCCESS_OBSERVED\",\"public_basis\":\"https://github.com/OpenRGD/rgd-reality-ingress/pull/15#issuecomment-7320844612\",\"public_ci_reexecution\":false}")
FLAGS = ("normative","accepted","joint_signoff","extraction_approved","operational_authority","actuation_enabled")
GATES = {f"G-{i:02}" for i in range(1,11)}

class ReviewError(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise ReviewError(code)

def exact(row, fields):
    need(type(row) is dict and set(row) == set(fields.split()), "SHAPE")

def unique(rows, ids):
    need(type(rows) is list and all(type(r) is dict and type(r.get("id")) is str
                                    for r in rows), "ROWS")
    got = [r["id"] for r in rows]
    need(len(got) == len(set(got)) and set(got) == set(ids), "IDS")

def valid_hash(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{40}", value) is not None

def valid_path(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", value):
        return False
    p = PurePosixPath(value)
    return not p.is_absolute() and ".." not in p.parts and str(p) == value

def validate(data):
    exact(data,"format date maturity parent previous_inventory_blob normative accepted joint_signoff extraction_approved operational_authority actuation_enabled checkouts sources private_owner_review decisions retained_gates")
    need(data["format"] == "periph-cross-owner-reconciliation-v1"
         and data["date"] == "2026-12-01" and data["maturity"] == "candidate"
         and data["parent"] == BASE and data["previous_inventory_blob"] == PREV_BLOB, "PROFILE")
    need(all(data[k] is False for k in FLAGS), "PROMOTION")
    need(data["checkouts"] == CHECKOUTS, "CHECKOUT_SCOPE")
    need(data["private_owner_review"] == PRIVATE and
         data["private_owner_review"]["public_ci_reexecution"] is False, "PRIVATE_SCOPE")
    unique(data["sources"], SOURCE_SCOPE)
    for r in data["sources"]:
        exact(r,"id checkout commit ci_run level blobs")
        s = SOURCE_SCOPE[r["id"]]
        need([r[k] for k in ("checkout","commit","ci_run","level")] == s[:4]
             and valid_hash(r["commit"]) and (r["ci_run"] is None or type(r["ci_run"]) is int), "SOURCE_SCOPE")
        need(type(r["blobs"]) is dict and
             all(valid_path(k) and valid_hash(v) for k,v in r["blobs"].items()),"BLOB_SHAPE")
        need(set(r["blobs"]) == set(s[4]),"BLOB_COVERAGE")
    unique(data["decisions"], DEC_SCOPE)
    for r in data["decisions"]:
        exact(r,"id disposition owner return_status return_ref evidence invariants gates condition operational")
        need([r[k] for k in ("disposition","return_status","return_ref","evidence","invariants","gates")]
             == DEC_SCOPE[r["id"]], "DECISION_SCOPE")
        need(r["operational"] == "HOLD","OPERATIONAL_PROMOTION")
        need(all(type(r[k]) is str and r[k].strip() for k in ("owner","condition")), "DECISION_TEXT")
        need(set(r["evidence"]) <= set(SOURCE_SCOPE) and set(r["gates"]) <= GATES,"DECISION_LINK")
    unique(data["retained_gates"], GATES)
    for r in data["retained_gates"]:
        exact(r,"id status")
        need(r["status"] == "HOLD","GATE")
    return data

def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],stderr=subprocess.PIPE).decode().strip()

def review(data,upstream):
    validate(data)
    need(git(ROOT,"rev-parse","HEAD^") == BASE,"PARENT")
    need(git(ROOT,"rev-parse",BASE+":"+PREVIOUS) == PREV_BLOB
         and git(ROOT,"hash-object",PREVIOUS) == PREV_BLOB,"PREVIOUS_INVENTORY")
    old=json.loads(git(ROOT,"show",BASE+":"+PREVIOUS))
    need({r["id"] for r in old["gates"]} == GATES
         and all(r["status"] == "HOLD" for r in old["gates"]),"PREVIOUS_GATES")
    old_ids={r["id"] for r in old["invariants"]}
    for r in data["decisions"]:
        need(set(r["invariants"]) <= old_ids,"PREVIOUS_INVARIANTS")
    count=0
    for key,info in CHECKOUTS.items():
        path=upstream/key
        need(git(path,"rev-parse","HEAD") == info["head"],"CHECKOUT_HEAD")
    for r in data["sources"]:
        path=upstream/r["checkout"]
        head=CHECKOUTS[r["checkout"]]["head"]
        need(subprocess.run(["git","-C",str(path),"merge-base","--is-ancestor",r["commit"],head],
                            capture_output=True).returncode == 0,"SOURCE_ANCESTRY")
        for file,blob in r["blobs"].items():
            ref=r["commit"]+":"+file
            need(git(path,"rev-parse",ref) == blob and git(path,"cat-file","-t",ref) == "blob","BLOB_MISMATCH")
            if file.endswith("/STATUS.json"):
                s=json.loads(git(path,"show",ref))
                need(s.get("status",s.get("maturity")) == "candidate" and
                     all(s.get(k) is False for k in ("normative","accepted","runtime_implemented",
                     "identity_verified","current_authority_verified","witness_verified","grants_authority","actuation_enabled")),
                     "OWNER_PROMOTION")
            count+=1
    return count

def main():
    data=json.loads(REGISTRY.read_text(encoding="utf-8"))
    count=review(data,ROOT/".upstream")
    print(f"E2 REVIEW PASS: {len(data['sources'])} public sources, {count} blobs, "
          f"{len(data['decisions'])} PERIPH dispositions, {len(data['retained_gates'])} HOLD gates; no joint sign-off")
if __name__=="__main__":
    main()
