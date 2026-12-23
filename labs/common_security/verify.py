"""Check a dated engineering inventory; never evaluate identity or authorization."""
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "docs/common-security-review-2026-12-01.json"
BASE = "f72c037ca4dfaf9d5fe3b06ea7b9d495ac418fe6"
EXPECTED = {
    "periph": ("OpenRGD/rgd-periph", BASE),
    "core": ("OpenRGD/openrgd", "8605c834b79420a8ef20b8370d65c041d83f8d23"),
    "ri_stored": ("OpenRGD/rgd-reality-ingress", "bb8a48037bd309d739b66ca36132bb2e6b288b38"),
    "ri_live": ("OpenRGD/rgd-reality-ingress", "d1295346378d15ea4a2f8bdc71870179bbc227c7"),
    "cog": ("OpenRGD/rgd-cognition", "3e745b3c66698d55f0de0914ad6dfe314e90e4b3"),
    "cal": ("OpenRGD/rgd-calibration", "b76446de294a9951b393b2e5102733c440930025"),
}
SOURCE_IDS = set(["PERIPH-B2C","PERIPH-D1","PERIPH-D2A","PERIPH-D3A","CORE-C2B","CORE-C2C","CORE-C2D1","CORE-C2D2","RI-STORED","RI-LIVE-DESIGN","COG-WORK","CAL-REVIEW"])
SOURCE_SCOPE = {"PERIPH-B2C":["periph","a17c841a21755aa3c72fc8a4d3137937b52137c8",46695231656,"ACTUAL_PROVIDER_LAB"],"PERIPH-D1":["periph","47a27ab139922fe3dac774e8312cffa1a72a9f66",46704812361,"CROSS_OWNER_SYNTHETIC"],"PERIPH-D2A":["periph","f0ab5bb7edfb28c463879af02eeade53e5ba9baa",46706062300,"CROSS_OWNER_SYNTHETIC"],"PERIPH-D3A":["periph","f72c037ca4dfaf9d5fe3b06ea7b9d495ac418fe6",46710051599,"CROSS_OWNER_SYNTHETIC"],"CORE-C2B":["core","e9440dbfca6e6ec0f3359f19ab2e6d2b0436af57",46703324941,"ACTUAL_PROVIDER_LAB"],"CORE-C2C":["core","9cab96eb02d846c963bfe1bf102dd58d60408e21",46705154178,"OFFLINE_CRYPTO"],"CORE-C2D1":["core","470d98ebb33ec92d27db46828dda7762d9dc8740",46708451065,"OFFLINE_CRYPTO"],"CORE-C2D2":["core","8605c834b79420a8ef20b8370d65c041d83f8d23",46710094342,"OFFLINE_DURABILITY"],"RI-STORED":["ri_stored","bb8a48037bd309d739b66ca36132bb2e6b288b38",46243917097,"STORED_OWNER_LAB"],"RI-LIVE-DESIGN":["ri_live","d1295346378d15ea4a2f8bdc71870179bbc227c7",46710157614,"DESIGN_ONLY"],"COG-WORK":["cog","3e745b3c66698d55f0de0914ad6dfe314e90e4b3",46292987919,"SYNTHETIC_OWNER_LAB"],"CAL-REVIEW":["cal","b76446de294a9951b393b2e5102733c440930025",46706639525,"OFFLINE_CRYPTO"]}
# The date-specific scope is a review guard, not a normative schema.
DOMAIN_IDS = set(["IDENTITY_BINDING","DENY_DELIVERY","RESOURCE_LEASE","EVIDENCE_INTEGRITY","WORK_LIFECYCLE","ARTIFACT_TRUST","CAL_REVIEW","EVOL_CONTINUITY","QUALIFIED_TIME","PHYSICAL_EFFECT"])
FALSE_FLAGS = ("normative", "accepted", "extraction_approved",
               "operational_authority", "actuation_enabled")
CLASSES = {"COMMON_SEMANTIC", "STANDARD_PRIMITIVE", "DOMAIN_PROFILE", "EXTRACTION_CANDIDATE"}
HEX = re.compile(r"[0-9a-f]{40}\Z")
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
    need(len(got) == len(set(got)) and set(got) == ids, "IDS")

def valid_hash(value):
    return type(value) is str and HEX.fullmatch(value) is not None

def nonempty(value):
    return type(value) is str and bool(value.strip())

def valid_path(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", value):
        return False
    p = PurePosixPath(value)
    return not p.is_absolute() and ".." not in p.parts and str(p) == value

def validate(data):
    exact(data, "format date maturity normative accepted extraction_approved operational_authority actuation_enabled parent checkouts sources invariants domains gates")
    need(data["format"] == "periph-common-security-review-v1"
         and data["date"] == "2026-12-01" and data["maturity"] == "candidate"
         and data["parent"] == BASE, "PROFILE")
    need(all(data[k] is False for k in FALSE_FLAGS), "PROMOTION")
    need(data["checkouts"] == {k: {"repository": v[0], "head": v[1]}
                               for k, v in EXPECTED.items()}, "CHECKOUT_SCOPE")
    unique(data["sources"], SOURCE_IDS)
    for row in data["sources"]:
        exact(row, "id checkout commit ci_run level blobs")
        need([row[k] for k in ("checkout", "commit", "ci_run", "level")]
             == SOURCE_SCOPE[row["id"]] and type(row["ci_run"]) is int, "SOURCE_SCOPE")
        need(valid_hash(row["commit"]), "COMMIT")
        need(type(row["blobs"]) is dict and row["blobs"] and
             all(valid_path(k) and valid_hash(v) for k,v in row["blobs"].items()), "BLOB_SCOPE")
        need(set(row["blobs"]) == set(EXPECTED_PATHS[row["id"]]), "BLOB_COVERAGE")
    unique(data["invariants"], {f"CS-{i:02}" for i in range(1,11)})
    for row in data["invariants"]:
        exact(row, "id name owner classification evidence limit")
        need(row["classification"] in CLASSES and
             all(nonempty(row[k]) for k in ("name","owner","limit")), "INVARIANT")
        ev = row["evidence"]
        need(type(ev) is list and bool(ev) and all(type(x) is str and x in SOURCE_IDS for x in ev)
             and len(ev) == len(set(ev)), "EVIDENCE")
        need(row["classification"] == CLASS_BY_ID[row["id"]], "CLASSIFICATION")
    unique(data["domains"], DOMAIN_IDS)
    for row in data["domains"]:
        exact(row, "id owner meaning non_inference")
        need(all(nonempty(row[k]) for k in ("owner","meaning","non_inference")), "DOMAIN")
    unique(data["gates"], {f"G-{i:02}" for i in range(1,11)})
    for row in data["gates"]:
        exact(row, "id milestone owner required status")
        need(row["status"] == "HOLD" and all(nonempty(row[k])
             for k in ("milestone","owner","required")), "GATE")
    return data

EXPECTED_PATHS = {"PERIPH-B2C":["authorization_candidate/provider_identity.py","authorization_candidate/revocation_delivery.py","authorization_candidate/durable_revocation.py"],"PERIPH-D1":["labs/core_identity/reconcile.py"],"PERIPH-D2A":["labs/ri_release/conformance.py"],"PERIPH-D3A":["labs/cog_work/conformance.py","docs/COMMON-SECURITY-PROTOCOLS.md"],"CORE-C2B":["contracts/identity/principal-binding/v0.1.0/principal_binding.py"],"CORE-C2C":["contracts/identity/provider-trust/v0.1.0/trust_review.py","contracts/identity/provider-trust/v0.1.0/STATUS.json"],"CORE-C2D1":["contracts/identity/trust-hierarchy/v0.1.0/hierarchy_review.py","contracts/identity/trust-hierarchy/v0.1.0/STATUS.json"],"CORE-C2D2":["contracts/identity/durable-trust-state/v0.1.0/durable_trust.py","contracts/identity/durable-trust-state/v0.1.0/STATUS.json"],"RI-STORED":["src/reality_ingress/evidence_access.py","src/reality_ingress/consumer_ref.py"],"RI-LIVE-DESIGN":["docs/handoffs/RI-LIVE-01-COG-M21B1R.md"],"COG-WORK":["src/rgd_cognition/attention_session_lab.py"],"CAL-REVIEW":["docs/handoffs/CAL-SCHEMA-01D3B1-TO-CORE-PERIPH-EVOL.md"]}
CLASS_BY_ID = {"CS-01":"COMMON_SEMANTIC","CS-02":"COMMON_SEMANTIC","CS-03":"DOMAIN_PROFILE","CS-04":"STANDARD_PRIMITIVE","CS-05":"COMMON_SEMANTIC","CS-06":"EXTRACTION_CANDIDATE","CS-07":"EXTRACTION_CANDIDATE","CS-08":"DOMAIN_PROFILE","CS-09":"COMMON_SEMANTIC","CS-10":"COMMON_SEMANTIC"}

def git(path, *args):
    return subprocess.check_output(["git","-C",str(path),*args], stderr=subprocess.PIPE).decode().strip()

def review_sources(data, upstream):
    validate(data)
    paths = {k: (ROOT if k == "periph" else upstream/k) for k in EXPECTED}
    for key, path in paths.items():
        head = git(path,"rev-parse","HEAD")
        expected = EXPECTED[key][1]
        if key == "periph":
            need(git(path,"rev-parse","HEAD^") == BASE, "PARENT")
        else:
            need(head == expected, "CHECKOUT_HEAD")
    count = 0
    for row in data["sources"]:
        path = paths[row["checkout"]]
        anchor = EXPECTED[row["checkout"]][1]
        need(subprocess.run(["git","-C",str(path),"merge-base","--is-ancestor",
                             row["commit"],anchor],capture_output=True).returncode == 0,
             "SOURCE_ANCESTRY")
        for file, blob in row["blobs"].items():
            ref = row["commit"]+":"+file
            need(git(path,"rev-parse",ref) == blob and git(path,"cat-file","-t",ref) == "blob",
                 "BLOB_MISMATCH")
            # Refuse silently promoted upstream trust candidates.
            if file.endswith("/STATUS.json"):
                value = json.loads(git(path,"show",ref))
                need(value.get("maturity") == "candidate", "OWNER_MATURITY")
                need(all(value.get(k) is False for k in
                    ("normative","accepted","runtime_implemented","stable_release_allowed",
                     "identity_verified","grants_authority","actuation_enabled")), "OWNER_PROMOTION")
            count += 1
    return count

def main():
    data = json.loads(INVENTORY.read_text(encoding="utf-8"))
    count = review_sources(data, ROOT/".upstream")
    print(f"E1 SOURCE/INVENTORY PASS: {len(data['sources'])} exact sources, {count} blobs, "
          f"{len(data['invariants'])} invariants, {len(data['domains'])} domains, "
          f"{len(data['gates'])} HOLD gates; no authority or extraction")

if __name__ == "__main__":
    main()
