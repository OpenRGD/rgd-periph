"""Static selected-interface review, not an authorization or dependency resolver."""
import ast
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT=Path(__file__).resolve().parents[2]
REGISTRY=ROOT/"docs/reusable-security-interfaces-2026-12-01.json"
PREVIOUS="docs/cross-owner-security-review-2026-12-01.json"
BASE="fbc8b2f70b006e9a75f0742b6a64c6e49dc43e2c"
PREV_BLOB="75313b264fbdf66ede3c7539215aad933eb31be2"
CHECKOUTS=json.loads("{\"periph\":{\"repository\":\"OpenRGD/rgd-periph\",\"head\":\"fbc8b2f70b006e9a75f0742b6a64c6e49dc43e2c\"},\"core\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"93dadad3d2afae86655cadee02821748608a7737\"},\"ri\":{\"repository\":\"OpenRGD/rgd-reality-ingress\",\"head\":\"3430f4c8267fb0879c4f69692479325d869b3741\"},\"cog\":{\"repository\":\"OpenRGD/rgd-cognition\",\"head\":\"3e745b3c66698d55f0de0914ad6dfe314e90e4b3\"},\"manager\":{\"repository\":\"OpenRGD/rgd-module-manager\",\"head\":\"acd89eb774e0223ce82df487902918bf9f06294b\"},\"ext\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"9c313230fd16ab660f5d191d2379494cd1f706fc\"},\"cal\":{\"repository\":\"OpenRGD/rgd-calibration\",\"head\":\"f06b15b26af4b139bdc586caa504b55dae5b2ab7\"},\"evol\":{\"repository\":\"OpenRGD/openrgd\",\"head\":\"74256e7b4e675f437d79a011a5ea04fd441aec01\"},\"chronograf\":{\"repository\":\"RobotChronograf/chronograf\",\"head\":\"80dc9cc3dd0cf16a94a0c6b08ce4c8c5a37ae6b5\"},\"console\":{\"repository\":\"OpenRGD/rgd-console\",\"head\":\"b331dd32415eeda0d107676920a6dea91170cc4f\"}}")
SOURCE_SCOPE=json.loads("{\"P-TRANSPORT\":[\"periph\",\"authorization_candidate/transport.py\",\"PYTHON\",\"SOURCE_LAB\",[\"remaining\",\"read_frame\",\"send_frame\",\"server_context\",\"client_context\",\"handshake\",\"peer_pin\",\"IdentityResolver.resolve\"],[\"ssl\",\"time\",\".evaluate\",\"jsonschema\"]],\"P-FENCE\":[\"periph\",\"authorization_candidate/atomic_boundary.py\",\"PYTHON\",\"SOURCE_LAB\",[\"LocalFence.guard\",\"LocalFence.revoke\",\"LocalFence.allowed\",\"FencedStatusProfile.serve_connected\",\"LiveResolver.refresh\"],[\".transport\",\".restricted_broker\",\".durable_audit\",\".evaluate\"]],\"P-AUDIT\":[\"periph\",\"authorization_candidate/durable_audit.py\",\"PYTHON\",\"SOURCE_LAB\",[\"canonical\",\"digest\",\"DurableAuditLedger.initialize\",\"DurableAuditLedger.append\",\"DurableAuditLedger.inspect\"],[\"sqlite3\",\"fcntl\",\".audit_contract\",\".transport\"]],\"P-DELIVERY\":[\"periph\",\"authorization_candidate/revocation_delivery.py\",\"PYTHON\",\"SOURCE_LAB\",[\"_read_exact\",\"receive\",\"send\",\"checked\",\"FeedStore.append_denial\",\"FeedStore.offer\",\"FeedStore.acknowledge\",\"DeliveryReader.reconcile\"],[\".durable_revocation\",\".transport\",\".durable_audit\",\"struct\",\"jsonschema\"]],\"P-STORE\":[\"periph\",\"authorization_candidate/durable_revocation.py\",\"PYTHON\",\"SOURCE_LAB\",[\"atomic\",\"CheckpointReader.current\",\"RevocationStore.snapshot\",\"RevocationStore.commit\",\"DurableFence.reconcile\",\"DurableFence.allowed\"],[\".atomic_boundary\",\".transport\",\".durable_audit\",\"fcntl\"]],\"P-EXTERNAL\":[\"periph\",\"authorization_candidate/external_authority.py\",\"PYTHON\",\"SOURCE_LAB\",[\"certificate_thumbprint\",\"AuthorityHTTP.post\",\"ExternalAuthority.current\",\"ExternalAuthority.resolve\",\"ExternalAuthority.refresh\"],[\"http.client\",\".transport\",\".durable_revocation\",\".durable_audit\",\".evaluate\"]],\"P-IDENTITY\":[\"periph\",\"authorization_candidate/provider_identity.py\",\"PYTHON\",\"SOURCE_LAB\",[\"ExpectedIdentity\",\"AuthenticatedIdentity\",\"project_current\"],[\"hmac\",\".external_authority\",\".evaluate\"]],\"P-BROKER\":[\"periph\",\"services/peripheral-manager/host_broker.py\",\"PYTHON\",\"EXISTING_OWNER_CODE\",[\"strict_json\",\"remaining\",\"read_frame\",\"send_frame\",\"peer_allowed\",\"Broker.process\",\"serve\"],[\"socket\",\"struct\",\"subprocess\",\"os\"]],\"C-HIERARCHY\":[\"core\",\"contracts/identity/trust-hierarchy/v0.1.0/hierarchy_review.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"distinct_keys\",\"signed_record\",\"review\"],[\"securesystemslib.dsse\",\"securesystemslib.signer\",\"trust_review\",\"jsonschema\"]],\"C-STORE\":[\"core\",\"contracts/identity/durable-trust-state/v0.1.0/durable_trust.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"_atomic\",\"_lane\",\"_checkpoint\",\"DurableTrustStore.initialize\",\"DurableTrustStore.open\",\"DurableTrustStore.reconcile\"],[\"fcntl\",\"os\",\"hierarchy_review\",\"jsonschema\"]],\"C-CURRENT\":[\"core\",\"contracts/identity/current-witness-statements/v0.1.0/current_witness.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"signed_statement\",\"ReviewExchange.requests\",\"ReviewExchange.cancel\",\"ReviewExchange.review\"],[\"durable_trust\",\"secrets\",\"threading\",\"securesystemslib.dsse\"]],\"C-REGISTRATION\":[\"core\",\"contracts/identity/witness-registration/v0.1.0/witness_registration.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"signed\",\"RegistrationBook.register\",\"RegistrationBook.review_query\"],[\"current_witness\",\"threading\",\"securesystemslib.dsse\",\"jsonschema\"]],\"R-PAIR\":[\"ri\",\"src/reality_ingress/live_pairing.py\",\"PYTHON\",\"SYNTHETIC_OWNER_LAB\",[\"PairScope\",\"SourceOffer\",\"ReceiverAcceptance\",\"review_pair\",\"OrderedPairReview.review\"],[]],\"R-DELIVERY\":[\"ri\",\"src/reality_ingress/live_delivery.py\",\"PYTHON\",\"SYNTHETIC_OWNER_LAB\",[\"BoundedDeliveryLab.offer\",\"BoundedDeliveryLab.advance\",\"BoundedDeliveryLab.close\",\"ConsumerEndpoint.take\",\"TakeResult\"],[\".live_pairing\",\"collections\",\"threading\"]],\"R-ACCESS\":[\"ri\",\"src/reality_ingress/evidence_access.py\",\"PYTHON\",\"STORED_OWNER_LAB\",[\"LocalEvidenceReader.register_evidence\",\"LocalEvidenceReader.grant\",\"LocalEvidenceReader.read\",\"LocalEvidenceReader.revoke\",\"LocalEvidenceReader.withhold\"],[\".bounded_intake\",\".session_binding\",\".consumer_ref\",\"threading\"]],\"G-SESSION\":[\"cog\",\"src/rgd_cognition/attention_session_lab.py\",\"PYTHON\",\"SYNTHETIC_OWNER_LAB\",[\"FixtureLease\",\"AttentionSessionLab.heartbeat\",\"AttentionSessionLab.consume_fixture\",\"AttentionSessionLab.start_work\",\"AttentionSessionLab.finish_fixture\",\"AttentionSessionLab.close\"],[\".core_b_adapter\",\".core_b_c1\",\".rgd_context\",\"threading\"]],\"G-WORK\":[\"cog\",\"src/rgd_cognition/core_b_adapter.py\",\"PYTHON\",\"EXISTING_OWNER_CODE\",[\"KernelSession.submit\",\"KernelSession.ticket\",\"KernelSession.finish\",\"KernelSession.close\",\"KernelSession.inspect\"],[\"jsonschema\",\"referencing\",\"threading\"]],\"M-TRANSPORT\":[\"manager\",\"src/rgd_module_manager/transport.py\",\"PYTHON\",\"READ_ONLY_OWNER_LAB\",[\"peer_uid\",\"deadline\",\"remaining\",\"exact\",\"receive\",\"send\",\"call\",\"UnixServer.serve_one\"],[\"socket\",\"struct\",\"service_contract\",\"os\"]],\"M-SERVICE\":[\"manager\",\"src/rgd_module_manager/service.py\",\"PYTHON\",\"READ_ONLY_OWNER_LAB\",[\"ManagerService.handle\",\"ManagerService._dispatch\"],[\"service_contract\",\".installation\",\".jobs\",\".lifecycle\"]],\"EXT-ABI\":[\"ext\",\"contracts/manager-service/v0.1.0/service_contract.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"decode\",\"request\",\"response\",\"validate_response\"],[\"proposal\",\"planning_contract\",\"jsonschema\"]],\"CAL-APPROVAL\":[\"cal\",\"tools/approval/acceptance.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"AcceptanceExpectation\",\"AcceptanceReviewer.review\"],[\"review\",\"importlib\",\"subprocess\"]],\"EVOL-QUERY\":[\"evol\",\"contracts/evolution/v0.2.0/bitemporal_queries.py\",\"PYTHON\",\"OFFLINE_CANDIDATE\",[\"cutoff_claim\",\"hold_scope\",\"BitemporalKnowledgeQueries.query\"],[\"evidence_review\",\"foundation_resolver\",\"identity_continuity\",\"timeline_projection\"]],\"CHR-SYNC\":[\"chronograf\",\"src/robotchronograf/sync.py\",\"PYTHON\",\"SOURCE_REVIEW_ONLY\",[\"sha256_file\",\"sync_chronograf\"],[\"hashlib\",\"datetime\",\".utils\"]],\"P-WHEEL\":[\"periph\",\"packaging/pyproject.toml\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"requires-python = \\\">=3.12,<3.13\\\"\",\"\\\"jsonschema==4.23.0\\\"\",\"packages = [\\\"rgd_periph_host\\\"]\"],[]],\"P-LOCK\":[\"periph\",\"requirements-host.lock.txt\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"jsonschema==4.23.0\",\"--hash=sha256:\"],[]],\"P-CP310\":[\"periph\",\"requirements-host.py310-linux-x86_64.lock.txt\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"Lab source tests only\",\"rpds-py==0.30.0\"],[]],\"G-PACKAGE\":[\"cog\",\"pyproject.toml\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"requires-python = \\\">=3.10\\\"\",\"\\\"jsonschema==4.26.0\\\"\"],[]],\"G-LOCK\":[\"cog\",\"requirements-ci.txt\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"jsonschema==4.26.0\",\"not a hash-locked\"],[]],\"R-PACKAGE\":[\"ri\",\"pyproject.toml\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"requires-python = \\\">=3.10\\\"\",\"dependencies = []\"],[]],\"M-PACKAGE\":[\"manager\",\"pyproject.toml\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"\\\"tuf==7.0.1\\\"\",\"\\\"securesystemslib[crypto]==1.6.0\\\"\",\"dependencies = []\"],[]],\"C-REG-STATUS\":[\"core\",\"contracts/identity/witness-registration/v0.1.0/STATUS.json\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"\\\"runtime_implemented\\\": false\",\"\\\"disclosure_authorized\\\": false\",\"\\\"grants_authority\\\": false\"],[]],\"CONSOLE-IMU\":[\"console\",\"services/api/src/imu.rs\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"pub struct ImuUpload\",\"pub struct ImuObservation\"],[]],\"CONSOLE-ROUTE\":[\"console\",\"services/api/src/routes.rs\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[\"async fn imu_ingest\",\"let observation = imu::observe(input);\",\"drop(latest);\"],[]],\"CHR-KERNEL\":[\"chronograf\",\"spec/chronograf/layers/time_kernel.rcg\",\"TEXT\",\"SOURCE_REVIEW_ONLY\",[],[]]}")
EDGE_SCOPE=json.loads("[{\"consumer\":\"P-DELIVERY\",\"provider\":\"P-STORE\",\"import_name\":\".durable_revocation\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-DELIVERY\",\"provider\":\"P-TRANSPORT\",\"import_name\":\".transport\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-DELIVERY\",\"provider\":\"P-AUDIT\",\"import_name\":\".durable_audit\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-STORE\",\"provider\":\"P-FENCE\",\"import_name\":\".atomic_boundary\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-STORE\",\"provider\":\"P-TRANSPORT\",\"import_name\":\".transport\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-STORE\",\"provider\":\"P-AUDIT\",\"import_name\":\".durable_audit\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-FENCE\",\"provider\":\"P-AUDIT\",\"import_name\":\".durable_audit\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-FENCE\",\"provider\":\"P-TRANSPORT\",\"import_name\":\".transport\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-AUDIT\",\"provider\":\"P-TRANSPORT\",\"import_name\":\".transport\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-EXTERNAL\",\"provider\":\"P-STORE\",\"import_name\":\".durable_revocation\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-EXTERNAL\",\"provider\":\"P-TRANSPORT\",\"import_name\":\".transport\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-EXTERNAL\",\"provider\":\"P-AUDIT\",\"import_name\":\".durable_audit\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"P-IDENTITY\",\"provider\":\"P-EXTERNAL\",\"import_name\":\".external_authority\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"C-REGISTRATION\",\"provider\":\"C-CURRENT\",\"import_name\":\"current_witness\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"C-CURRENT\",\"provider\":\"C-STORE\",\"import_name\":\"durable_trust\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"C-STORE\",\"provider\":\"C-HIERARCHY\",\"import_name\":\"hierarchy_review\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"R-DELIVERY\",\"provider\":\"R-PAIR\",\"import_name\":\".live_pairing\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"G-SESSION\",\"provider\":\"G-WORK\",\"import_name\":\".core_b_adapter\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"M-TRANSPORT\",\"provider\":\"EXT-ABI\",\"import_name\":\"service_contract\",\"kind\":\"OBSERVED_STATIC_IMPORT\"},{\"consumer\":\"M-SERVICE\",\"provider\":\"EXT-ABI\",\"import_name\":\"service_contract\",\"kind\":\"OBSERVED_STATIC_IMPORT\"}]")
FAMILY_SCOPE=json.loads("{\"IF-01\":[\"STANDARD_REUSE\",[\"P-TRANSPORT\",\"P-IDENTITY\",\"C-HIERARCHY\",\"C-CURRENT\",\"C-REGISTRATION\",\"M-PACKAGE\"]],\"IF-02\":[\"PORTABLE_SEMANTICS\",[\"P-AUDIT\",\"P-DELIVERY\",\"C-HIERARCHY\",\"C-CURRENT\",\"R-PAIR\",\"EXT-ABI\",\"G-WORK\"]],\"IF-03\":[\"LEAF_EXTRACTION_CANDIDATE\",[\"P-TRANSPORT\",\"P-DELIVERY\",\"P-BROKER\",\"M-TRANSPORT\"]],\"IF-04\":[\"PROFILE_ONLY\",[\"P-TRANSPORT\",\"P-EXTERNAL\",\"M-TRANSPORT\",\"P-BROKER\"]],\"IF-05\":[\"PROFILE_ONLY\",[\"P-IDENTITY\",\"P-EXTERNAL\",\"C-HIERARCHY\",\"C-CURRENT\",\"C-REGISTRATION\"]],\"IF-06\":[\"OWNER_ONLY\",[\"C-CURRENT\",\"C-REGISTRATION\",\"C-HIERARCHY\"]],\"IF-07\":[\"LEAF_EXTRACTION_CANDIDATE\",[\"P-STORE\",\"C-STORE\"]],\"IF-08\":[\"OWNER_ONLY\",[\"P-AUDIT\",\"P-STORE\",\"P-DELIVERY\",\"C-STORE\",\"C-REGISTRATION\"]],\"IF-09\":[\"PORTABLE_SEMANTICS\",[\"P-FENCE\",\"R-ACCESS\",\"R-DELIVERY\",\"G-SESSION\",\"G-WORK\"]],\"IF-10\":[\"OWNER_ONLY\",[\"R-PAIR\",\"R-DELIVERY\",\"R-ACCESS\",\"CONSOLE-IMU\",\"CONSOLE-ROUTE\"]],\"IF-11\":[\"OWNER_ONLY\",[\"G-SESSION\",\"G-WORK\",\"R-DELIVERY\"]],\"IF-12\":[\"OWNER_ONLY\",[\"M-SERVICE\",\"M-TRANSPORT\",\"EXT-ABI\",\"P-BROKER\",\"P-WHEEL\"]],\"IF-13\":[\"OWNER_ONLY\",[\"CAL-APPROVAL\",\"EVOL-QUERY\",\"C-CURRENT\",\"R-ACCESS\"]],\"IF-14\":[\"PORTABLE_SEMANTICS\",[\"CHR-SYNC\",\"CHR-KERNEL\",\"P-TRANSPORT\",\"C-CURRENT\",\"R-DELIVERY\",\"G-SESSION\"]]}")
PROFILES=json.loads("[{\"id\":\"PERIPH_REVIEW\",\"framing\":\"LF UTF-8 JSON\",\"bound\":\"2048 B\",\"peer\":\"TLS1.3 connected peer\",\"termination\":\"reject float; one review frame\",\"interchangeable\":false},{\"id\":\"PERIPH_DENY\",\"framing\":\"u32 big-endian length + canonical ASCII JSON\",\"bound\":\"131072 B\",\"peer\":\"mTLS exact peer/challenge\",\"termination\":\"multi-frame pull/notification/ACK/confirmation\",\"interchangeable\":false},{\"id\":\"MANAGER_READ\",\"framing\":\"u32 big-endian length + exact UTF-8 bytes\",\"bound\":\"65536 B\",\"peer\":\"Linux same-UID SO_PEERCRED\",\"termination\":\"one request/response; half-close/EOF\",\"interchangeable\":false},{\"id\":\"RI_LOGICAL\",\"framing\":\"process-local object\",\"bound\":\"8 complete pairs / 65536 retained bytes\",\"peer\":\"trusted fixture owner/thread + opaque channel\",\"termination\":\"not a wire protocol or authenticated grant\",\"interchangeable\":false}]")
LEAF_SCOPE=json.loads("[[\"LEAF-IO\",\"IF-03\"],[\"LEAF-FILE\",\"IF-07\"]]")
FLAGS=("normative","accepted","joint_signoff","extraction_approved","operational_authority","actuation_enabled")
GATES={f"G-{i:02}" for i in range(1,11)}

class ReviewError(ValueError):
    pass
def need(ok,code):
    if not ok:
        raise ReviewError(code)
def exact(row,fields):
    need(type(row) is dict and set(row)==set(fields.split()),"SHAPE")
def unique(rows,ids):
    need(type(rows) is list and all(type(r) is dict and type(r.get("id")) is str for r in rows),"ROWS")
    got=[r["id"] for r in rows]
    need(len(got)==len(set(got)) and set(got)==set(ids),"IDS")
def valid_path(s):
    if type(s) is not str or not re.fullmatch(r"[A-Za-z0-9_.\-/]+",s):
        return False
    p=PurePosixPath(s)
    return not p.is_absolute() and ".." not in p.parts and str(p)==s
def valid_hash(s):
    return type(s) is str and re.fullmatch(r"[a-f0-9]{40}",s) is not None
def validate(data):
    exact(data,"format date maturity parent previous_inventory_blob normative accepted joint_signoff extraction_approved operational_authority actuation_enabled checkouts sources observed_edges families transport_profiles leaf_candidates retained_gates source_review_scope new_runtime_edges")
    need(data["format"]=="periph-reusable-interface-inventory-v1" and data["date"]=="2026-12-01"
         and data["maturity"]=="candidate" and data["parent"]==BASE
         and data["previous_inventory_blob"]==PREV_BLOB
         and data["source_review_scope"]=="SELECTED_FILES_STATIC_ONLY","PROFILE")
    need(all(data[k] is False for k in FLAGS),"PROMOTION")
    need(data["new_runtime_edges"]==[],"RUNTIME_EDGE")
    need(data["checkouts"]==CHECKOUTS,"CHECKOUT_SCOPE")
    unique(data["sources"],SOURCE_SCOPE)
    for r in data["sources"]:
        expected=SOURCE_SCOPE[r["id"]]
        extra="symbols imports" if expected[2]=="PYTHON" else "markers"
        exact(r,"id checkout path blob kind level "+extra)
        need(valid_path(r["path"]) and valid_hash(r["blob"]),"BLOB_SHAPE")
        need([r[k] for k in ("checkout","path","kind","level")]==expected[:4],"SOURCE_SCOPE")
        need(r.get("symbols",r.get("markers"))==expected[4] and r.get("imports",[])==expected[5],"INTERFACE_SCOPE")
    need(data["observed_edges"]==EDGE_SCOPE,"IMPORT_EDGE")
    # Selected directly observed imports only, not a full graph or runtime policy.
    by_id={r["id"]:r for r in data["sources"]}
    for e in data["observed_edges"]:
        need(e["kind"]=="OBSERVED_STATIC_IMPORT" and e["import_name"] in by_id[e["consumer"]]["imports"]
             and e["provider"] in by_id,"IMPORT_EDGE")
    unique(data["families"],FAMILY_SCOPE)
    for r in data["families"]:
        exact(r,"id name classification evidence review non_inference extraction")
        need([r["classification"],r["evidence"]]==FAMILY_SCOPE[r["id"]],"FAMILY_SCOPE")
        need(r["extraction"]=="HOLD","EXTRACTION")
        need(all(type(r[k]) is str and r[k].strip() for k in ("name","review","non_inference")),"FAMILY_TEXT")
    need(data["transport_profiles"]==PROFILES and all(r["interchangeable"] is False for r in PROFILES),"TRANSPORT_PROFILE")
    unique(data["leaf_candidates"],[x[0] for x in LEAF_SCOPE])
    for r in data["leaf_candidates"]:
        exact(r,"id family status next")
        need([r["id"],r["family"]] in LEAF_SCOPE and r["status"]=="HOLD","LEAF_GATE")
        need(type(r["next"]) is str and r["next"].strip(),"LEAF_TEXT")
    unique(data["retained_gates"],GATES)
    for r in data["retained_gates"]:
        exact(r,"id status")
        need(r["status"]=="HOLD","GATE")
    return data

def source_facts(raw):
    tree=ast.parse(raw)
    names=set()
    imports=set()
    for item in tree.body:
        if isinstance(item,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):
            names.add(item.name)
        if isinstance(item,ast.ClassDef):
            names.update(item.name+"."+n.name for n in item.body
                         if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)))
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            imports.update(x.name for x in n.names)
        elif isinstance(n,ast.ImportFrom):
            prefix="."*n.level
            if n.module:
                imports.add(prefix+n.module)
            else:
                imports.update(prefix+x.name for x in n.names)
    return names,imports

def check_source(r,raw):
    if r["kind"]=="PYTHON":
        names,imports=source_facts(raw)
        need(set(r["symbols"])<=names,"SYMBOL_MISSING")
        need(set(r["imports"])<=imports,"IMPORT_MISSING")
    else:
        text=raw.decode("utf-8")
        need(all(x in text for x in r["markers"]),"MARKER_MISSING")
        if r["id"]=="C-REG-STATUS":
            status=json.loads(text)
            need(status["maturity"]=="candidate" and all(status.get(k) is False for k in
                ("normative","accepted","runtime_implemented","current_authority_verified",
                 "requester_verified","witness_durable_verified","disclosure_authorized",
                 "grants_authority","actuation_enabled")),"OWNER_PROMOTION")

def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],stderr=subprocess.PIPE)
def review(data,upstream):
    validate(data)
    need(git(ROOT,"rev-parse","HEAD^").decode().strip()==BASE,"PARENT")
    need(git(ROOT,"rev-parse",BASE+":"+PREVIOUS).decode().strip()==PREV_BLOB
         and git(ROOT,"hash-object",PREVIOUS).decode().strip()==PREV_BLOB,"PREVIOUS_INVENTORY")
    old=json.loads(git(ROOT,"show",BASE+":"+PREVIOUS))
    need({r["id"] for r in old["retained_gates"]}==GATES and
         all(r["status"]=="HOLD" for r in old["retained_gates"]),"PREVIOUS_GATES")
    paths={}
    for key,info in CHECKOUTS.items():
        path=ROOT if key=="periph" else upstream/key
        paths[key]=path
        if key!="periph":
            need(git(path,"rev-parse","HEAD").decode().strip()==info["head"],"CHECKOUT_HEAD")
    for r in data["sources"]:
        path=paths[r["checkout"]]
        ref=CHECKOUTS[r["checkout"]]["head"]+":"+r["path"]
        need(git(path,"rev-parse",ref).decode().strip()==r["blob"]
             and git(path,"cat-file","-t",ref).strip()==b"blob","BLOB_MISMATCH")
        check_source(r,git(path,"show",ref))
    return len(data["sources"])

def main():
    data=json.loads(REGISTRY.read_text(encoding="utf-8"))
    count=review(data,ROOT/".upstream")
    print(f"E3A REVIEW PASS: {count} source blobs, {len(data['observed_edges'])} selected import edges, "
          f"{len(data['families'])} families, {len(data['leaf_candidates'])} HOLD leaf candidates, "
          f"{len(data['retained_gates'])} HOLD gates; no extraction/runtime edge")
if __name__=="__main__":
    main()
