"""Original atomic helpers with actual filesystem and isolated process faults.

Test-only. No storage implementation, state acceptance or runtime dependency.
"""
from contextlib import ExitStack
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
CORE=Path(os.environ["CORE_CHECKOUT"]).resolve()
for name in ("durable-trust-state","durable-witness-registration","witness-checkpoint-ledger"):
    sys.path.insert(0,str(CORE/"contracts/identity"/name/"v0.1.0"))
sys.path.insert(0,str(ROOT/"authorization_candidate/tests"))
sys.path.insert(0,str(ROOT))
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as delivery
import durable_trust as d
import durable_registration as r
import checkpoint_ledger as l

PROFILES={"PERIPH_NATIVE":v,"CORE_TRUST":d,"CORE_REGISTRATION":r,"CORE_LEDGER":l}
VECTORS=ROOT/"docs/portable-leaf-vectors-2026-12-01.json"
BASELINE=ROOT/"docs/file-parity-baseline-2026-12-06.json"
OLD=b"independently-known-old"
COLLISION=b"existing-stage-do-not-touch"
EXIT_CODE=73
NATIVE_STAGE=".pending-"+"ab"*16

def need(ok,code):
    if not ok:
        raise RuntimeError(code)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def payload(profile,raw):
    if profile!="PERIPH_NATIVE":
        return raw,raw
    obj={"fixture_hex":raw.hex()}
    return obj,canonical({"payload":obj,"sha256":hashlib.sha256(canonical(obj)).hexdigest()})+b"\n"

def child_run(action,timeout=12):
    """Bounded real child process; tiny fixture-only event stream, no raw data."""
    read_fd,write_fd=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(read_fd)
        def emit(event,**fields):
            raw=(json.dumps(dict(event=event,**fields),sort_keys=True)+"\n").encode()
            os.write(write_fd,raw)
        try:
            action(emit)
            emit("CALLER_RETURN")
            os._exit(0)
        except BaseException as exc:
            code=str(exc)
            # Do not expose paths/keys/payloads or arbitrary exception text.
            emit("CALLER_ERROR",kind=type(exc).__name__,
                 code=code if code.startswith("fixture:") and len(code)<64 else None)
            os._exit(2)
    os.close(write_fd)
    deadline=time.monotonic()+timeout
    try:
        while True:
            result,status=os.waitpid(pid,os.WNOHANG)
            if result==pid:
                break
            if time.monotonic()>=deadline:
                os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
                raise RuntimeError("CHILD_TIMEOUT")
            time.sleep(.005)
        parts=[]
        total=0
        while True:
            part=os.read(read_fd,4096)
            if not part:break
            total+=len(part)
            need(total<=32768,"TRACE_TOO_LARGE")
            parts.append(part)
        rows=[json.loads(line) for line in b"".join(parts).splitlines()]
        return os.waitstatus_to_exitcode(status),rows
    finally:
        os.close(read_fd)

def die(emit,phase):
    emit("PROCESS_EXIT",phase=phase)
    os._exit(EXIT_CODE)

class Stream:
    def __init__(self,stream,probe):
        self.stream,self.probe=stream,probe
    def __enter__(self):
        self.stream.__enter__()
        return self
    def __exit__(self,*args):
        return self.stream.__exit__(*args)
    def __getattr__(self,name):
        return getattr(self.stream,name)
    def write(self,raw):
        return self.probe.write(self.stream,raw)

class Probe:
    """OS dependency proxy, delegates all non-injected operations."""
    def __init__(self,vector,expected,emit):
        self.vector,self.expected,self.emit=vector,expected,emit
        self.by_phase={}
        for step in vector["steps"]:
            self.by_phase.setdefault(step["phase"],[]).append(step)
        self.writes=0
    def __getattr__(self,name):
        return getattr(os,name)
    def event(self,phase):
        rows=self.by_phase.get(phase,[])
        return rows[0]["event"] if rows else "OK"
    def fail(self,phase):
        event=self.event(phase)
        if event=="CRASH":
            die(self.emit,phase)
        if event=="ERROR":
            self.emit("INJECT_ERROR",phase=phase)
            raise OSError("fixture:"+phase)
    def open(self,path,flags,*args,**kw):
        fd=os.open(path,flags,*args,**kw)
        if flags & os.O_CREAT and flags & os.O_EXCL:
            self.emit("CREATE_OK")
            if self.event("CREATE") in ("ERROR","CRASH"):
                os.close(fd)
                # Actual creation happened; caller never got a descriptor.
                self.fail("CREATE")
        return fd
    def fdopen(self,fd,mode,*args,**kw):
        stream=os.fdopen(fd,mode,*args,**kw)
        return Stream(stream,self) if "w" in mode else stream
    def identity(self,real,fd):
        self.fail("CHECK")
        result=real(fd)
        self.emit("CHECK_OK")
        return result
    def write(self,stream,raw):
        rows=self.by_phase.get("WRITE",[])
        index=self.writes;self.writes+=1
        self.emit("WRITE_ATTEMPT",size=len(raw))
        if index>=len(rows):
            raise OSError("fixture:UNSCRIPTED_WRITE")
        row=rows[index]
        if row["event"]=="CRASH":
            die(self.emit,"WRITE")
        if row["event"]=="ERROR":
            raise OSError("fixture:WRITE")
        declared=row["count"]
        original_size=len(bytes.fromhex(self.vector["request"]["data_hex"]))
        # Native PERIPH encodes an object. Map a full/final planned write to
        # remaining actual encoded bytes; partial counts remain adversarial.
        if declared==original_size or (index>0 and declared==original_size-1):
            count=len(raw)
        elif declared>original_size:
            count=len(raw)+1
        else:
            count=declared
        actual=stream.write(raw[:min(count,len(raw))])
        self.emit("WRITE_REPORTED",actual=actual,reported=count)
        return count
    def fsync(self,fd):
        phase="DIR_SYNC" if stat.S_ISDIR(os.fstat(fd).st_mode) else "FILE_SYNC"
        self.fail(phase)
        result=os.fsync(fd)
        self.emit(phase+"_OK")
        return result
    def replace(self,*args,**kw):
        result=os.replace(*args,**kw)
        self.emit("REPLACE_OK")
        # Simulate lost result from rename *after* successful OS operation.
        self.fail("REPLACE")
        return result
    def unlink(self,*args,**kw):
        self.fail("CLEANUP")
        result=os.unlink(*args,**kw)
        self.emit("CLEANUP_OK")
        return result

def stage_name(profile,module):
    return NATIVE_STAGE if profile=="PERIPH_NATIVE" else module.PENDING

def observed(profile,vector):
    module=PROFILES[profile]
    raw=bytes.fromhex(vector["request"]["data_hex"])
    argument,new=payload(profile,raw)
    stage=stage_name(profile,module)
    with tempfile.TemporaryDirectory(prefix="periph-file-parity-") as tmp:
        path=Path(tmp);path.chmod(0o700)
        target=path/module.STATE
        target.write_bytes(OLD);target.chmod(0o600)
        pending=path/stage
        if vector["id"]=="FILE-11":
            pending.write_bytes(COLLISION);pending.chmod(0o600)
        def work(emit):
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            probe=Probe(vector,new,emit)
            actual_identity=d._file_identity
            try:
                with ExitStack() as stack:
                    stack.enter_context(patch.object(module,"os",probe))
                    if profile=="PERIPH_NATIVE":
                        stack.enter_context(patch.object(v,"secrets",SimpleNamespace(token_hex=lambda n:"ab"*n)))
                        v.atomic(fd,argument)
                    else:
                        stack.enter_context(patch.object(d,"_file_identity",
                            lambda fd:probe.identity(actual_identity,fd)))
                        module._atomic(fd,argument)
                emit("LEAF_RETURNED")
                if probe.event("RETURN")=="CRASH":
                    die(emit,"RETURN")
            finally:
                os.close(fd)
        exit_code,events=child_run(work)
        disk=target.read_bytes() if target.exists() else None
        stage_bytes=pending.read_bytes() if pending.exists() else None
        result=dict(exit_code=exit_code,
                    target="OLD" if disk==OLD else "NEW_EXACT" if disk==new else "MISSING" if disk is None else "OTHER",
                    stage="ABSENT" if stage_bytes is None else "COLLISION" if stage_bytes==COLLISION else "PRESENT",
                    caller_return=any(x["event"]=="CALLER_RETURN" for x in events),
                    events=events)
        return result

def classify(profile,vector):
    ident=vector["id"]
    number=int(ident[-2:])
    if number in (3,4,5):
        return dict(profile=profile,id=ident,classification="UNSUPPORTED",reason="INDEPENDENT_BOUND_OR_EMPTY_POLICY_NOT_IN_LEAF")
    if 6<=number<=10 or number==30:
        return dict(profile=profile,id=ident,classification="UNSUPPORTED",reason="OWNER_PREFLIGHT_OUTSIDE_RAW_LEAF")
    if number==27:
        return dict(profile=profile,id=ident,classification="UNSUPPORTED",reason="CALLER_RESULT_FAILURE_OUTSIDE_RAW_LEAF")
    obs=observed(profile,vector)
    events=obs["events"]
    tags={x["event"] for x in events}
    error=next((x for x in events if x["event"]=="CALLER_ERROR"),{})
    target,stage,returned=obs["target"],obs["stage"],obs["caller_return"]
    failed=obs["exit_code"]==2 and not returned
    exited=obs["exit_code"]==EXIT_CODE and not returned and "PROCESS_EXIT" in tags
    code=error.get("code")
    primary=vector["expected"]["status"]
    matched=False
    if number in (1,2):
        matched=(returned and obs["exit_code"]==0 and target=="NEW_EXACT" and stage=="ABSENT"
                 and {"FILE_SYNC_OK","REPLACE_OK","DIR_SYNC_OK"}<=tags)
    elif number==11:
        matched=failed and error.get("kind")=="FileExistsError" and target=="OLD" and stage=="COLLISION"
    elif number==12:
        matched=failed and code=="fixture:CREATE" and target=="OLD" and stage=="PRESENT"
    elif number==13:
        matched=failed and code=="fixture:CHECK" and target=="OLD" and stage=="PRESENT"
    elif number in (14,15,29):
        matched=failed and code=="fixture:WRITE" and target=="OLD" and stage=="PRESENT"
    elif number in (16,18):
        matched=failed and code=="fixture:FILE_SYNC" and target=="OLD" and stage=="PRESENT"
    elif number==17:
        matched=failed and code=="fixture:FILE_SYNC" and target=="OLD" and stage=="ABSENT" and "CLEANUP_OK" in tags
    elif number==19:
        matched=failed and code=="fixture:REPLACE" and target=="NEW_EXACT" and "DIR_SYNC_OK" not in tags
    elif number==20:
        matched=failed and code=="fixture:DIR_SYNC" and target=="NEW_EXACT" and stage=="ABSENT" and "DIR_SYNC_OK" not in tags
    elif number==21:
        need(exited and target=="OLD" and stage=="PRESENT" and "CREATE_OK" in tags,"CREATE_BOUNDARY_NOT_OBSERVED")
    elif number in (22,23,28):
        matched=exited and target=="OLD" and stage=="PRESENT" and "REPLACE_OK" not in tags
    elif number==24:
        need(exited and target=="NEW_EXACT" and "REPLACE_OK" in tags and "DIR_SYNC_OK" not in tags,"REPLACE_BOUNDARY_NOT_OBSERVED")
    elif number==25:
        matched=exited and target=="NEW_EXACT" and stage=="ABSENT" and "DIR_SYNC_OK" not in tags
    elif number==26:
        matched=exited and target=="NEW_EXACT" and stage=="ABSENT" and "DIR_SYNC_OK" in tags and "LEAF_RETURNED" in tags
    else:
        raise RuntimeError("UNKNOWN_VECTOR")
    result=dict(profile=profile,id=ident,classification="PASS" if matched else "FAIL",
                comparison="NATIVE_ENVELOPE_STAGE_PROPERTIES" if profile=="PERIPH_NATIVE" else "EXACT_RAW_BYTES_STAGE_PROPERTIES",
                expected_status=primary,expected_stage=vector["expected"]["stage"],observed=obs)
    if number in (21,24):
        result.update(classification="UNOBSERVABLE",reason="AFTER_SYSCALL_BOUNDARY_ONLY_NOT_INSIDE_KERNEL")
    return result

def rows():
    data=json.loads(VECTORS.read_text())
    return [classify(profile,row) for profile in PROFILES for row in data["file_vectors"]]

def counts(rows):
    return {k:sum(r["classification"]==k for r in rows) for k in ("PASS","FAIL","UNSUPPORTED","UNOBSERVABLE")}

def expected_classes():
    data=json.loads(BASELINE.read_text())
    return {(p,i):k for p in data["profiles"] for k,ids in data["expected"].items() for i in ids}

def check_report(report):
    actual={(r["profile"],r["id"]):r["classification"] for r in report}
    need(len(report)==120 and len(actual)==120 and actual==expected_classes(),"CHARACTERIZATION_BASELINE_MISMATCH")

def main():
    report=rows()
    for row in report:
        print("FILE_PARITY_ROW "+json.dumps(row,sort_keys=True,separators=(",",":")))
    check_report(report)
    print("E3C2 FILE CHARACTERIZATION "+json.dumps(counts(report),sort_keys=True)+" ; LEAF-FILE HOLD")
if __name__=="__main__":
    main()
