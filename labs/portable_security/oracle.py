"""E.3B trace classification only. No I/O or filesystem implementation."""
import re

MAX_BYTES=131072
MAX_NS=(1<<63)-1
MAX_STEPS=64

class TraceError(ValueError):
    pass

def need(ok,code):
    if not ok:
        raise TraceError(code)

def exact(row,fields):
    need(type(row) is dict and set(row)==set(fields.split()),"SHAPE")

def tick(value):
    if type(value) is not str or re.fullmatch(r"0|[1-9][0-9]{0,18}",value) is None:
        return None
    n=int(value)
    return n if n<=MAX_NS else None

def bytes_hex(value):
    if (type(value) is not str or len(value)>MAX_BYTES*2 or len(value)%2
        or re.fullmatch(r"[a-f0-9]*",value) is None):
        return None
    return bytes.fromhex(value)

def valid_count(v,cap):
    return type(v) is int and 0<v<=cap

def finish_io(status,op,confirmed,attempts,data=None):
    if attempts==0:
        effect,disposition="NO_IO","NOT_USED"
    elif status=="OK":
        effect=("LOCAL_READ_COMPLETE" if op=="READ" else "LOCAL_WRITE_COMPLETE")
        disposition="OWNER_FRAMING_REQUIRED"
    else:
        effect=("READ_CONSUMPTION_POSSIBLE" if op=="READ" else "WRITE_DELIVERY_POSSIBLE")
        disposition="OWNER_REVIEW_OR_CLOSE"
    return dict(status=status,confirmed=confirmed,attempts=attempts,
                data_hex=data.hex() if status=="OK" and op=="READ" else None,
                stream_effect=effect,connection_disposition=disposition)

def io_trace(request,steps):
    exact(request,"operation size limit start_ns deadline_ns data_hex")
    need(type(steps) is list and len(steps)<=MAX_STEPS,"TRACE_LIMIT")
    op=request["operation"]
    need(op in ("READ","WRITE"),"OPERATION")
    size,limit=request["size"],request["limit"]
    data=bytes_hex(request["data_hex"])
    valid=(valid_count(limit,MAX_BYTES) and valid_count(size,limit)
           and (request["data_hex"] is None if op=="READ" else data is not None and len(data)==size))
    start,end=tick(request["start_ns"]),tick(request["deadline_ns"])
    status=None
    if not valid:
        status="INVALID_INPUT"
    elif start is None or end is None:
        status="CLOCK_INVALID"
    elif start>=end:
        status="DEADLINE_EXPIRED"
    if status is not None:
        need(not steps,"EXTRA_STEPS")
        return finish_io(status,op,0,0)
    last=start
    count,attempts=0,0
    received=bytearray()
    for i,step in enumerate(steps):
        exact(step,"before_ns after_ns event value")
        before=tick(step["before_ns"])
        event,value=step["event"],step["value"]
        if before is None or before<last or before>=end:
            need(event=="NONE" and step["after_ns"] is None and value is None,"UNEXPECTED_IO")
            status="CLOCK_INVALID" if before is None or before<last else "DEADLINE_EXPIRED"
        else:
            need(event in ("PROGRESS","EOF","TIMEOUT","INTERRUPTED","ERROR"),"EVENT")
            attempts+=1
            if event=="PROGRESS":
                if op=="READ":
                    chunk=bytes_hex(value)
                    if chunk is None or not 0<len(chunk)<=size-count:
                        status="IO_CONTRACT"
                    else:
                        received.extend(chunk)
                        count+=len(chunk)
                elif type(value) is not int or value<0 or value>size-count:
                    status="IO_CONTRACT"
                elif value==0:
                    status="NO_PROGRESS"
                else:
                    count+=value
            else:
                need(value is None,"EVENT_VALUE")
                if event=="EOF":
                    status="TRUNCATED" if op=="READ" else "IO_CONTRACT"
                else:
                    status={"TIMEOUT":"DEADLINE_EXPIRED","INTERRUPTED":"INTERRUPTED","ERROR":"IO_ERROR"}[event]
            after=tick(step["after_ns"])
            # Clock/expiry supersede other classifications; no late success.
            if after is None or after<before:
                status="CLOCK_INVALID"
            elif after>=end:
                status="DEADLINE_EXPIRED"
            else:
                last=after
            if status is None and count==size:
                status="OK"
        if status is not None:
            need(i==len(steps)-1,"EXTRA_STEPS")
            return finish_io(status,op,count,attempts,bytes(received))
    raise TraceError("INCOMPLETE_TRACE")

UNCHANGED="UNCHANGED_BY_OPERATION"
UNKNOWN="REPLACE_OUTCOME_UNKNOWN"
UNSYNCED="REPLACED_DURABILITY_UNKNOWN"
SYNCED="LOCAL_SYNCED"

def finish_file(status,target,stage,receipt=False):
    return dict(status=status,target=target,stage=stage,local_sync_receipt=receipt,
                recovery=("OWNER_READBACK_REQUIRED" if receipt else
                          "NO_EFFECT_FROM_LEAF" if status in ("PREFLIGHT_DENIED","INVALID_INPUT")
                          else "OWNER_RECONCILE"))

def file_trace(request,steps):
    exact(request,"data_hex limit owner_verified private_directory exclusive_owner target_verified expected_state_matches")
    need(type(steps) is list and len(steps)<=MAX_STEPS,"TRACE_LIMIT")
    raw=bytes_hex(request["data_hex"])
    limit=request["limit"]
    status=None
    if not valid_count(limit,MAX_BYTES) or raw is None or not 0<len(raw)<=limit:
        status="INVALID_INPUT"
    elif not all(request[k] is True for k in ("owner_verified","private_directory",
            "exclusive_owner","target_verified","expected_state_matches")):
        status="PREFLIGHT_DENIED"
    if status is not None:
        need(not steps,"EXTRA_STEPS")
        return finish_file(status,UNCHANGED,"NONE")
    phase,target,stage="CREATE",UNCHANGED,"NONE"
    count=0
    primary=None
    for i,s in enumerate(steps):
        exact(s,"phase event count")
        p,e,n=s["phase"],s["event"],s["count"]
        need(p==phase,"PHASE_ORDER")
        need(e in ("OK","ERROR","CRASH","EXISTS"),"EVENT")
        need(e!="EXISTS" or p=="CREATE","EVENT")
        need((p=="WRITE" and e=="OK") or n is None,"EVENT_VALUE")
        if p=="CLEANUP":
            need(primary is not None and stage=="OWNED_STAGE_REVIEW" and target==UNCHANGED,"UNSAFE_CLEANUP")
            need(e!="EXISTS","EVENT")
            need(i==len(steps)-1,"EXTRA_STEPS")
            if e=="CRASH":
                return finish_file("NO_RESULT",target,"MAY_EXIST_UNKNOWN")
            return finish_file(primary,target,"CLEANED" if e=="OK" else stage)
        if p=="CREATE":
            if e=="OK":
                stage,phase="OWNED_UNVERIFIED","CHECK"
            else:
                primary={"EXISTS":"STAGE_COLLISION","ERROR":"STAGE_CREATE_FAILED","CRASH":"NO_RESULT"}[e]
                stage="COLLISION_UNTOUCHED" if e=="EXISTS" else "MAY_EXIST_UNKNOWN"
        elif p=="CHECK":
            if e=="OK":
                stage,phase="OWNED_STAGE_REVIEW","WRITE"
            else:
                primary="NO_RESULT" if e=="CRASH" else "STAGE_CHECK_FAILED"
        elif p=="WRITE":
            if e=="CRASH":
                primary="NO_RESULT"
            elif e!="OK" or not valid_count(n,len(raw)-count):
                primary="STAGE_WRITE_FAILED"
            else:
                count+=n
                if count==len(raw):
                    phase="FILE_SYNC"
        elif p=="FILE_SYNC":
            if e=="OK":
                phase="REPLACE"
            else:
                primary="NO_RESULT" if e=="CRASH" else "FILE_SYNC_FAILED"
        elif p=="REPLACE":
            if e=="OK":
                target,stage,phase=UNSYNCED,"CONSUMED","DIR_SYNC"
            else:
                target,stage=UNKNOWN,"MAY_EXIST_UNKNOWN"
                primary="NO_RESULT" if e=="CRASH" else "REPLACE_FAILED"
        elif p=="DIR_SYNC":
            if e=="OK":
                target,phase=SYNCED,"RETURN"
            else:
                primary="NO_RESULT" if e=="CRASH" else "DIR_SYNC_FAILED"
        elif p=="RETURN":
            need(i==len(steps)-1,"EXTRA_STEPS")
            return finish_file({"OK":"OK","ERROR":"RETURN_FAILED","CRASH":"NO_RESULT"}[e],
                               target,stage,e=="OK")
        else:
            raise TraceError("PHASE_ORDER")
        if primary is not None:
            if i==len(steps)-1:
                return finish_file(primary,target,stage)
            # Optional *observed* cleanup only for verified known stage before
            # any replace and when process has not exited. No actual cleanup.
            need(primary!="NO_RESULT" and target==UNCHANGED and stage=="OWNED_STAGE_REVIEW","EXTRA_STEPS")
            phase="CLEANUP"
    raise TraceError("INCOMPLETE_TRACE")
