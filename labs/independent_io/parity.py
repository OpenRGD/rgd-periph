"""Actual owner-original I/O characterization. No replacement transport."""
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
BASE="f63436682dcadc9874d72a373b546570945a51ba"
MANAGER=Path(os.environ["MANAGER_CHECKOUT"]).resolve()
CORE=Path(os.environ["CORE_CHECKOUT"]).resolve()
for directory in ("module-publication","release-ledger","release-admission","module-planning","manager-service"):
    sys.path.insert(0,str(CORE/"contracts"/directory/"v0.1.0"))
sys.path.insert(0,str(MANAGER/"src"))
sys.path.insert(0,str(ROOT/"services/peripheral-manager"))
sys.path.insert(0,str(ROOT))
from authorization_candidate import transport as t, revocation_delivery as d
import host_broker as h
from rgd_module_manager import transport as m

VECTORS=ROOT/"docs/portable-leaf-vectors-2026-12-01.json"
BASELINE=ROOT/"docs/io-parity-baseline-2026-12-02.json"
READERS={"PERIPH_DENY_EXACT":(d._read_exact,t),"MANAGER_EXACT":(m.exact,m)}
BODY=b'{"sample":1}'
FRAME=struct.pack("!I",len(BODY))+BODY
SENDERS={
    "PERIPH_REVIEW":(t.send_frame,t,{"sample":1},BODY+b"\n",False),
    "PERIPH_DENY":(d.send,t,{"sample":1},FRAME,False),
    "PERIPH_HOST":(h.send_frame,h,BODY+b"\n",BODY+b"\n",False),
    "MANAGER_READ":(m.send,m,BODY,FRAME,True),
}

class UnexpectedIO(Exception):
    pass

def status(error):
    # Map only observed exact owner codes and actual OS exception types.
    if type(error) is UnexpectedIO:
        return "UNEXPECTED_IO"
    if isinstance(error,TimeoutError):
        return "DEADLINE_EXPIRED"
    if isinstance(error,InterruptedError):
        return "INTERRUPTED"
    if isinstance(error,(d.DeliveryError,m.TransportError)):
        if str(error) in ("incomplete_delivery_frame","FRAME_TRUNCATED"):
            return "TRUNCATED"
        if str(error)=="SOCKET_DEADLINE":
            return "DEADLINE_EXPIRED"
    if isinstance(error,OSError):
        return "IO_ERROR"
    return "UNCLASSIFIED_"+type(error).__name__

class ScriptedRead:
    """Injected dependency for original pre-call float-clock API.

    Scripted before ticks are offered on monotonic calls; post observations
    retained separately. Never enforce a deadline or reject an original
    result from inside this test stream.
    """
    def __init__(self,request,steps):
        self.steps=steps
        self.index=0
        self.tick=int(request["start_ns"])
        self.attempts=0
        self.confirmed=0
        self.samples=[]
        self.timeouts=[]
    def monotonic(self):
        value=int(self.steps[self.index]["before_ns"]) if self.index<len(self.steps) else self.tick
        self.samples.append(value)
        return value/1_000_000_000
    def settimeout(self,value):
        self.timeouts.append(value)
    def recv(self,n):
        self.attempts+=1
        if self.index>=len(self.steps):
            raise UnexpectedIO("unscripted_call")
        row=self.steps[self.index]
        self.index+=1
        event,value=row["event"],row["value"]
        if event=="NONE":
            raise UnexpectedIO("call_after_expected_preflight")
        self.tick=int(row["after_ns"])
        if event=="PROGRESS":
            try:
                raw=bytes.fromhex(value)
            except ValueError:
                return value # deliberately invalid adapter return, not real socket
            if 0<len(raw)<=n:
                self.confirmed+=len(raw)
            return raw
        if event=="EOF":
            return b""
        if event=="TIMEOUT":
            raise TimeoutError("fixture_timeout")
        if event=="INTERRUPTED":
            raise InterruptedError("fixture_interrupt")
        if event=="ERROR":
            raise OSError("fixture_io")
        raise UnexpectedIO("unknown_event")

def read_row(profile,vector):
    fn,module=READERS[profile]
    q=vector["request"]
    ident=vector["id"]
    reason=None
    if q["operation"]!="READ":
        reason="NO_RAW_WRITE_AT_READ_SEAM"
    elif ident in ("IO-05","IO-07"):
        reason="INDEPENDENT_LIMIT_NOT_IN_SIGNATURE"
    elif ident in ("IO-09","IO-30","IO-31"):
        reason="DECIMAL_SIGNED63_TICK_NOT_FLOAT_API"
    if reason:
        return dict(profile=profile,id=ident,classification="UNSUPPORTED",reason=reason)
    stream=ScriptedRead(q,vector["steps"])
    actual=None
    with patch.object(module,"time",SimpleNamespace(monotonic=stream.monotonic)):
        try:
            raw=fn(stream,q["size"],int(q["deadline_ns"])/1_000_000_000)
            actual="OK"
        except Exception as error:
            actual=status(error)
            raw=None
    observed=dict(status=actual,confirmed=stream.confirmed,attempts=stream.attempts,
                  data_hex=raw.hex() if type(raw) is bytes else None)
    expected={k:vector["expected"][k] for k in observed}
    matched=json.dumps(observed,sort_keys=True)==json.dumps(expected,sort_keys=True)
    return dict(profile=profile,id=ident,classification="PASS" if matched else "FAIL",
                expected=expected,observed=observed,clock_samples=stream.samples,
                last_operation_tick=stream.tick)

class ScriptedSend:
    def __init__(self,start,end_tick,event):
        self.tick=start
        self.end_tick=end_tick
        self.event=event
        self.sent=[]
        self.shutdowns=[]
        self.samples=[]
    def monotonic(self):
        self.samples.append(self.tick)
        return self.tick/1_000_000_000
    def settimeout(self,value):
        pass
    def sendall(self,data):
        self.sent.append(bytes(data))
        self.tick=self.end_tick
        if self.event=="ERROR":
            raise OSError("fixture_send_failure")
        if self.event=="TIMEOUT":
            raise TimeoutError("fixture_send_timeout")
        if self.event=="INTERRUPTED":
            raise InterruptedError("fixture_send_interrupt")
    def shutdown(self,how):
        self.shutdowns.append(how)

SEND_CASES=(
    ("SEND-01",100,101,"OK","OK",1),
    ("SEND-02",200,200,"OK","DEADLINE_EXPIRED",0),
    ("SEND-03",100,200,"OK","DEADLINE_EXPIRED",1),
    ("SEND-04",100,201,"OK","DEADLINE_EXPIRED",1),
    ("SEND-05",100,101,"ERROR","IO_ERROR",1),
    ("SEND-06",100,150,"TIMEOUT","DEADLINE_EXPIRED",1),
    ("SEND-07",100,101,"INTERRUPTED","INTERRUPTED",1),
    ("SEND-08",100,101,"ERROR","IO_ERROR",1),
)

def send_row(profile,case):
    ident,start,end_tick,event,expected,attempts=case
    fn,module,payload,frame,half_close=SENDERS[profile]
    stream=ScriptedSend(start,end_tick,event)
    with patch.object(module,"time",SimpleNamespace(monotonic=stream.monotonic)):
        try:
            fn(stream,payload,200/1_000_000_000)
            actual="OK"
        except Exception as error:
            actual=status(error)
    framing_ok=all(raw==frame for raw in stream.sent)
    # A Manager successful send includes its own half-close; do not inject it.
    expected_shutdown=[socket.SHUT_WR] if half_close and actual=="OK" else []
    matched=(actual==expected and len(stream.sent)==attempts and framing_ok
             and stream.shutdowns==expected_shutdown)
    classification="PASS" if matched else "FAIL"
    reason=None
    if ident=="SEND-08" and matched:
        # Original opaque sendall exception supplies no confirmed byte count.
        classification="UNOBSERVABLE"
        reason="SENDALL_FAILED_PROGRESS_NOT_EXPOSED"
    return dict(profile=profile,id=ident,classification=classification,
                expected_status=expected,observed_status=actual,
                sendall_attempts=len(stream.sent),frame_exact=framing_ok,
                shutdowns=stream.shutdowns,clock_samples=stream.samples,
                confirmed_bytes=None if actual!="OK" else len(frame),
                progress_observable=actual=="OK",reason=reason)

def rows():
    data=json.loads(VECTORS.read_text(encoding="utf-8"))
    return ([read_row(p,v) for p in READERS for v in data["io_vectors"]]
            +[send_row(p,c) for p in SENDERS for c in SEND_CASES])

def counts(report):
    result={k:0 for k in ("PASS","FAIL","UNSUPPORTED","UNOBSERVABLE")}
    for row in report:
        result[row["classification"]]+=1
    return result

def expected_classes():
    data=json.loads(BASELINE.read_text(encoding="utf-8"))
    out={}
    for p in data["raw_read_profiles"]:
        for classification,ids in data["raw_read_expected"].items():
            for ident in ids:
                out[p,ident]=classification
    for p,groups in data["send_expected"].items():
        for classification,ids in groups.items():
            for ident in ids:
                out[p,ident]=classification
    return out

def main():
    report=rows()
    for row in report:
        print("PARITY_ROW "+json.dumps(row,sort_keys=True,separators=(",",":")))
    actual={(row["profile"],row["id"]):row["classification"] for row in report}
    if len(actual)!=len(report) or actual!=expected_classes():
        raise SystemExit("CHARACTERIZATION_BASELINE_MISMATCH")
    print("E3C1 CHARACTERIZATION "+json.dumps(counts(report),sort_keys=True)
          +" ; LEAF-IO HOLD, no extraction")
if __name__=="__main__":
    main()
