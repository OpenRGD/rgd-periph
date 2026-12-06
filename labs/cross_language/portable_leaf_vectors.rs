//! Test-only independent interpreter of the frozen portable trace contract.
//! No socket, file replacement, clock sampling, runtime policy or owner API.
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Map, Number, Value};
use std::fmt;
use std::path::PathBuf;

const BYTE_MAX: u64 = 131072;
const TICK_MAX: u64 = i64::MAX as u64;
const STEP_MAX: usize = 64;
type TraceResult<T> = Result<T, &'static str>;

// serde_json::Value alone would silently retain the last duplicate object key.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("finite JSON with unique object keys")
            }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Unique, E> {
                Ok(Unique(Value::Bool(x)))
            }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Unique, E> {
                Ok(Unique(Value::Number(x.into())))
            }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Unique, E> {
                Ok(Unique(Value::Number(x.into())))
            }
            fn visit_f64<E: de::Error>(self, x: f64) -> Result<Unique, E> {
                Number::from_f64(x).map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("NONFINITE"))
            }
            fn visit_str<E: de::Error>(self, x: &str) -> Result<Unique, E> {
                Ok(Unique(Value::String(x.to_owned())))
            }
            fn visit_string<E: de::Error>(self, x: String) -> Result<Unique, E> {
                Ok(Unique(Value::String(x)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(x)) = a.next_element::<Unique>()? { out.push(x); }
                Ok(Unique(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut out = Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    if out.contains_key(&key) { return Err(de::Error::custom("DUPLICATE_KEY")); }
                    let Unique(x) = a.next_value::<Unique>()?;
                    out.insert(key, x);
                }
                Ok(Unique(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}
fn load(raw: &[u8]) -> TraceResult<Value> {
    if raw.is_empty() || raw.len() > 512 * 1024 { return Err("VECTOR_SIZE"); }
    serde_json::from_slice::<Unique>(raw).map(|x| x.0).map_err(|_| "PARSE")
}
fn ensure(ok: bool, code: &'static str) -> TraceResult<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn shape(row: &Value, fields: &[&str]) -> TraceResult<()> {
    let m = row.as_object().ok_or("SHAPE")?;
    ensure(m.len() == fields.len() && fields.iter().all(|k| m.contains_key(*k)), "SHAPE")
}
fn tick(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty() || s.len() > 19 || (s.len()>1 && s.starts_with('0')) ||
        !s.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let n: u64 = s.parse().ok()?;
    (n <= TICK_MAX).then_some(n)
}
fn positive(v: &Value, cap: u64) -> Option<u64> {
    v.as_u64().filter(|n| *n > 0 && *n <= cap)
}
fn unhex(v: &Value) -> Option<Vec<u8>> {
    let s = v.as_str()?.as_bytes();
    if s.len() > BYTE_MAX as usize * 2 || s.len() % 2 != 0 { return None; }
    fn nibble(b: u8) -> Option<u8> {
        match b { b'0'..=b'9' => Some(b-b'0'), b'a'..=b'f' => Some(b-b'a'+10), _=>None }
    }
    s.chunks_exact(2).map(|p| Some(nibble(p[0])? * 16 + nibble(p[1])?)).collect()
}
fn hex(raw: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(raw.len()*2);
    for b in raw { result.push(HEX[(b>>4) as usize] as char); result.push(HEX[(b&15) as usize] as char); }
    result
}
fn steps(v: &Value) -> TraceResult<&Vec<Value>> {
    let s = v.as_array().ok_or("TRACE_LIMIT")?;
    ensure(s.len() <= STEP_MAX,"TRACE_LIMIT")?;
    Ok(s)
}
fn io_outcome(status: &str, reading: bool, count: u64, attempts: u64, bytes: &[u8]) -> Value {
    let (effect, disposition) = match (attempts, status=="OK", reading) {
        (0,_,_) => ("NO_IO","NOT_USED"),
        (_,true,true) => ("LOCAL_READ_COMPLETE","OWNER_FRAMING_REQUIRED"),
        (_,true,false) => ("LOCAL_WRITE_COMPLETE","OWNER_FRAMING_REQUIRED"),
        (_,false,true) => ("READ_CONSUMPTION_POSSIBLE","OWNER_REVIEW_OR_CLOSE"),
        (_,false,false) => ("WRITE_DELIVERY_POSSIBLE","OWNER_REVIEW_OR_CLOSE"),
    };
    json!({"status":status,"confirmed":count,"attempts":attempts,
        "data_hex": if reading && status=="OK" { json!(hex(bytes)) } else { Value::Null },
        "stream_effect":effect,"connection_disposition":disposition})
}
fn io_trace(q: &Value, trace: &Value) -> TraceResult<Value> {
    shape(q,&["operation","size","limit","start_ns","deadline_ns","data_hex"])?;
    let events=steps(trace)?;
    let reading=match q["operation"].as_str() {Some("READ")=>true,Some("WRITE")=>false,_=>return Err("OPERATION")};
    let size=positive(&q["limit"],BYTE_MAX).and_then(|limit| positive(&q["size"],limit));
    let payload_valid=match (reading,size) {
        (true,Some(_)) => q["data_hex"].is_null(),
        (false,Some(n)) => unhex(&q["data_hex"]).map(|raw| raw.len() as u64)==Some(n),
        _=>false,
    };
    let clocks=tick(&q["start_ns"]).zip(tick(&q["deadline_ns"]));
    let initial=if !payload_valid {Some("INVALID_INPUT")}
        else {match clocks {None=>Some("CLOCK_INVALID"),Some((a,b)) if a>=b=>Some("DEADLINE_EXPIRED"),_=>None}};
    if let Some(code)=initial {
        ensure(events.is_empty(),"EXTRA_STEPS")?;
        return Ok(io_outcome(code,reading,0,0,&[]));
    }
    let size=size.ok_or("INVALID_INPUT")?;
    let (mut last,end)=clocks.ok_or("CLOCK_INVALID")?;
    let mut count=0; let mut attempts=0; let mut bytes=Vec::new();
    for (i,e) in events.iter().enumerate() {
        shape(e,&["before_ns","after_ns","event","value"])?;
        let before=tick(&e["before_ns"]);
        let action=e["event"].as_str().ok_or("EVENT")?;
        let mut outcome=None;
        match before {
            Some(now) if now>=last && now<end => {
                attempts+=1;
                outcome=match action {
                    "PROGRESS" if reading => match unhex(&e["value"]) {
                        Some(chunk) if !chunk.is_empty() && chunk.len() as u64<=size-count => {
                            count+=chunk.len() as u64; bytes.extend(chunk); None
                        }, _=>Some("IO_CONTRACT"),
                    },
                    "PROGRESS" => match e["value"].as_u64() {
                        Some(0)=>Some("NO_PROGRESS"),
                        Some(n) if n<=size-count=>{count+=n;None},
                        _=>Some("IO_CONTRACT"),
                    },
                    "EOF"|"ERROR"|"TIMEOUT"|"INTERRUPTED" => {
                        ensure(e["value"].is_null(),"EVENT_VALUE")?;
                        Some(match action {
                            "EOF" if reading=>"TRUNCATED", "EOF"=>"IO_CONTRACT",
                            "ERROR"=>"IO_ERROR","TIMEOUT"=>"DEADLINE_EXPIRED",_=>"INTERRUPTED",
                        })
                    },
                    _=>return Err("EVENT"),
                };
                match tick(&e["after_ns"]) {
                    None => outcome=Some("CLOCK_INVALID"),
                    Some(after) if after<now=>outcome=Some("CLOCK_INVALID"),
                    Some(after) if after>=end=>outcome=Some("DEADLINE_EXPIRED"),
                    Some(after)=>last=after,
                }
                if outcome.is_none() && count==size {outcome=Some("OK");}
            },
            _=>{
                ensure(action=="NONE" && e["after_ns"].is_null() && e["value"].is_null(),"UNEXPECTED_IO")?;
                outcome=Some(match before {Some(n) if n>=last=>"DEADLINE_EXPIRED",_=>"CLOCK_INVALID"});
            }
        }
        if let Some(code)=outcome {
            ensure(i+1==events.len(),"EXTRA_STEPS")?;
            return Ok(io_outcome(code,reading,count,attempts,&bytes));
        }
    }
    Err("INCOMPLETE_TRACE")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Create, Check, Write, FileSync, Replace, DirSync, Return, Cleanup }
impl Phase {
    fn label(self)->&'static str {
        match self {Self::Create=>"CREATE",Self::Check=>"CHECK",Self::Write=>"WRITE",
            Self::FileSync=>"FILE_SYNC",Self::Replace=>"REPLACE",Self::DirSync=>"DIR_SYNC",
            Self::Return=>"RETURN",Self::Cleanup=>"CLEANUP"}
    }
}
const OLD: &str="UNCHANGED_BY_OPERATION";
const UNKNOWN: &str="REPLACE_OUTCOME_UNKNOWN";
const UNSYNCED: &str="REPLACED_DURABILITY_UNKNOWN";
const SYNCED: &str="LOCAL_SYNCED";
const OWNED: &str="OWNED_STAGE_REVIEW";
fn file_outcome(status:&str,target:&str,stage:&str,receipt:bool)->Value {
    let recovery=if receipt {"OWNER_READBACK_REQUIRED"}
        else if matches!(status,"INVALID_INPUT"|"PREFLIGHT_DENIED") {"NO_EFFECT_FROM_LEAF"}
        else {"OWNER_RECONCILE"};
    json!({"status":status,"target":target,"stage":stage,"local_sync_receipt":receipt,"recovery":recovery})
}
fn file_trace(q:&Value,trace:&Value)->TraceResult<Value> {
    let preflight=["owner_verified","private_directory","exclusive_owner","target_verified","expected_state_matches"];
    shape(q,&["data_hex","limit","owner_verified","private_directory","exclusive_owner","target_verified","expected_state_matches"])?;
    let events=steps(trace)?;
    let size=unhex(&q["data_hex"]).map(|v|v.len() as u64)
        .zip(positive(&q["limit"],BYTE_MAX)).and_then(|(n,cap)|(n>0 && n<=cap).then_some(n));
    let initial=if size.is_none(){Some("INVALID_INPUT")}
        else if !preflight.iter().all(|k|q[*k].as_bool()==Some(true)){Some("PREFLIGHT_DENIED")}
        else {None};
    if let Some(code)=initial {
        ensure(events.is_empty(),"EXTRA_STEPS")?;
        return Ok(file_outcome(code,OLD,"NONE",false));
    }
    let size=size.ok_or("INVALID_INPUT")?;
    let mut phase=Phase::Create; let mut target=OLD; let mut stage="NONE"; let mut done=0;
    let mut primary:Option<&str>=None;
    for (i,s) in events.iter().enumerate(){
        shape(s,&["phase","event","count"])?;
        ensure(s["phase"].as_str()==Some(phase.label()),"PHASE_ORDER")?;
        let event=s["event"].as_str().ok_or("EVENT")?;
        ensure(matches!(event,"OK"|"ERROR"|"CRASH"|"EXISTS") && (event!="EXISTS"||phase==Phase::Create),"EVENT")?;
        ensure((phase==Phase::Write&&event=="OK")||s["count"].is_null(),"EVENT_VALUE")?;
        let final_step=i+1==events.len();
        if phase==Phase::Cleanup {
            ensure(primary.is_some() && stage==OWNED && target==OLD,"UNSAFE_CLEANUP")?;
            ensure(final_step,"EXTRA_STEPS")?;
            return Ok(if event=="CRASH" {file_outcome("NO_RESULT",target,"MAY_EXIST_UNKNOWN",false)}
                else {file_outcome(primary.ok_or("UNSAFE_CLEANUP")?,target,if event=="OK"{"CLEANED"}else{stage},false)});
        }
        if phase==Phase::Return {
            ensure(final_step,"EXTRA_STEPS")?;
            return Ok(file_outcome(match event{"OK"=>"OK","ERROR"=>"RETURN_FAILED",_=>"NO_RESULT"},target,stage,event=="OK"));
        }
        let failure=match phase {
            Phase::Create=> {
                if event=="OK"{stage="OWNED_UNVERIFIED";phase=Phase::Check;None}
                else {stage=if event=="EXISTS"{"COLLISION_UNTOUCHED"}else{"MAY_EXIST_UNKNOWN"};
                    Some(if event=="EXISTS"{"STAGE_COLLISION"}else{"STAGE_CREATE_FAILED"})}
            },
            Phase::Check=>if event=="OK"{stage=OWNED;phase=Phase::Write;None}else{Some("STAGE_CHECK_FAILED")},
            Phase::Write=>if event=="OK"{
                match positive(&s["count"],size-done){
                    Some(n)=>{done+=n;if done==size{phase=Phase::FileSync;}None},
                    None=>Some("STAGE_WRITE_FAILED"),
                }
            }else{Some("STAGE_WRITE_FAILED")},
            Phase::FileSync=>if event=="OK"{phase=Phase::Replace;None}else{Some("FILE_SYNC_FAILED")},
            Phase::Replace=>if event=="OK"{target=UNSYNCED;stage="CONSUMED";phase=Phase::DirSync;None}
                else{target=UNKNOWN;stage="MAY_EXIST_UNKNOWN";Some("REPLACE_FAILED")},
            Phase::DirSync=>if event=="OK"{target=SYNCED;phase=Phase::Return;None}else{Some("DIR_SYNC_FAILED")},
            _=>return Err("PHASE_ORDER"),
        };
        if let Some(code)=failure {
            let code=if event=="CRASH"{"NO_RESULT"}else{code};
            if final_step {return Ok(file_outcome(code,target,stage,false));}
            ensure(code!="NO_RESULT" && target==OLD && stage==OWNED,"EXTRA_STEPS")?;
            primary=Some(code);phase=Phase::Cleanup;
        }
    }
    Err("INCOMPLETE_TRACE")
}
fn fixture(name:&str)->Value {
    let root=PathBuf::from(std::env::var_os("RGD_PORTABLE_ROOT").expect("test fixture root"));
    load(&std::fs::read(root.join("docs").join(name)).expect("fixture bytes")).expect("strict fixture")
}
fn result_of(kind:&str,row:&Value)->Value {
    match match kind {"IO"=>io_trace(&row["request"],&row["steps"]),"FILE"=>file_trace(&row["request"],&row["steps"]),_=>Err("KIND")} {
        Ok(v)=>v,Err(code)=>json!({"error":code}),
    }
}
fn check_row(kind:&str,row:&Value){
    let result=result_of(kind,row);
    let id=row["id"].as_str().expect("id");
    assert_eq!(result,row["expected"],"{id} Rust result differs from declared expectation");
    println!("XL_ROW {}",json!({"id":id,"result":result}));
}
#[test]
fn frozen_vectors() {
    let doc=fixture("portable-leaf-vectors-2026-12-01.json");
    for (group,kind,count) in [("io_vectors","IO",34),("file_vectors","FILE",30)] {
        let rows=doc[group].as_array().expect("rows");
        assert_eq!(rows.len(),count);
        for (i,row) in rows.iter().enumerate(){
            assert_eq!(row["id"],json!(format!("{kind}-{:02}",i+1)));
            check_row(kind,row);
        }
    }
}
#[test]
fn supplemental_vectors() {
    let doc=fixture("cross-language-leaf-vectors-2026-12-06.json");
    let rows=doc["cases"].as_array().expect("rows");
    assert_eq!(rows.len(),16);
    for (i,row) in rows.iter().enumerate(){
        assert_eq!(row["id"],json!(format!("XL-{:02}",i+1)));
        check_row(row["kind"].as_str().expect("kind"),row);
    }
}
#[test]
fn strict_parser_and_size_guards(){
    assert!(load(br#"{"a":{"x":1,"x":2}}"#).is_err());
    assert!(load(br#"{"x":NaN}"#).is_err());
    assert!(load(br#"{"x":Infinity}"#).is_err());
    assert!(load(b"\xff").is_err());
    assert!(load(br#"{"x":1} {"x":2}"#).is_err());
    assert_eq!(load(&vec![b' ';512*1024+1]),Err("VECTOR_SIZE"));
    assert_eq!(load(br#"{"x":true,"y":1.5}"#).unwrap(),json!({"x":true,"y":1.5}));
}
