//! The JSON wire format for events. Numbers are decimal strings (JSON numbers up to 2^64 are
//! accepted too), so 128-bit values survive JavaScript and every JSON library intact.

use crate::crypto::Sig;
use crate::engine::{Event, N};
use serde_json::{json, Map, Value};

/// A non-negative integer field: a decimal string (any size up to 2^128-1) or a JSON number up to 2^64.
pub fn num(v: &Value, field: &str) -> Result<N, String> {
    match v.get(field) {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| format!("{field}: out of range (max 2^128-1)"))
        }
        Some(Value::Number(n)) => n.as_u64().map(|x| x as N).ok_or(format!("{field}: must be a non-negative integer")),
        Some(_) => Err(format!("{field}: must be a non-negative integer or decimal string")),
        None => Err(format!("missing field {field}")),
    }
}

fn sig(v: &Value) -> Result<Sig, String> {
    Sig::from_hex(v.as_str().ok_or("sig must be a hex string")?)
}

fn approvals(v: &Value) -> Result<Vec<(N, Sig)>, String> {
    let a = v.get("approvals").and_then(|x| x.as_array()).ok_or("approvals must be a list")?;
    a.iter()
        .map(|x| {
            let id = num(x, "approver")?;
            Ok((id, sig(x.get("sig").ok_or("approval needs sig")?)?))
        })
        .collect()
}

const FIELDS: &[(&str, &[&str])] = &[
    ("submit", &["t", "payer", "payee", "amount", "nonce", "sig"]),
    ("cancel", &["t", "id", "sig"]),
    ("settle", &["t", "id"]),
    ("freeze", &["t", "key", "approvals"]),
    ("release", &["t", "key", "approvals"]),
    ("tick", &["t", "time", "sig"]),
    ("advise", &["t", "key", "extra", "sig"]),
];

pub fn event_from_json(v: &Value) -> Result<Event<Sig>, String> {
    let obj: &Map<String, Value> = v.as_object().ok_or("event must be a JSON object")?;
    let t = obj.get("t").and_then(|x| x.as_str()).ok_or("missing event type t")?;
    let allowed = FIELDS.iter().find(|f| f.0 == t).ok_or(format!("unknown event type {t}"))?.1;
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("unexpected field {k}"));
    }
    let g = |k: &str| v.get(k).ok_or(format!("missing field {k}"));
    Ok(match t {
        "submit" => Event::Submit {
            payer: num(v, "payer")?,
            payee: num(v, "payee")?,
            amount: num(v, "amount")?,
            nonce: num(v, "nonce")?,
            sig: sig(g("sig")?)?,
        },
        "cancel" => Event::Cancel { id: num(v, "id")?, sig: sig(g("sig")?)? },
        "settle" => Event::Settle { id: num(v, "id")? },
        "freeze" => Event::Freeze { key: num(v, "key")?, approvals: approvals(v)? },
        "release" => Event::Release { key: num(v, "key")?, approvals: approvals(v)? },
        "advise" => Event::Advise { key: num(v, "key")?, extra: num(v, "extra")?, sig: sig(g("sig")?)? },
        _ => Event::Tick { time: num(v, "time")?, sig: sig(g("sig")?)? },
    })
}

fn s(n: N) -> String {
    n.to_string()
}
fn h(x: &Sig) -> String {
    x.to_hex()
}
fn apps(a: &[(N, Sig)]) -> Vec<Value> {
    a.iter().map(|(id, x)| json!({ "approver": s(*id), "sig": h(x) })).collect()
}

/// Canonical form: fixed field order, numbers as strings. The log hashes this exact text.
pub fn event_to_json(e: &Event<Sig>) -> Value {
    match e {
        Event::Submit { payer, payee, amount, nonce, sig } => json!({
            "t": "submit", "payer": s(*payer), "payee": s(*payee), "amount": s(*amount), "nonce": s(*nonce), "sig": h(sig) }),
        Event::Cancel { id, sig } => json!({ "t": "cancel", "id": s(*id), "sig": h(sig) }),
        Event::Settle { id } => json!({ "t": "settle", "id": s(*id) }),
        Event::Freeze { key, approvals } => json!({ "t": "freeze", "key": s(*key), "approvals": apps(approvals) }),
        Event::Release { key, approvals } => json!({ "t": "release", "key": s(*key), "approvals": apps(approvals) }),
        Event::Tick { time, sig } => json!({ "t": "tick", "time": s(*time), "sig": h(sig) }),
        Event::Advise { key, extra, sig } => json!({ "t": "advise", "key": s(*key), "extra": s(*extra), "sig": h(sig) }),
    }
}

pub fn approval_json(approver: N, sig: &Sig) -> Value {
    json!({ "approver": s(approver), "sig": h(sig) })
}
