//! Replays traces exported by the Lean model (`lean/Conformance.lean`) and requires the Rust
//! engine to reach the identical state after every single step.
//!
//! Generate:  cd lean && lake env lean --run Conformance.lean 300 200 ../vectors.jsonl
//! Run:       ZV_VECTORS=../vectors.jsonl cargo test --release --test conformance

use serde_json::{json, Value};
use zeptoverse::engine::*;

fn n(v: &Value) -> N {
    match v {
        Value::Number(x) => x.to_string().parse().unwrap(),
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}
fn ns(v: &Value) -> Vec<N> {
    v.as_array().unwrap().iter().map(n).collect()
}
fn sig(v: &Value) -> DemoSig {
    let a = v.as_array().unwrap();
    (n(&a[0]), ns(&a[1]))
}
fn approvals(v: &Value) -> Vec<(N, DemoSig)> {
    v.as_array().unwrap().iter().map(|x| (n(&x[0]), sig(&x[1]))).collect()
}

fn event(v: &Value) -> Event<DemoSig> {
    match v["t"].as_str().unwrap() {
        "submit" => Event::Submit {
            payer: n(&v["payer"]),
            payee: n(&v["payee"]),
            amount: n(&v["amount"]),
            nonce: n(&v["nonce"]),
            sig: sig(&v["sig"]),
        },
        "cancel" => Event::Cancel { id: n(&v["id"]), sig: sig(&v["sig"]) },
        "settle" => Event::Settle { id: n(&v["id"]) },
        "freeze" => Event::Freeze { key: n(&v["key"]), approvals: approvals(&v["approvals"]) },
        "release" => Event::Release { key: n(&v["key"]), approvals: approvals(&v["approvals"]) },
        "tick" => Event::Tick { time: n(&v["time"]), sig: sig(&v["sig"]) },
        "advise" => Event::Advise { id: n(&v["id"]), extra: n(&v["extra"]), sig: sig(&v["sig"]) },
        "open" => Event::Open {
            id: n(&v["id"]),
            key: vec![],
            sig: sig(&v["sig"]),
            approver: n(&v["approver"]),
            approval: sig(&v["approval"]),
        },
        t => panic!("unknown event {t}"),
    }
}

fn jsig(s: &DemoSig) -> Value {
    json!([s.0.to_string(), s.1.iter().map(|x| x.to_string()).collect::<Vec<_>>()])
}
fn jentry(e: &Entry<DemoSig>) -> Value {
    json!([e.id.to_string(), e.payer.to_string(), e.payee.to_string(), e.amount.to_string(),
           e.nonce.to_string(), jsig(&e.sig), e.submitted_at.to_string(), e.hold.to_string()])
}

/// The Rust state in the same shape as Lean's `jstate`, numbers as strings. Maps are exported over
/// the state's accounts (genesis, then opened); `with_accounts` adds the list itself, for traces
/// from the Lean model that has opening (older traces have neither).
fn jstate(s: &State<DemoSig>, with_accounts: bool) -> Value {
    let acc = &s.accounts;
    let m = |f: &NatMap| acc.iter().map(|k| f.get(*k).to_string()).collect::<Vec<_>>();
    let st = |v: &Vec<N>| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut v = json!({
        "now": s.now.to_string(), "nextId": s.next_id.to_string(), "supply": s.supply.to_string(),
        "bal": m(&s.bal), "lastNonce": m(&s.last_nonce), "captures": m(&s.captures),
        "queue": s.queue.iter().map(jentry).collect::<Vec<_>>(),
        "settled": s.settled.iter().map(|x| json!([jentry(&x.0), x.1.to_string()])).collect::<Vec<_>>(),
        "recent": s.recent.iter().map(|r| json!([r.0.to_string(), r.1.to_string(), r.2.to_string()])).collect::<Vec<_>>(),
        "cancelled": s.cancelled.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "frozen": st(&s.frozen),
        "tempFrozen": s.temp_frozen.iter().map(|x| json!([x.0.to_string(), x.1.to_string()])).collect::<Vec<_>>(),
        "tempUsed": st(&s.temp_used),
        "advice": s.queue.iter().map(|e| json!([e.id.to_string(), s.advice_hold(e.id).to_string(), if s.advice.contains_key(&e.id) { "1" } else { "0" }])).collect::<Vec<_>>(),
    });
    if with_accounts {
        v["accounts"] = json!(st(&s.accounts));
    }
    v
}

/// Lean's numbers → strings, so both sides compare exactly regardless of size.
fn normalize(v: &Value) -> Value {
    match v {
        Value::Number(x) => Value::String(x.to_string()),
        Value::Array(a) => Value::Array(a.iter().map(normalize).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), normalize(x))).collect()),
        x => x.clone(),
    }
}

#[test]
fn rust_matches_lean_on_every_step() {
    let path = std::env::var("ZV_VECTORS").unwrap_or_else(|_| "tests/vectors-small.jsonl".into());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut lines = text.lines();
    let h: Value = serde_json::from_str(lines.next().unwrap()).unwrap();

    let mut cfg = Config {
        salt: n(&h["salt"]),
        accounts: ns(&h["accounts"]),
        approvers: ns(&h["approvers"]),
        clock_key: n(&h["clockKey"]),
        max_queued: n(&h["maxQueued"]),
        window_len: n(&h["windowLen"]),
        freeze_len: n(&h["freezeLen"]),
        advisor_key: n(&h["advisorKey"]),
        max_advice: n(&h["maxAdvice"]),
        // Traces from before opening have no maxAccounts: 0, opening off, same hash as before.
        max_accounts: h.get("maxAccounts").map_or(0, n),
        // Traces from before groups have none: one group for everyone, same hash as before.
        groups: h.get("groups").map_or(vec![], |g| g.as_array().unwrap().iter().map(|x| (n(&x[0]), n(&x[1]))).collect()),
        fingerprint: 0,
    };
    cfg.validate().unwrap();
    cfg.fingerprint = toy_hash(&cfg.hash_input());
    assert_eq!(cfg.fingerprint, n(&h["fingerprint"]), "configHash differs from Lean");

    let mut bal = NatMap::default();
    for (k, b) in cfg.accounts.iter().zip(ns(&h["genesis"]["bal"])) {
        bal.set(*k, b);
    }
    let g0: State<DemoSig> = State::genesis(cfg, bal).unwrap();
    let with_accounts = h["genesis"].get("accounts").is_some();
    assert_eq!(jstate(&g0, with_accounts), normalize(&h["genesis"]), "genesis differs");

    let (mut s, mut steps, mut storms, mut accepted, mut opened, mut invisible) = (g0.clone(), 0u64, 0u64, 0u64, 0u64, 0u64);
    for (i, l) in lines.enumerate() {
        let v: Value = serde_json::from_str(l).unwrap();
        if v.get("storm").is_some() {
            s = g0.clone();
            storms += 1;
            continue;
        }
        let before = s.clone();
        let ev = event(&v["event"]);
        let ok = s.apply(&DemoAuth, &ev);
        let want = normalize(&v["state"]);
        let got = jstate(&s, with_accounts);
        if got != want {
            panic!("line {}: Rust and Lean disagree after {:?}\n rust: {}\n lean: {}", i + 2, ev, got, want);
        }
        // `apply` reports acceptance exactly when Lean's step changed the state. One change isn't
        // visible in the export: a release of a key that isn't an account only bumps that key's
        // epoch (`captures`), which is exported for accounts only. It's still checked later: if
        // the key is opened, its epoch is exported from then on.
        let hidden = matches!(&ev, Event::Release { key, .. } if !before.is_account(*key));
        if hidden {
            invisible += 1;
        } else {
            assert_eq!(ok, jstate(&before, with_accounts) != want, "line {}: acceptance flag wrong", i + 2);
        }
        accepted += ok as u64;
        opened += (ok && matches!(ev, Event::Open { .. })) as u64;
        steps += 1;
    }
    assert!(steps > 0);
    eprintln!("conformance: {storms} storms, {steps} steps, {accepted} accepted ({opened} opens; {invisible} releases of non-accounts, state-checked only) — Rust == Lean at every step");
}
