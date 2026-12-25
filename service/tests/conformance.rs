//! Replays traces exported by the Lean model (`Conformance.lean`) and requires the Rust
//! engine to reach the identical state after every single step.
//!
//! Generate:  lake env lean --run Conformance.lean 300 200 vectors.jsonl
//!            lake env lean --run Conformance.lean 300 200 vectors-pq.jsonl pq     (`pqOnly` on)
//! Run:       cd service && ZV_VECTORS=../vectors.jsonl ZV_VECTORS_PQ=../vectors-pq.jsonl cargo test --release --test conformance

use serde_json::{json, Value};
use zeptoverse::{bip322, crypto::{PublicKey, SecretKey, Sig}, engine::*};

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
fn jentry<S>(e: &Entry<S>, jsig: &dyn Fn(&S) -> Value) -> Value {
    json!([e.id.to_string(), e.payer.to_string(), e.payee.to_string(), e.amount.to_string(),
           e.nonce.to_string(), jsig(&e.sig), e.submitted_at.to_string(), e.hold.to_string()])
}

/// The Rust state in the same shape as Lean's `jstate`, numbers as strings. Maps are exported over
/// the state's accounts (genesis, then opened); `with_accounts` adds the list itself, for traces
/// from the Lean model that has opening (older traces have neither).
fn jstate(s: &State<DemoSig>, with_accounts: bool) -> Value {
    jstate_with(s, with_accounts, &jsig)
}
fn jstate_with<S: Clone + PartialEq + std::fmt::Debug>(s: &State<S>, with_accounts: bool, jsig: &dyn Fn(&S) -> Value) -> Value {
    let acc = &s.accounts;
    let m = |f: &NatMap| acc.iter().map(|k| f.get(*k).to_string()).collect::<Vec<_>>();
    let st = |v: &Vec<N>| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut v = json!({
        "now": s.now.to_string(), "nextId": s.next_id.to_string(), "supply": s.supply.to_string(),
        "bal": m(&s.bal), "lastNonce": m(&s.last_nonce), "captures": m(&s.captures),
        "queue": s.queue.iter().map(|e| jentry(e, jsig)).collect::<Vec<_>>(),
        "settled": s.settled.iter().map(|x| json!([jentry(&x.0, jsig), x.1.to_string()])).collect::<Vec<_>>(),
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

/// The configuration and genesis balances in a trace file's first line.
fn header(h: &Value) -> (Config, NatMap) {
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
        // Traces from before `pqOnly` have none: off, same hash as before.
        pq_only: h.get("pqOnly").is_some_and(|b| b.as_bool().unwrap()),
        fingerprint: 0,
    };
    cfg.validate().unwrap();
    cfg.fingerprint = toy_hash(&cfg.hash_input());
    assert_eq!(cfg.fingerprint, n(&h["fingerprint"]), "configHash differs from Lean");

    let mut bal = NatMap::default();
    for (k, b) in cfg.accounts.iter().zip(ns(&h["genesis"]["bal"])) {
        bal.set(*k, b);
    }
    (cfg, bal)
}

#[test]
fn rust_matches_lean_on_every_step() {
    replay(&std::env::var("ZV_VECTORS").unwrap_or_else(|_| "tests/vectors-small.jsonl".into()), false);
}

/// The same storms where `pqOnly` is on and Mallory, approver 3 and key 444 hold classical keys.
#[test]
fn rust_matches_lean_with_post_quantum_signatures_only() {
    replay(&std::env::var("ZV_VECTORS_PQ").unwrap_or_else(|_| "tests/vectors-pq-small.jsonl".into()), true);
}

fn replay(path: &str, pq_only: bool) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut lines = text.lines();
    let h: Value = serde_json::from_str(lines.next().unwrap()).unwrap();

    let (cfg, bal) = header(&h);
    assert_eq!(cfg.pq_only, pq_only, "{path} is the other kind of trace");
    let g0: State<DemoSig> = State::genesis(cfg, bal).unwrap();
    let with_accounts = h["genesis"].get("accounts").is_some();
    assert_eq!(jstate(&g0, with_accounts), normalize(&h["genesis"]), "genesis differs");

    let (mut s, mut steps, mut storms, mut accepted, mut opened, mut invisible, mut blocked) = (g0.clone(), 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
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
        if pq_only && !ev.signatures().iter().all(|s| DemoAuth.pq(s)) {
            assert!(!ok, "line {}: a classical signature was applied", i + 2);
            // Without the setting this one would have gone through.
            let mut off = before.clone();
            off.cfg.pq_only = false;
            blocked += off.apply(&DemoAuth, &ev) as u64;
        }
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
    assert!(steps > 0 && (blocked > 0) == pq_only);
    eprintln!("conformance: {storms} storms, {steps} steps, {accepted} accepted ({opened} opens; {invisible} releases of non-accounts, state-checked only; {blocked} refused only for a classical signature) — Rust == Lean at every step");
}

/* ---------- the same traces, with real signatures ---------- */

/// The Lean model names no key types: signing is one abstract check, "did this id sign this
/// message?", and one question, "is that signature post-quantum?" (`Auth`). This stands real keys
/// behind both: ML-DSA-65, or a classical kind (Ed25519 or Bitcoin) for the ids that hold one.
/// Every signature in a trace is made for real by the key of the id that signed it, over exactly
/// what it signed (a genuine approval, a replay, someone else's), and the Rust engine must still
/// reach Lean's state after every step.
struct RealKeys {
    kind: Box<dyn Fn(N) -> Kind>,
    keys: std::cell::RefCell<std::collections::BTreeMap<N, (std::rc::Rc<RealKey>, PublicKey)>>,
}
#[derive(Clone, Copy)]
enum Kind {
    MlDsa65,
    Ed25519,
    Bitcoin,
}
enum RealKey {
    File(SecretKey),
    Bitcoin(k256::ecdsa::SigningKey, bip322::Kind),
}

impl RealKeys {
    fn key(&self, id: N) -> (std::rc::Rc<RealKey>, PublicKey) {
        self.keys.borrow_mut().entry(id).or_insert_with(|| {
            let seed = blake3::derive_key("zeptoverse test keys", &id.to_be_bytes());
            let file = |k: SecretKey| { let pk = k.public(); (RealKey::File(k), pk) };
            let (k, pk) = match (self.kind)(id) {
                Kind::MlDsa65 => file(SecretKey::MlDsa65(zeptoverse::mldsa::SecretKey::from_seed(&seed))),
                Kind::Ed25519 => file(SecretKey::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&seed)))),
                Kind::Bitcoin => {
                    let k = k256::ecdsa::SigningKey::from_slice(&seed).unwrap();
                    let kind = if id.is_multiple_of(2) { bip322::Kind::P2wpkh } else { bip322::Kind::P2tr };
                    let pk = PublicKey::Bitcoin(bip322::address_of(&k, kind));
                    (RealKey::Bitcoin(k, kind), pk)
                }
            };
            (k.into(), pk)
        }).clone()
    }
    fn sign(&self, s: &DemoSig) -> Sig {
        match &*self.key(s.0).0 {
            RealKey::File(k) => k.sign(&s.1),
            // A message no wallet would be shown (the model may sign any list of numbers): a genuine
            // signature over something else, which must be refused like the model refuses it.
            RealKey::Bitcoin(k, kind) => Sig::Bitcoin(bip322::sign(k, *kind, &s.1).unwrap_or_else(|| bip322::sign(k, *kind, &[2, 0, 0]).unwrap())),
        }
    }
    fn event(&self, e: &Event<DemoSig>) -> Event<Sig> {
        let ap = |v: &Vec<(N, DemoSig)>| v.iter().map(|(i, s)| (*i, self.sign(s))).collect::<Vec<_>>();
        match e {
            Event::Submit { payer, payee, amount, nonce, sig } => Event::Submit { payer: *payer, payee: *payee, amount: *amount, nonce: *nonce, sig: self.sign(sig) },
            Event::Cancel { id, sig } => Event::Cancel { id: *id, sig: self.sign(sig) },
            Event::Settle { id } => Event::Settle { id: *id },
            Event::Freeze { key, approvals } => Event::Freeze { key: *key, approvals: ap(approvals) },
            Event::Release { key, approvals } => Event::Release { key: *key, approvals: ap(approvals) },
            Event::Tick { time, sig } => Event::Tick { time: *time, sig: self.sign(sig) },
            Event::Advise { id, extra, sig } => Event::Advise { id: *id, extra: *extra, sig: self.sign(sig) },
            Event::Open { id, key, sig, approver, approval } => Event::Open { id: *id, key: key.clone(), sig: self.sign(sig), approver: *approver, approval: self.sign(approval) },
        }
    }
}
impl Auth for RealKeys {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Self::Sig) -> bool {
        zeptoverse::crypto::verify_key(&self.key(pk).1, msg, sig)
    }
    fn pq(&self, sig: &Sig) -> bool {
        sig.is_post_quantum()
    }
}

#[test]
fn ml_dsa_signatures_decide_as_the_model_does() {
    real_keys("tests/vectors-small.jsonl", |_| Kind::MlDsa65);
}

#[test]
fn bitcoin_signatures_decide_as_the_model_does() {
    real_keys("tests/vectors-small.jsonl", |_| Kind::Bitcoin);
}

/// The ids the trace calls classical hold real classical keys, of either kind.
#[test]
fn mixed_real_keys_decide_as_the_model_does_where_only_ml_dsa_counts() {
    let path = "tests/vectors-pq-small.jsonl";
    let text = std::fs::read_to_string(path).unwrap();
    let h: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    for kind in [Kind::Ed25519, Kind::Bitcoin] {
        let classical = ns(&h["classical"]);
        assert!(!classical.is_empty());
        real_keys(path, move |id| if classical.contains(&id) { kind } else { Kind::MlDsa65 });
    }
}

fn real_keys(path: &str, kind: impl Fn(N) -> Kind + 'static) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let h: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let (cfg, bal) = header(&h);
    let keys = RealKeys { kind: Box::new(kind), keys: Default::default() };
    let demo0: State<DemoSig> = State::genesis(cfg.clone(), bal.clone()).unwrap();
    let real0: State<Sig> = State::genesis(cfg, bal).unwrap();
    let (mut demo, mut real) = (demo0.clone(), real0.clone());
    let (mut steps, mut accepted) = (0u64, 0u64);
    for l in lines {
        let v: Value = serde_json::from_str(l).unwrap();
        if v.get("storm").is_some() {
            (demo, real) = (demo0.clone(), real0.clone());
            continue;
        }
        let ev = event(&v["event"]);
        let ok = demo.apply(&DemoAuth, &ev);
        assert_eq!(real.apply(&keys, &keys.event(&ev)), ok, "step {steps}: real keys and the model disagree on {ev:?}");
        // The model's state itself, as Lean exported it (the signatures inside it aside).
        assert_eq!(jstate(&demo, true), normalize(&v["state"]));
        assert_eq!(jstate_unsigned(&real), jstate_unsigned(&demo), "step {steps}");
        accepted += ok as u64;
        steps += 1;
    }
    assert!(accepted > 100 && steps > accepted);
    eprintln!("{path}, real keys: {steps} steps, {accepted} accepted, the same decisions and states as Lean");
}

fn jstate_unsigned<S: Clone + PartialEq + std::fmt::Debug>(s: &State<S>) -> Value {
    jstate_with(s, true, &|_| json!("signature"))
}
