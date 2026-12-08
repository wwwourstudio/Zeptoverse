//! The browser half of Zeptoverse: the service's own signing, fingerprint and wire code, exposed
//! to JavaScript through a tiny C ABI (no wasm-bindgen).
//!
//! Protocol: JS copies a JSON request into memory from `zv_alloc`, calls a function with
//! (ptr, len), and reads the JSON result from `zv_out_ptr` / `zv_out_len`. Every function returns
//! 0 on success or 1 with an error message as the result. The private key arrives with each call
//! and is never stored here.
//!
//! The only `unsafe` is the pointer handoff in `input` and `zv_free`; everything else is safe Rust.

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::cell::RefCell;
use zeptoverse::crypto::{msg_bytes, sign, Deployment, Ed25519Auth, Sig};
use zeptoverse::engine::{self, Auth, Config, Event, N};
use zeptoverse::wire::{event_from_json, event_to_json, num};

struct Loaded {
    deployment: Deployment,
    cfg: Config,
    auth: Ed25519Auth,
}

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static DEP: RefCell<Option<Loaded>> = const { RefCell::new(None) };
}

/* ---------- memory ---------- */

#[no_mangle]
pub extern "C" fn zv_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` and `len` must come from one `zv_alloc` call, freed once.
#[no_mangle]
pub unsafe extern "C" fn zv_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

#[no_mangle]
pub extern "C" fn zv_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn zv_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

fn input(ptr: *const u8, len: usize) -> Result<Value, String> {
    // SAFETY: JS passes a buffer it obtained from zv_alloc(len) and filled with len bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    serde_json::from_slice(bytes).map_err(|e| format!("bad JSON: {e}"))
}

fn finish(r: Result<Value, String>) -> i32 {
    let (code, v) = match r {
        Ok(v) => (0, v),
        Err(e) => (1, json!({ "error": e })),
    };
    OUT.with(|o| *o.borrow_mut() = serde_json::to_vec(&v).unwrap());
    code
}

fn with_dep<T>(f: impl FnOnce(&Loaded) -> Result<T, String>) -> Result<T, String> {
    DEP.with(|d| match &*d.borrow() {
        Some(l) => f(l),
        None => Err("no deployment loaded".into()),
    })
}

fn seed_key(v: &Value) -> Result<SigningKey, String> {
    let s = v.get("seed").and_then(|x| x.as_str()).ok_or("missing seed")?;
    let b = hex::decode(s.trim()).map_err(|_| "seed must be hex")?;
    let a: [u8; 32] = b.try_into().map_err(|_| "seed must be 32 bytes")?;
    Ok(SigningKey::from_bytes(&a))
}

/* ---------- functions ---------- */

/// Load and check a deployment (same rules as the server: one id, one role, one key; at least
/// two approvers; distinct accounts). Returns its fingerprint.
#[no_mangle]
pub extern "C" fn zv_load_deployment(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let deployment: Deployment = serde_json::from_value(v).map_err(|e| format!("deployment: {e}"))?;
        let cfg = deployment.config()?;
        let auth = deployment.auth()?;
        let fp = format!("{:032x}", cfg.fingerprint);
        let accounts: Vec<String> = cfg.accounts.iter().map(|a| a.to_string()).collect();
        let approvers: Vec<String> = cfg.approvers.iter().map(|a| a.to_string()).collect();
        let clock = cfg.clock_key.to_string();
        DEP.with(|d| *d.borrow_mut() = Some(Loaded { deployment, cfg, auth }));
        Ok(json!({ "fingerprint": fp, "accounts": accounts, "approvers": approvers, "clock": clock }))
    })())
}

/// `{seed}` → `{publicKey}`.
#[no_mangle]
pub extern "C" fn zv_public_key(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let k = seed_key(&input(ptr, len)?)?;
        Ok(json!({ "publicKey": hex::encode(k.verifying_key().to_bytes()) }))
    })())
}

/// Sign a request as `signer`, refusing unless the seed is the key the deployment lists for
/// that id, and the id is allowed to sign that kind of request.
///   {seed, signer, request: {t:"submit", payer, payee, amount, nonce}}       → event
///   {seed, signer, request: {t:"cancel", id}}                                → event
///   {seed, signer, request: {t:"tick", time}}                                → event
///   {seed, signer, request: {t:"approve-freeze"|"approve-release", account, epoch}} → approval
#[no_mangle]
pub extern "C" fn zv_sign(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let key = seed_key(&v)?;
        let signer = num(&v, "signer")?;
        let req = v.get("request").ok_or("missing request")?;
        let t = req.get("t").and_then(|x| x.as_str()).ok_or("request needs t")?;
        with_dep(|l| {
            match l.auth.keys.get(&signer) {
                Some(pk) if *pk == key.verifying_key() => {}
                Some(_) => return Err(format!("this key is not the one the deployment lists for id {signer}")),
                None => return Err(format!("id {signer} is not in the deployment")),
            }
            let c = &l.cfg;
            let zero = "0".repeat(128);
            let with_dummy = |mut r: Value| {
                r["sig"] = json!(zero);
                event_from_json(&r)
            };
            match t {
                "submit" => {
                    let Event::Submit { payer, payee, amount, nonce, .. } = with_dummy(req.clone())? else { unreachable!() };
                    if signer != payer {
                        return Err("only the payer can sign a transfer".into());
                    }
                    let sig = sign(&key, &engine::pay_msg(c, payer, payee, amount, nonce));
                    Ok(event_to_json(&Event::Submit { payer, payee, amount, nonce, sig }))
                }
                "cancel" => {
                    let Event::Cancel { id, .. } = with_dummy(req.clone())? else { unreachable!() };
                    Ok(event_to_json(&Event::Cancel { id, sig: sign(&key, &engine::cancel_msg(c, id)) }))
                }
                "tick" => {
                    let Event::Tick { time, .. } = with_dummy(req.clone())? else { unreachable!() };
                    if signer != c.clock_key {
                        return Err("only the clock key can sign a tick".into());
                    }
                    Ok(event_to_json(&Event::Tick { time, sig: sign(&key, &engine::tick_msg(c, time)) }))
                }
                "approve-freeze" | "approve-release" => {
                    if !c.approvers.contains(&signer) {
                        return Err(format!("id {signer} is not a configured approver"));
                    }
                    let (account, epoch) = (num(req, "account")?, num(req, "epoch")?);
                    let msg = if t == "approve-freeze" { engine::freeze_msg(c, account, epoch) } else { engine::rel_msg(c, account, epoch) };
                    Ok(json!({ "approver": signer.to_string(), "sig": hex::encode(sign(&key, &msg).0) }))
                }
                other => Err(format!("unknown request type {other}")),
            }
        })
    })())
}

/// Check the signatures in an event against the deployment's keys, without a server.
///   {event}                    submit, tick, settle
///   {event, payer}             cancel (the signer must be the transfer's payer)
///   {event, epoch}             freeze / release (approvals are bound to the account's epoch)
#[no_mangle]
pub extern "C" fn zv_verify(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let ev = event_from_json(v.get("event").ok_or("missing event")?)?;
        with_dep(|l| {
            let (a, c) = (&l.auth, &l.cfg);
            let ok = |pk: N, m: &[N], s: &Sig| a.verify(pk, m, s);
            Ok(match &ev {
                Event::Submit { payer, payee, amount, nonce, sig } => {
                    json!({ "valid": ok(*payer, &engine::pay_msg(c, *payer, *payee, *amount, *nonce), sig), "signer": payer.to_string() })
                }
                Event::Tick { time, sig } => json!({ "valid": ok(c.clock_key, &engine::tick_msg(c, *time), sig) }),
                Event::Settle { .. } => json!({ "valid": true, "note": "settle is unsigned by design: anyone may trigger it" }),
                Event::Cancel { id, sig } => {
                    let payer = num(&v, "payer")?;
                    json!({ "valid": ok(payer, &engine::cancel_msg(c, *id), sig) })
                }
                Event::Freeze { key, approvals } | Event::Release { key, approvals } => {
                    let epoch = num(&v, "epoch")?;
                    let msg = if matches!(ev, Event::Freeze { .. }) { engine::freeze_msg(c, *key, epoch) } else { engine::rel_msg(c, *key, epoch) };
                    let good: Vec<N> = engine::verified_by(a, &msg, approvals).into_iter().filter(|x| c.approvers.contains(x)).collect();
                    json!({
                        "valid": engine::two_approve(&c.approvers, &good),
                        "approvers": good.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
                    })
                }
            })
        })
    })())
}

/// The exact bytes Zeptoverse signs for a message (for audits and other implementations).
#[no_mangle]
pub extern "C" fn zv_message_bytes(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let msg: Result<Vec<N>, String> = v
            .get("message")
            .and_then(|m| m.as_array())
            .ok_or("message must be a list")?
            .iter()
            .map(|x| x.as_str().ok_or("numbers as strings".to_string()).and_then(|s| s.parse::<N>().map_err(|e| e.to_string())))
            .collect();
        let _ = with_dep(|l| Ok(l.deployment.salt)); // keep the deployment check uniform
        Ok(json!({ "hex": hex::encode(msg_bytes(&msg?)) }))
    })())
}
