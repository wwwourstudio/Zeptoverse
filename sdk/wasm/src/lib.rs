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
use zeptoverse::crypto::{msg_bytes, sign, Deployment, KeyAuth, PublicKey, Sig};
use zeptoverse::bip322;
use zeptoverse::eip712;
use zeptoverse::webauthn::{self, Assertion};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use zeptoverse::chain::Replay;
use zeptoverse::engine::{self, Auth, Config, Event, N};
use zeptoverse::wire::{event_from_json, event_to_json, num};

struct Loaded {
    deployment: Deployment,
    cfg: Config,
    auth: KeyAuth,
}

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static DEP: RefCell<Option<Loaded>> = const { RefCell::new(None) };
    static REPLAY: RefCell<Option<Replaying>> = const { RefCell::new(None) };
}

/// A log being replayed (zv_log_begin … zv_log_end), with a tally of what it held.
struct Replaying {
    r: Replay,
    kinds: std::collections::BTreeMap<&'static str, u64>,
    /// Set once a line fails: the replay stops there for good.
    failed: Option<String>,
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

/// A key from `seed` (32 bytes, hex): ML-DSA-65 where the request says `kind: "mlDsa65"`, else
/// Ed25519. The SDK's key objects say which they are, so one seed is never used as both.
enum SeedKey {
    Ed25519(Box<SigningKey>),
    MlDsa65(zeptoverse::mldsa::SecretKey),
}

impl SeedKey {
    fn public(&self) -> PublicKey {
        match self {
            SeedKey::Ed25519(k) => PublicKey::Ed25519(k.verifying_key()),
            SeedKey::MlDsa65(k) => PublicKey::MlDsa65(Box::new(*k.public())),
        }
    }
    fn sign(&self, msg: &[N]) -> Sig {
        match self {
            SeedKey::Ed25519(k) => sign(k, msg),
            SeedKey::MlDsa65(k) => k.sign(msg),
        }
    }
}

fn seed_key(v: &Value) -> Result<SeedKey, String> {
    let s = v.get("seed").and_then(|x| x.as_str()).ok_or("missing seed")?;
    let b = hex::decode(s.trim()).map_err(|_| "seed must be hex")?;
    let a: [u8; 32] = b.try_into().map_err(|_| "seed must be 32 bytes")?;
    match v.get("kind").and_then(|k| k.as_str()) {
        None => Ok(SeedKey::Ed25519(Box::new(SigningKey::from_bytes(&a)))),
        Some("mlDsa65") => Ok(SeedKey::MlDsa65(zeptoverse::mldsa::SecretKey::from_seed(&a))),
        Some(k) => Err(format!("unknown key kind {k}")),
    }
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
        let advisor = (cfg.max_advice > 0).then(|| cfg.advisor_key.to_string());
        let max_advice = cfg.max_advice.to_string();
        let wallets: Vec<String> = auth.keys.iter().filter(|(_, k)| matches!(k, PublicKey::Eth(_))).map(|(id, _)| id.to_string()).collect();
        let pq_only = cfg.pq_only;
        DEP.with(|d| *d.borrow_mut() = Some(Loaded { deployment, cfg, auth }));
        Ok(json!({ "fingerprint": fp, "accounts": accounts, "approvers": approvers, "clock": clock, "advisor": advisor, "maxAdvice": max_advice, "wallets": wallets, "pqSignaturesOnly": pq_only }))
    })())
}

/// `{seed, kind?}` → `{publicKey}`: hex, as the deployment file has it.
#[no_mangle]
pub extern "C" fn zv_public_key(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let k = seed_key(&input(ptr, len)?)?;
        Ok(json!({ "publicKey": match k.public() {
            PublicKey::MlDsa65(b) => hex::encode(&b[..]),
            PublicKey::Ed25519(b) => hex::encode(b.as_bytes()),
            _ => return Err("not a seed key".into()),
        } }))
    })())
}

/// `{key: {key}|{key:{mlDsa65}}|{ethAddress}|{bitcoinAddress}|{passkey:{publicKey,rpId,origins}}}` → `{id}`: the account id that
/// key gets when it opens an account (the same derivation as the server's).
#[no_mangle]
pub extern "C" fn zv_account_id(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let k = PublicKey::from_json(v.get("key").ok_or("missing key")?)?;
        Ok(json!({ "id": zeptoverse::crypto::account_id(&k).to_string() }))
    })())
}

/// `{key}` → `{id}`: lets this page sign for an opened account (one not in the deployment file).
/// The id is derived from the key here, never taken from the caller, so a key can only ever
/// sign for the account it opened. A key that already signs for another id is refused, as the
/// server refuses it.
#[no_mangle]
pub extern "C" fn zv_register_key(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let k = PublicKey::from_json(v.get("key").ok_or("missing key")?)?;
        let id = zeptoverse::crypto::account_id(&k);
        with_dep(|l| {
            if l.cfg.pq_only && !matches!(k, PublicKey::MlDsa65(_)) {
                return Err("this deployment takes only post-quantum (ML-DSA) keys".into());
            }
            match l.auth.get(id) {
                Some(existing) if existing.identity() == k.identity() => {}
                Some(_) => return Err(format!("id {id} already has a different key")),
                None => {
                    if let Some(r) = l.auth.open_refusal(id, &k) {
                        return Err(r.to_string());
                    }
                    l.auth.register(id, k);
                }
            }
            Ok(json!({ "id": id.to_string() }))
        })
    })())
}

/// What a signer is about to sign: the exact message, and how to turn a signature into an event
/// (or an approval). Built once, used by every kind of key, so all sign the same thing.
enum Shape {
    Submit { payer: N, payee: N, amount: N, nonce: N },
    Cancel { id: N },
    Tick { time: N },
    Advise { id: N, extra: N },
    Approval { approver: N },
    /// Opening an account: the new owner's signature (with its key), or an approver's.
    OpenOwner { id: N, key: Value },
    OpenApproval { approver: N },
}

/// An account opened after genesis isn't in the deployment file. The SDK looks for these words,
/// registers the key (which must derive exactly this id) and signs again.
fn unknown(signer: N) -> String {
    format!("id {signer} is not in the deployment (an opened account: register its key first)")
}

/// Checks that `signer` may sign this kind of request, and builds its message.
/// Requests: {t:"submit", payer, payee, amount, nonce} · {t:"cancel", id} · {t:"tick", time} ·
/// {t:"approve-freeze"|"approve-release", account, epoch}.
fn plan(l: &Loaded, signer: N, req: &Value) -> Result<(Vec<N>, Shape), String> {
    let c = &l.cfg;
    if l.auth.get(signer).is_none() {
        return Err(unknown(signer));
    }
    let t = req.get("t").and_then(|x| x.as_str()).ok_or("request needs t")?;
    let parsed = |mut r: Value| {
        r["sig"] = json!("0".repeat(128));
        event_from_json(&r)
    };
    match t {
        "submit" => {
            let Event::Submit { payer, payee, amount, nonce, .. } = parsed(req.clone())? else { unreachable!() };
            if signer != payer {
                return Err("only the payer can sign a transfer".into());
            }
            Ok((engine::pay_msg(c, payer, payee, amount, nonce), Shape::Submit { payer, payee, amount, nonce }))
        }
        "cancel" => {
            let Event::Cancel { id, .. } = parsed(req.clone())? else { unreachable!() };
            Ok((engine::cancel_msg(c, id), Shape::Cancel { id }))
        }
        "tick" => {
            let Event::Tick { time, .. } = parsed(req.clone())? else { unreachable!() };
            if signer != c.clock_key {
                return Err("only the clock key can sign a tick".into());
            }
            Ok((engine::tick_msg(c, time), Shape::Tick { time }))
        }
        "advise" => {
            if c.max_advice == 0 || signer != c.advisor_key {
                return Err("only the deployment's advisor key can sign advice".into());
            }
            let (id, extra) = (num(req, "id")?, num(req, "extra")?);
            Ok((engine::advise_msg(c, id, extra), Shape::Advise { id, extra }))
        }
        "approve-freeze" | "approve-release" => {
            if !c.approvers.contains(&signer) {
                return Err(format!("id {signer} is not a configured approver"));
            }
            let (account, epoch) = (num(req, "account")?, num(req, "epoch")?);
            let msg = if t == "approve-freeze" { engine::freeze_msg(c, account, epoch) } else { engine::rel_msg(c, account, epoch) };
            Ok((msg, Shape::Approval { approver: signer }))
        }
        "open" => {
            let id = num(req, "id")?;
            let msg = engine::open_msg(c, id);
            if signer == id {
                // The new owner: its key is known here only by `zv_register_key`, which derived
                // this id from it, so the id and the key can't disagree.
                let key = l.auth.get(id).ok_or("register the new account's key first")?;
                Ok((msg, Shape::OpenOwner { id, key: key.to_json() }))
            } else if c.approvers.contains(&signer) {
                Ok((msg, Shape::OpenApproval { approver: signer }))
            } else {
                Err(format!("id {signer} may not sign this open: only the new account itself or an approver"))
            }
        }
        other => Err(format!("unknown request type {other}")),
    }
}

fn assemble(shape: Shape, sig: Sig) -> Value {
    match shape {
        Shape::Submit { payer, payee, amount, nonce } => event_to_json(&Event::Submit { payer, payee, amount, nonce, sig }),
        Shape::Cancel { id } => event_to_json(&Event::Cancel { id, sig }),
        Shape::Tick { time } => event_to_json(&Event::Tick { time, sig }),
        Shape::Advise { id, extra } => event_to_json(&Event::Advise { id, extra, sig }),
        Shape::Approval { approver } => json!({ "approver": approver.to_string(), "sig": sig.to_hex() }),
        Shape::OpenOwner { id, key } => json!({ "t": "open", "id": id.to_string(), "key": key, "sig": sig.to_hex() }),
        Shape::OpenApproval { approver } => json!({ "approver": approver.to_string(), "approval": sig.to_hex() }),
    }
}

/// Sign with a seed (Ed25519 or ML-DSA-65), refusing unless it makes the key the deployment lists
/// for `signer`.   {seed, kind?, signer, request} → event or approval
#[no_mangle]
pub extern "C" fn zv_sign(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let key = seed_key(&v)?;
        let signer = num(&v, "signer")?;
        with_dep(|l| {
            match l.auth.get(signer) {
                Some(pk) if pk == key.public() => {}
                Some(PublicKey::Eth(_)) => return Err(format!("id {signer} signs with an Ethereum wallet, not a seed")),
                Some(PublicKey::Passkey(_)) => return Err(format!("id {signer} signs with a passkey, not a seed")),
                Some(PublicKey::Bitcoin(_)) => return Err(format!("id {signer} signs with a Bitcoin wallet, not a seed")),
                Some(_) => return Err(format!("this key is not the one the deployment lists for id {signer}")),
                None => return Err(unknown(signer)),
            }
            let (msg, shape) = plan(l, signer, v.get("request").ok_or("missing request")?)?;
            Ok(assemble(shape, key.sign(&msg)))
        })
    })())
}

/// For wallets, step 1: the EIP-712 typed data to pass to `eth_signTypedData_v4`, and the address
/// that must sign it.   {signer, request} → {typedData, address}
#[no_mangle]
pub extern "C" fn zv_typed_data(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let signer = num(&v, "signer")?;
        with_dep(|l| {
            let addr = match l.auth.get(signer) {
                Some(PublicKey::Eth(a)) => a,
                Some(_) => return Err(format!("id {signer} does not sign with an Ethereum wallet")),
                None => return Err(unknown(signer)),
            };
            let (msg, _) = plan(l, signer, v.get("request").ok_or("missing request")?)?;
            Ok(json!({ "typedData": eip712::typed_data(&msg).ok_or("no typed form")?, "address": format!("0x{}", eip712::checksum(&addr)) }))
        })
    })())
}

/// For Bitcoin wallets, step 1: the text to pass to the wallet's `signMessage` (BIP-322), and the
/// address that must sign it.   {signer, request} → {text, address}
#[no_mangle]
pub extern "C" fn zv_bitcoin_text(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let signer = num(&v, "signer")?;
        with_dep(|l| {
            let Some(PublicKey::Bitcoin(addr)) = l.auth.get(signer) else {
                return Err(format!("id {signer} does not sign with a Bitcoin wallet"));
            };
            let (msg, _) = plan(l, signer, v.get("request").ok_or("missing request")?)?;
            Ok(json!({ "text": bip322::text(&msg).ok_or("no text form")?, "address": addr.to_string() }))
        })
    })())
}

/// A Bitcoin wallet made of a raw key, for tests and tools.
///   {secret, type: "p2wpkh"|"p2tr"} → {address}; with {message} also {signature} (as wallets return it)
#[no_mangle]
pub extern "C" fn zv_bitcoin_key(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let b = hex::decode(v.get("secret").and_then(|x| x.as_str()).ok_or("missing secret")?).map_err(|_| "the secret key must be hex")?;
        let key = k256::ecdsa::SigningKey::from_slice(&b).map_err(|_| "not a secp256k1 secret key")?;
        let kind = match v.get("type").and_then(|x| x.as_str()) {
            Some("p2wpkh") => bip322::Kind::P2wpkh,
            Some("p2tr") => bip322::Kind::P2tr,
            _ => return Err("type must be p2wpkh or p2tr".into()),
        };
        let mut out = json!({ "address": bip322::address_of(&key, kind).to_string() });
        if let Some(m) = v.get("message").and_then(|x| x.as_str()) {
            out["signature"] = json!(bip322::sign_bytes(&key, kind, m.as_bytes()).ok_or("can't sign this")?.to_string());
        }
        Ok(out)
    })())
}

/// For passkeys, step 1: the WebAuthn challenge (base64url of SHA-256 of the exact message) and
/// the site the passkey belongs to.   {signer, request} → {challenge, rpId}
#[no_mangle]
pub extern "C" fn zv_passkey_challenge(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let signer = num(&v, "signer")?;
        with_dep(|l| {
            let p = match l.auth.get(signer) {
                Some(PublicKey::Passkey(p)) => p,
                Some(_) => return Err(format!("id {signer} does not sign with a passkey")),
                None => return Err(unknown(signer)),
            };
            let (msg, _) = plan(l, signer, v.get("request").ok_or("missing request")?)?;
            Ok(json!({ "challenge": webauthn::challenge(&msg), "rpId": p.rp_id }))
        })
    })())
}

/// For wallets, step 2: attach the wallet's signature. Refused unless it really is `signer`'s
/// wallet signing exactly this request, so nothing wrong is ever sent.
///   {signer, request, sig} → event or approval, with the signature as `sig` (Ethereum, hex),
///   `bitcoin` (base64, as the wallet returned it) or `passkey`
#[no_mangle]
pub extern "C" fn zv_attach(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let signer = num(&v, "signer")?;
        // A wallet's hex signature, or a passkey's assertion (base64url parts, as the browser gives them).
        let sig = match v.get("passkey") {
            Some(p) => {
                let part = |k: &str| -> Result<Vec<u8>, String> {
                    B64.decode(p.get(k).and_then(|x| x.as_str()).ok_or(format!("passkey needs {k}"))?.trim_end_matches('='))
                        .map_err(|_| format!("passkey {k} must be base64url"))
                };
                let a = Assertion { authenticator_data: part("authenticatorData")?, client_data_json: part("clientDataJSON")?, signature: part("signature")? };
                Sig::from_hex(&hex::encode(a.encode()))? // the same size checks as the wire format
            }
            None if v.get("bitcoin").is_some() => {
                Sig::Bitcoin(bip322::Witness::from_base64(v["bitcoin"].as_str().ok_or("bitcoin must be the wallet's base64 signature")?)?)
            }
            None => Sig::from_hex(v.get("sig").and_then(|x| x.as_str()).ok_or("missing sig")?)?,
        };
        with_dep(|l| {
            let (msg, shape) = plan(l, signer, v.get("request").ok_or("missing request")?)?;
            if !l.auth.verify(signer, &msg, &sig) {
                return Err(match &sig {
                    Sig::Passkey(a) => match (l.auth.get(signer), webauthn::challenge(&msg)) {
                        (Some(PublicKey::Passkey(p)), _) => format!("the passkey signature is not from id {signer}'s passkey for this exact request ({})",
                            webauthn::check(&p, &msg, a).err().unwrap_or("?")),
                        _ => format!("id {signer} does not sign with a passkey"),
                    },
                    _ => format!("the wallet signature is not from id {signer}'s address for this exact request"),
                });
            }
            Ok(assemble(shape, sig))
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
            if !c.kinds_ok(a, &ev) {
                return Ok(json!({ "valid": false, "note": "this deployment takes only post-quantum (ML-DSA) signatures" }));
            }
            Ok(match &ev {
                Event::Submit { payer, payee, amount, nonce, sig } => {
                    json!({ "valid": ok(*payer, &engine::pay_msg(c, *payer, *payee, *amount, *nonce), sig), "signer": payer.to_string() })
                }
                Event::Tick { time, sig } => json!({ "valid": ok(c.clock_key, &engine::tick_msg(c, *time), sig) }),
                Event::Advise { id, extra, sig } => {
                    json!({ "valid": c.max_advice > 0 && ok(c.advisor_key, &engine::advise_msg(c, *id, *extra), sig) })
                }
                Event::Settle { .. } => json!({ "valid": true, "note": "settle is unsigned by design: anyone may trigger it" }),
                Event::Cancel { id, sig } => {
                    let payer = num(&v, "payer")?;
                    json!({ "valid": ok(payer, &engine::cancel_msg(c, *id), sig) })
                }
                Event::Open { id, sig, approver, approval, .. } => {
                    // The new key comes with the event (its id was checked against it when parsed).
                    let w = zeptoverse::crypto::WithOpen::new(a, &ev);
                    let m = engine::open_msg(c, *id);
                    json!({ "valid": w.verify(*id, &m, sig) && c.approvers.contains(approver) && w.verify(*approver, &m, approval) })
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

/* ---------- replaying a whole log, offline ---------- */

fn kind(e: &Event<Sig>) -> &'static str {
    match e {
        Event::Submit { .. } => "submit",
        Event::Cancel { .. } => "cancel",
        Event::Tick { .. } => "tick",
        Event::Advise { .. } => "advise",
        Event::Settle { .. } => "settle",
        Event::Open { .. } => "open",
        Event::Freeze { .. } => "freeze",
        Event::Release { .. } => "release",
    }
}

fn with_replay<T>(f: impl FnOnce(&mut Replaying) -> Result<T, String>) -> Result<T, String> {
    REPLAY.with(|r| match &mut *r.borrow_mut() {
        Some(p) => f(p),
        None => Err("no log replay started (zv_log_begin)".into()),
    })
}

/// Starts replaying a log of the loaded deployment from its genesis, exactly as the server does
/// with --full-replay (the same Rust): every hash link, every signature, every proved rule.
///   {checkpoints?: ["SEQ:HASH", …]} → {fingerprint}
#[no_mangle]
pub extern "C" fn zv_log_begin(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let (state, auth) = with_dep(|l| Ok((l.deployment.genesis()?, l.deployment.auth()?)))?;
        let fp = format!("{:032x}", state.cfg.fingerprint);
        let mut state = state;
        state.settled_cap = Some(1024); // a replay keeps a bounded history, as the server can
        let mut r = Replay::new(state, auth);
        for c in v.get("checkpoints").and_then(|c| c.as_array()).into_iter().flatten() {
            let c = c.as_str().ok_or("checkpoints are SEQ:HASH strings")?.trim();
            let (a, b) = c.split_once(':').ok_or(format!("checkpoint {c} is not SEQ:HASH"))?;
            r.expect(a.trim().parse().map_err(|_| format!("checkpoint {c}: bad sequence number"))?, b)?;
        }
        REPLAY.with(|p| *p.borrow_mut() = Some(Replaying { r, kinds: Default::default(), failed: None }));
        Ok(json!({ "fingerprint": fp }))
    })())
}

/// The next file's first line.   {line} → {seq}
#[no_mangle]
pub extern "C" fn zv_log_header(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let line = v.get("line").and_then(|x| x.as_str()).ok_or("missing line")?;
        with_replay(|p| {
            if let Some(e) = &p.failed {
                return Err(e.clone());
            }
            p.r.header(line).inspect_err(|e| p.failed = Some(e.clone()))?;
            Ok(json!({ "seq": p.r.seq }))
        })
    })())
}

/// The next event lines, in order.   {lines: [...]} → {seq, head}
#[no_mangle]
pub extern "C" fn zv_log_lines(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let lines = v.get("lines").and_then(|x| x.as_array()).ok_or("missing lines")?;
        with_replay(|p| {
            if let Some(e) = &p.failed {
                return Err(e.clone());
            }
            for l in lines {
                let text = l.as_str().ok_or("lines are strings")?;
                match p.r.line(text) {
                    Ok(e) => *p.kinds.entry(kind(&e)).or_default() += 1,
                    Err(e) => {
                        p.failed = Some(e.clone());
                        return Err(e);
                    }
                }
            }
            Ok(json!({ "seq": p.r.seq, "head": p.r.head }))
        })
    })())
}

/// Ends the replay and describes the state the log leads to.
///   {} → {seq, checkpoint, checkpointsMatched, events, now, supply, accounts, queued, held, frozen, settled}
#[no_mangle]
pub extern "C" fn zv_log_end(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let _ = input(ptr, len)?;
        let p = REPLAY.with(|r| r.borrow_mut().take()).ok_or("no log replay started (zv_log_begin)")?;
        if let Some(e) = p.failed {
            return Err(e);
        }
        p.r.finish()?;
        let st = &p.r.state;
        let s = |n: N| n.to_string();
        let held: Vec<Value> = st.queue.iter_before(N::MAX)
            .filter(|e| st.advice_hold(e.id) > st.now)
            .take(1000)
            .map(|e| json!({ "id": s(e.id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount), "heldUntil": s(st.advice_hold(e.id)) }))
            .collect();
        Ok(json!({
            "seq": p.r.seq, "checkpoint": p.r.checkpoint(), "checkpointsMatched": p.r.matched,
            "events": p.kinds, "now": s(st.now), "supply": s(st.supply),
            "accounts": st.accounts.len(), "queued": st.queue.len(), "held": held,
            "frozen": st.frozen.iter().map(|&k| s(k)).collect::<Vec<_>>(),
            "settled": st.settled_total,
        }))
    })())
}

/// Where a replay is (after a failure too: the last event that verified).   {} → {seq, head, error?}
#[no_mangle]
pub extern "C" fn zv_log_status(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let _ = input(ptr, len)?;
        with_replay(|p| Ok(json!({ "seq": p.r.seq, "head": p.r.head, "error": p.failed })))
    })())
}

/// One log line on its own: its hash must be the hash of its event after its `prev`. (Whether it
/// belongs in a given log, and whether the rules allow it there, takes the log: zv_log_*.)
///   {line} → {seq, prev, hash, event}
#[no_mangle]
pub extern "C" fn zv_check_line(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let v = input(ptr, len)?;
        let text = v.get("line").and_then(|x| x.as_str()).ok_or("missing line")?;
        let raw: Value = serde_json::from_str(text).map_err(|e| format!("not a log line: {e}"))?;
        let seq = raw.get("seq").and_then(|x| x.as_u64()).filter(|&s| s > 0).ok_or("a log line needs seq ≥ 1")?;
        let prev = raw.get("prev").and_then(|x| x.as_str()).ok_or("a log line needs prev")?;
        let (ev, hash) = zeptoverse::chain::check_line(text, seq - 1, prev)?;
        Ok(json!({ "seq": seq, "prev": prev, "hash": hash, "event": event_to_json(&ev) }))
    })())
}
