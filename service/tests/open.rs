//! Opening accounts after genesis, at the service level: derived ids, the wire form, the key
//! registry, and replay from the log and from a snapshot.
use ed25519_dalek::SigningKey;
use serde_json::json;
use zeptoverse::{
    crypto::*,
    eip712,
    engine::*,
    journal::{Journal, Snapshot},
    wire::{event_from_json, event_to_json},
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}

fn deployment(max_accounts: u64) -> Deployment {
    serde_json::from_value(json!({
        "salt": "7",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": max_accounts }))
    .unwrap()
}

fn open_ev(c: &Config, owner: &SigningKey, ap: &SigningKey, approver: N) -> Event<Sig> {
    let p = PublicKey::Ed25519(owner.verifying_key());
    let id = account_id(&p);
    let msg = open_msg(c, id);
    Event::Open { id, key: p.tagged_bytes(), sig: sign(owner, &msg), approver, approval: sign(ap, &msg) }
}

/// As the server does: the service's check, the engine with the open's key, then registration.
fn apply(s: &mut State<Sig>, auth: &KeyAuth, ev: &Event<Sig>) -> bool {
    if auth.precheck(ev).is_some() {
        return false;
    }
    let ok = s.apply(&WithOpen::new(auth, ev), ev);
    if ok {
        auth.record(ev);
    }
    ok
}

#[test]
fn account_id_is_derived_with_the_top_bit_set() {
    let p = PublicKey::Ed25519(key(5).verifying_key());
    let id = account_id(&p);
    assert_eq!(id >> 127, 1);
    let out = blake3::derive_key("zeptoverse account id v1", &[&[1u8, 32][..], key(5).verifying_key().as_bytes()].concat());
    assert_eq!(id, u128::from_be_bytes(out[..16].try_into().unwrap()) | 1 << 127);
    assert_ne!(id, account_id(&PublicKey::Ed25519(key(6).verifying_key())));
}

#[test]
fn max_accounts_is_in_the_fingerprint_only_when_set() {
    let mut d0 = deployment(0);
    let v: serde_json::Value = serde_json::to_value(&d0).unwrap();
    assert!(v.get("maxAccounts").is_none(), "0 isn't written back");
    let f0 = d0.fingerprint().unwrap();
    d0.max_accounts = 5;
    assert_ne!(d0.fingerprint().unwrap(), f0);
    let mut c = deployment(5).config().unwrap();
    assert_eq!(*c.hash_input().last().unwrap(), 5);
    c.max_accounts = 0;
    assert_ne!(*c.hash_input().last().unwrap(), 5);
}

#[test]
fn wire_round_trip_and_id_check() {
    let d = deployment(5);
    let c = d.config().unwrap();
    let ev = open_ev(&c, &key(20), &key(3), 1);
    let j = event_to_json(&ev);
    assert_eq!(j["t"], "open");
    assert_eq!(j["key"], json!({ "key": pk(&key(20)) }));
    assert_eq!(event_from_json(&j).unwrap(), ev);
    let mut wrong = j.clone();
    wrong["id"] = json!("12345");
    assert!(event_from_json(&wrong).unwrap_err().contains("account id"));
    let mut extra = j.clone();
    extra["key"]["x"] = json!(1);
    assert!(event_from_json(&extra).is_err());
    // A wallet and a passkey key round-trip too.
    let w = PublicKey::Eth([7; 20]);
    assert_eq!(PublicKey::from_json(&w.to_json()).unwrap(), w);
    assert_eq!(PublicKey::from_tagged(&w.tagged_bytes()).unwrap(), w);
    let pkey = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
    let pass = PublicKey::from_json(&json!({ "passkey": { "publicKey": hex::encode(pkey.verifying_key().to_sec1_point(false).as_bytes()),
        "rpId": "example.com", "origins": ["https://example.com", "https://a.example.com"] } })).unwrap();
    assert_eq!(PublicKey::from_tagged(&pass.tagged_bytes()).unwrap(), pass);
    assert_eq!(PublicKey::from_json(&pass.to_json()).unwrap(), pass);
}

#[test]
fn open_pay_and_refusals() {
    let d = deployment(4);
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    let c = s.cfg.clone();
    let new = key(20);
    let id = account_id(&PublicKey::Ed25519(new.verifying_key()));
    // without the approver's signature / with the owner's signature forged
    let mut ev = open_ev(&c, &new, &key(3), 1);
    if let Event::Open { approval, .. } = &mut ev {
        *approval = sign(&key(9), &open_msg(&c, id));
    }
    assert!(!apply(&mut s, &auth, &ev));
    assert_eq!(s.explain(&WithOpen::new(&auth, &ev), &ev), "open must be co-signed by a configured approver");
    let mut ev = open_ev(&c, &new, &key(3), 1);
    if let Event::Open { sig, .. } = &mut ev {
        *sig = sign(&key(21), &open_msg(&c, id));
    }
    assert!(!apply(&mut s, &auth, &ev));
    // a non-approver co-signing
    assert!(!apply(&mut s, &auth, &open_ev(&c, &new, &key(1), 111)));
    // the real one
    let ev = open_ev(&c, &new, &key(3), 1);
    assert!(apply(&mut s, &auth, &ev));
    assert_eq!(s.accounts, vec![111, 222, id]);
    assert!(!apply(&mut s, &auth, &ev), "replayed open");
    // a genesis key opening a second account is refused by the service
    let dup = open_ev(&c, &key(1), &key(3), 1);
    assert!(auth.precheck(&dup).is_some());
    // fund it; it pays
    let pay = |s: &mut State<Sig>, k: &SigningKey, p: N, q: N, amt: N, n: N| {
        let ev = Event::Submit { payer: p, payee: q, amount: amt, nonce: n, sig: sign(k, &pay_msg(&c, p, q, amt, n)) };
        apply(s, &auth, &ev)
    };
    assert!(pay(&mut s, &key(1), 111, id, 500, 1));
    assert!(apply(&mut s, &auth, &Event::Settle { id: 0 }));
    assert!(pay(&mut s, &new, id, 222, 200, 1));
    assert!(apply(&mut s, &auth, &Event::Settle { id: 1 }));
    assert_eq!((s.bal.get(id), s.bal.get(222)), (300, 200));
    assert_eq!(total(&s.accounts, &s.bal), Some(s.supply));
    // cap: 4 accounts at most
    assert!(apply(&mut s, &auth, &open_ev(&c, &key(30), &key(4), 2)));
    assert!(!apply(&mut s, &auth, &open_ev(&c, &key(31), &key(4), 2)));
    assert_eq!(s.explain(&auth, &open_ev(&c, &key(31), &key(4), 2)), "the deployment's account limit is reached");
}

#[test]
fn a_wallet_opens_an_account() {
    let d = deployment(4);
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    let c = s.cfg.clone();
    let w = k256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let p = PublicKey::Eth(eip712::address_of(w.verifying_key()));
    let id = account_id(&p);
    let msg = open_msg(&c, id);
    assert_eq!(eip712::typed_data(&msg).unwrap()["primaryType"], "Open");
    let ev = Event::Open { id, key: p.tagged_bytes(), sig: Sig::Eth(eip712::sign(&w, &msg).unwrap()), approver: 2, approval: sign(&key(4), &msg) };
    assert_eq!(event_from_json(&event_to_json(&ev)).unwrap(), ev);
    assert!(apply(&mut s, &auth, &ev));
    assert!(auth.verify(id, &cancel_msg(&c, 0), &Sig::Eth(eip712::sign(&w, &cancel_msg(&c, 0)).unwrap())));
}

#[test]
fn cap_zero_opens_nothing() {
    let d = deployment(0);
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    let c = s.cfg.clone();
    let ev = open_ev(&c, &key(20), &key(3), 1);
    assert!(!apply(&mut s, &auth, &ev));
    assert_eq!(s.explain(&WithOpen::new(&auth, &ev), &ev), "this deployment does not open accounts");
}

#[test]
fn replay_and_snapshot_bring_back_opened_keys() {
    let dir = std::env::temp_dir().join(format!("zvo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("z.log").to_str().unwrap().to_string();
    let snap = format!("{path}.snap");
    let _ = std::fs::remove_file(&path);
    let d = deployment(5);
    let new = key(20);
    let id = account_id(&PublicKey::Ed25519(new.verifying_key()));
    {
        let auth = d.auth().unwrap();
        let mut s = d.genesis().unwrap();
        let mut j = Journal::open(&path, &mut s, &auth).unwrap();
        let c = s.cfg.clone();
        let evs = vec![
            open_ev(&c, &new, &key(3), 1),
            Event::Submit { payer: 111, payee: id, amount: 50, nonce: 1, sig: sign(&key(1), &pay_msg(&c, 111, id, 50, 1)) },
            Event::Settle { id: 0 },
        ];
        for ev in &evs {
            assert!(apply(&mut s, &auth, ev));
            j.append(ev).unwrap();
        }
        Snapshot::write(&snap, j.seq, j.head(), &s).unwrap();
        let ev = Event::Submit { payer: id, payee: 222, amount: 5, nonce: 1, sig: sign(&new, &pay_msg(&c, id, 222, 5, 1)) };
        assert!(apply(&mut s, &auth, &ev));
        j.append(&ev).unwrap();
    }
    for use_snap in [false, true] {
        let auth = d.auth().unwrap();
        let mut s = d.genesis().unwrap();
        let sn = if use_snap { Snapshot::read(&snap, s.cfg.fingerprint).unwrap() } else { None };
        assert_eq!(sn.is_some(), use_snap);
        let _j = Journal::open_from(&path, &mut s, &auth, &[], sn).unwrap();
        assert_eq!(s.accounts, vec![111, 222, id]);
        assert_eq!(s.queued_by(id), 5);
        assert!(auth.get(id).is_some(), "the opened key is registered again (snapshot: {use_snap})");
        let c = s.cfg.clone();
        let ev = Event::Submit { payer: id, payee: 222, amount: 5, nonce: 2, sig: sign(&new, &pay_msg(&c, id, 222, 5, 2)) };
        assert!(apply(&mut s, &auth, &ev), "the opened account still signs after replay (snapshot: {use_snap})");
    }
}

/// Lean's test 8.K in Rust: a key that isn't an account may carry a stray balance at genesis
/// (Lean's `bal0` is any function). Opening it must start it at 0, or money would appear.
#[test]
fn opening_resets_a_stray_balance() {
    use zeptoverse::engine::{open_msg, total, Config, DemoAuth, Event, NatMap, State};
    let c = Config { salt: 1, accounts: vec![1, 2], approvers: vec![10, 11], clock_key: 9, max_queued: 3,
                     window_len: 500, freeze_len: 300, advisor_key: 0, max_advice: 0, max_accounts: 5, groups: vec![], pq_only: false, fingerprint: 7 };
    // 1 and 2 hold 100 each; 5 is not an account but has 1,000 lying around.
    let mut st: State<(u128, Vec<u128>)> =
        State::genesis(c.clone(), NatMap([(1u128, 100u128), (2, 100), (5, 1000)].into_iter().collect())).unwrap();
    let m = open_msg(&c, 5);
    let ev = Event::Open { id: 5, key: vec![], sig: (5, m.clone()), approver: 10, approval: (10, m) };
    assert!(st.apply(&DemoAuth, &ev));
    assert_eq!(st.bal.get(5), 0, "the opened account starts empty");
    assert_eq!(total(&st.accounts, &st.bal), Some(st.supply), "no money appeared");
}
