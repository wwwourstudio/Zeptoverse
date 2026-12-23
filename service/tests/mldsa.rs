//! ML-DSA-65 keys as accounts, approvers, clock and advisor: the JSON form, ids, fingerprints,
//! and a ledger run where every signature is post-quantum, replayed from its log.
use serde_json::{json, Value};
use zeptoverse::crypto::{account_id, Deployment, PublicKey, Sig};
use zeptoverse::engine::{self, Event};
use zeptoverse::mldsa::SecretKey;
use zeptoverse::wire::{event_from_json, event_to_json};

fn key(n: u8) -> SecretKey {
    SecretKey::from_seed(&[n; 32])
}
fn kj(n: u8) -> Value {
    json!({ "mlDsa65": hex::encode(&key(n).public()[..]) })
}
fn ed(n: u8) -> String {
    hex::encode(ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes())
}
fn deployment(accounts: [Value; 2]) -> Value {
    let [a, b] = accounts;
    json!({
        "salt": "1", "accounts": [{ "id": 111, "key": a, "balance": 1000 }, { "id": 222, "key": b, "balance": 0 }],
        "approvers": [{ "id": 1, "key": kj(1) }, { "id": 2, "key": kj(2) }],
        "clock": { "id": 9000, "key": kj(9) }, "advisor": { "id": 8000, "key": kj(8) }, "maxAdvice": 50,
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 5
    })
}
fn load(v: Value) -> Deployment {
    serde_json::from_value(v).unwrap()
}

#[test]
fn json_form_round_trips_and_refuses_everything_else() {
    let spec = json!({ "key": kj(1) });
    let pk = PublicKey::from_json(&spec).unwrap();
    assert_eq!(pk.to_json(), spec);
    let t = pk.tagged_bytes();
    assert_eq!((&t[..3], t.len()), (&[5u8, 0x07, 0xa0][..], 1955), "type, two-byte length, key");
    assert_eq!(PublicKey::from_tagged(&t).unwrap(), pk);
    for n in [3, 34, 1954] {
        assert!(PublicKey::from_tagged(&t[..n]).is_err(), "{n} bytes");
    }
    assert!(PublicKey::from_tagged(&[&t[..], &[0]].concat()).is_err());
    let full = hex::encode(&key(1).public()[..]);
    for bad in [json!({ "mlDsa65": &full[2..] }), json!({ "mlDsa65": format!("{full}00") }), json!({ "mlDsa65": "zz" }),
                json!({ "mlDsa65": full, "x": 1 }), json!({ "mlDsa44": full }), json!({}), json!(7)] {
        assert!(PublicKey::from_json(&json!({ "key": bad })).is_err(), "{}", bad.to_string().chars().take(40).collect::<String>());
    }
    // A plain string is still Ed25519.
    assert!(matches!(PublicKey::from_json(&json!({ "key": ed(1) })).unwrap(), PublicKey::Ed25519(_)));
}

#[test]
fn a_deployment_file_with_ml_dsa_keys_round_trips() {
    let v = deployment([kj(3), json!(ed(4))]);
    let d = load(v.clone());
    let again = serde_json::to_value(&d).unwrap();
    assert_eq!(again["accounts"][0]["key"], v["accounts"][0]["key"]);
    assert_eq!(again["accounts"][1]["key"], v["accounts"][1]["key"]);
    assert_eq!(load(again).fingerprint(), d.fingerprint());
    let other = load(deployment([kj(5), json!(ed(4))]));
    assert_ne!(other.fingerprint().unwrap(), d.fingerprint().unwrap(), "the key is part of the deployment");
}

#[test]
fn one_key_cannot_sit_behind_two_ids() {
    let e = load(deployment([kj(1), kj(4)])).registry().unwrap_err();
    assert!(e.contains("same public key"), "{e}");
}

/// Pinned: a change here would orphan every account opened with such a key.
#[test]
fn account_id_is_pinned() {
    let pk = PublicKey::from_json(&json!({ "key": kj(1) })).unwrap();
    let mut h = blake3::Hasher::new_derive_key("zeptoverse account id v1");
    h.update(&[5, 0x07, 0xa0]).update(&key(1).public()[..]);
    let want = u128::from_be_bytes(h.finalize().as_bytes()[..16].try_into().unwrap()) | 1 << 127;
    assert_eq!(account_id(&pk), want);
}

#[test]
fn a_ledger_signed_only_with_ml_dsa_runs_and_replays() {
    let d = load(deployment([kj(3), kj(4)]));
    let (c, auth) = (d.config().unwrap(), d.auth().unwrap());
    let mut s = d.genesis().unwrap();
    let new = key(5);
    let pk = PublicKey::from_json(&json!({ "key": kj(5) })).unwrap();
    let id = account_id(&pk);
    let om = engine::open_msg(&c, id);
    let events: Vec<Event<Sig>> = vec![
        Event::Open { id, key: pk.tagged_bytes(), sig: new.sign(&om), approver: 1, approval: key(1).sign(&om) },
        Event::Submit { payer: 111, payee: id, amount: 400, nonce: 1, sig: key(3).sign(&engine::pay_msg(&c, 111, id, 400, 1)) },
        Event::Advise { id: 0, extra: 5, sig: key(8).sign(&engine::advise_msg(&c, 0, 5)) },
        Event::Tick { time: 5, sig: key(9).sign(&engine::tick_msg(&c, 5)) },
        Event::Settle { id: 0 },
        Event::Submit { payer: id, payee: 222, amount: 100, nonce: 1, sig: new.sign(&engine::pay_msg(&c, id, 222, 100, 1)) },
        Event::Cancel { id: 1, sig: new.sign(&engine::cancel_msg(&c, 1)) },
        Event::Freeze { key: 222, approvals: vec![(1, key(1).sign(&engine::freeze_msg(&c, 222, 0))), (2, key(2).sign(&engine::freeze_msg(&c, 222, 0)))] },
        Event::Release { key: 222, approvals: vec![(1, key(1).sign(&engine::rel_msg(&c, 222, 1))), (2, key(2).sign(&engine::rel_msg(&c, 222, 1)))] },
    ];
    for ev in &events {
        let back = event_from_json(&serde_json::from_str(&event_to_json(ev).to_string()).unwrap()).unwrap();
        assert_eq!(&back, ev, "the wire form is lossless");
        assert!(s.apply(&zeptoverse::crypto::WithOpen::new(&auth, ev), ev), "refused: {}", s.explain(&auth, ev));
        auth.record(ev);
    }
    assert_eq!((s.bal.get(111), s.bal.get(id), s.bal.get(222)), (600, 400, 0));
    // Another key's signature moves nothing.
    let forged = Event::Submit { payer: 111, payee: 222, amount: 1, nonce: 9, sig: key(4).sign(&engine::pay_msg(&c, 111, 222, 1, 9)) };
    assert!(!s.apply(&auth, &forged));
}
