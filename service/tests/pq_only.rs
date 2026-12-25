//! `pqSignaturesOnly`: only ML-DSA keys may open accounts, pay, approve, act as the clock or advise.
use serde_json::{json, Value};
use zeptoverse::{crypto::*, engine::*, mldsa};

fn pq(i: u8) -> SecretKey {
    SecretKey::MlDsa65(mldsa::SecretKey::from_seed(&[i; 32]))
}
fn ed(i: u8) -> SecretKey {
    SecretKey::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&[i; 32])))
}
fn with(id: u64, k: &PublicKey) -> Value {
    let mut v = k.to_json();
    v["id"] = json!(id);
    v
}

fn spec() -> Value {
    let mut accounts = vec![with(111, &pq(3).public()), with(222, &pq(4).public())];
    accounts[0]["balance"] = json!("1000000");
    json!({ "salt": "1", "accounts": accounts,
        "approvers": [with(1, &pq(1).public()), with(2, &pq(2).public())], "clock": with(9, &pq(9).public()),
        "advisor": with(8, &pq(8).public()), "maxAdvice": 50,
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 5, "pqSignaturesOnly": true })
}
fn deployment(v: Value) -> Deployment {
    serde_json::from_value(v).unwrap()
}

/// Every classical key there is: Ed25519, an Ethereum and a Bitcoin wallet, and a passkey.
fn classical() -> Vec<PublicKey> {
    let g = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    vec![ed(77).public(),
         PublicKey::from_json(&json!({ "ethAddress": "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf" })).unwrap(),
         PublicKey::from_json(&json!({ "bitcoinAddress": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" })).unwrap(),
         PublicKey::from_json(&json!({ "passkey": { "publicKey": g, "rpId": "localhost", "origins": ["http://localhost"] } })).unwrap()]
}

#[test]
fn a_classical_key_in_any_role_stops_the_deployment() {
    assert!(deployment(spec()).config().is_ok());
    for k in classical() {
        for (role, at) in [("account", "/accounts/1"), ("approver", "/approvers/1"), ("clock", "/clock"), ("advisor", "/advisor")] {
            let mut v = spec();
            let slot = v.pointer_mut(at).unwrap();
            *slot = with(slot["id"].as_u64().unwrap(), &k);
            let e = deployment(v.clone()).config().unwrap_err();
            assert!(e.contains("pqSignaturesOnly") && e.contains(role), "{role}: {e}");
            v["pqSignaturesOnly"] = json!(false);
            assert!(deployment(v).config().is_ok(), "{role}: the same keys are fine with the setting off");
        }
    }
}

#[test]
fn an_account_can_only_be_opened_with_an_ml_dsa_key() {
    for on in [true, false] {
        let mut v = spec();
        v["pqSignaturesOnly"] = json!(on);
        let d = deployment(v);
        let (c, auth) = (d.config().unwrap(), d.auth().unwrap());
        for (owner, ok) in [(ed(77), !on), (pq(78), true)] {
            let mut s = d.genesis().unwrap();
            let id = account_id(&owner.public());
            let msg = open_msg(&c, id);
            let ev = Event::Open { id, key: owner.public().tagged_bytes(), sig: owner.sign(&msg), approver: 1, approval: pq(1).sign(&msg) };
            assert_eq!(s.apply(&WithOpen::new(&auth, &ev), &ev), ok);
            assert_eq!(s.is_account(id), ok);
            if !ok {
                assert!(s.explain(&WithOpen::new(&auth, &ev), &ev).contains("post-quantum"));
            }
        }
    }
}

/// The registry already keeps classical keys out; the engine's own check must hold without it, so
/// here the keys are smuggled past it.
#[test]
fn the_engine_refuses_every_classical_signature_even_from_a_registered_key() {
    let d = deployment(spec());
    let mut c = d.config().unwrap();
    let mut keys = d.registry().unwrap();
    for id in [222u128, 2, 9, 8] {
        keys.insert(id, ed(id as u8).public());
    }
    let auth = KeyAuth::new(keys);
    let run = |c: &Config| {
        let mut s = State::genesis(c.clone(), NatMap([(111, 1000), (222, 1000)].into())).unwrap();
        let mut did = vec![];
        let mut go = |ev: Event<Sig>| did.push(s.apply(&auth, &ev));
        go(Event::Submit { payer: 111, payee: 222, amount: 5, nonce: 1, sig: pq(3).sign(&pay_msg(c, 111, 222, 5, 1)) });
        go(Event::Submit { payer: 222, payee: 111, amount: 5, nonce: 1, sig: ed(222).sign(&pay_msg(c, 222, 111, 5, 1)) });
        go(Event::Advise { id: 0, extra: 9, sig: ed(8).sign(&advise_msg(c, 0, 9)) });
        go(Event::Tick { time: 4, sig: ed(9).sign(&tick_msg(c, 4)) });
        let m = freeze_msg(c, 222, 0);
        go(Event::Freeze { key: 222, approvals: vec![(1, pq(1).sign(&m)), (2, ed(2).sign(&m))] });
        go(Event::Freeze { key: 222, approvals: vec![(1, pq(1).sign(&m))] });
        go(Event::Cancel { id: 0, sig: pq(3).sign(&cancel_msg(c, 0)) });
        did
    };
    assert_eq!(run(&c), [true, false, false, false, false, true, true]);
    c.pq_only = false;
    assert_eq!(run(&c), [true, true, true, true, true, false, true], "all valid with the setting off");
}

#[test]
fn the_setting_is_in_the_fingerprint_only_when_on() {
    let on = deployment(spec());
    let mut off = on.clone();
    off.pq_signatures_only = false;
    let mut absent = spec();
    absent.as_object_mut().unwrap().remove("pqSignaturesOnly");
    assert_eq!(off.fingerprint(), deployment(absent.clone()).fingerprint());
    assert_ne!(on.fingerprint(), off.fingerprint());
    assert_eq!(off.config().unwrap().hash_input(), deployment(absent).config().unwrap().hash_input());
    assert_eq!(on.config().unwrap().hash_input().last(), Some(&0));
    // …and files and snapshots written before it existed read and write the same.
    assert!(!serde_json::to_string(&off).unwrap().contains("pq"));
    assert!(!serde_json::to_string(&off.config().unwrap()).unwrap().contains("pq"));
    let c: Config = serde_json::from_str(&serde_json::to_string(&on.config().unwrap()).unwrap()).unwrap();
    assert!(c.pq_only);
}
