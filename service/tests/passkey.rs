//! Passkeys: every WebAuthn condition is enforced, tampering anywhere is refused, and passkey
//! accounts pay and replay from the log like any other.
use p256::ecdsa::SigningKey as P256;
use serde_json::json;
use zeptoverse::crypto::{Deployment, Sig};
use zeptoverse::engine::{pay_msg, Event};
use zeptoverse::journal::Journal;
use zeptoverse::webauthn::{check, sign_for_test, Assertion, Passkey};

const RP: &str = "pay.example.com";
const ORIGIN: &str = "https://pay.example.com";
const UP_UV: u8 = 0x05;

fn key(seed: u8) -> P256 {
    P256::from_slice(&[seed; 32]).unwrap()
}
fn pk_hex(k: &P256) -> String {
    hex::encode(k.verifying_key().to_encoded_point(false).as_bytes())
}
fn passkey(k: &P256) -> Passkey {
    Passkey { key: *k.verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn msg() -> Vec<u128> {
    vec![1, 0x1234, 111, 222, 500, 1]
}

#[test]
fn a_genuine_assertion_verifies() {
    let k = key(1);
    assert_eq!(check(&passkey(&k), &msg(), &sign_for_test(&k, RP, ORIGIN, UP_UV, &msg())), Ok(()));
}

#[test]
fn every_webauthn_condition_is_enforced() {
    let k = key(1);
    let p = passkey(&k);
    let m = msg();
    let cases: Vec<(&str, Assertion, Vec<u128>, &str)> = vec![
        ("another message", sign_for_test(&k, RP, ORIGIN, UP_UV, &m), vec![1, 0x1234, 111, 222, 501, 1], "challenge"),
        ("another site", sign_for_test(&k, "evil.example.com", ORIGIN, UP_UV, &m), m.clone(), "rpId"),
        ("another origin", sign_for_test(&k, RP, "https://evil.example.com", UP_UV, &m), m.clone(), "origin"),
        ("user not verified (no Face ID / PIN)", sign_for_test(&k, RP, ORIGIN, 0x01, &m), m.clone(), "verified"),
        ("user not present", sign_for_test(&k, RP, ORIGIN, 0x04, &m), m.clone(), "present"),
        ("another passkey", sign_for_test(&key(2), RP, ORIGIN, UP_UV, &m), m.clone(), "verify"),
    ];
    for (name, a, signed_for, want) in cases {
        let e = check(&p, &signed_for, &a).expect_err(name);
        assert!(e.contains(want), "{name}: {e}");
    }
    // A registration (webauthn.create) can't be passed off as an approval.
    let mut a = sign_for_test(&k, RP, ORIGIN, UP_UV, &m);
    let cd = String::from_utf8(a.client_data_json.clone()).unwrap().replace("webauthn.get", "webauthn.create");
    a.client_data_json = cd.into_bytes();
    assert!(check(&p, &m, &a).unwrap_err().contains("type"));
    // Any change to the signed bytes breaks the signature.
    let good = sign_for_test(&k, RP, ORIGIN, UP_UV, &m);
    let mut t = good.clone();
    t.authenticator_data[36] ^= 1; // the sign counter
    assert!(check(&p, &m, &t).is_err());
    let mut t = good.clone();
    t.client_data_json.push(b' '); // same JSON meaning, different bytes
    assert!(check(&p, &m, &t).is_err());
    let mut t = good;
    let last = t.signature.len() - 1;
    t.signature[last] ^= 1;
    assert!(check(&p, &m, &t).is_err());
}

#[test]
fn wire_form_round_trips_and_refuses_damage() {
    let a = sign_for_test(&key(1), RP, ORIGIN, UP_UV, &msg());
    let s = Sig::Passkey(a.clone());
    assert_eq!(Sig::from_hex(&s.to_hex()).unwrap(), s);
    let bytes = a.encode();
    assert!(Assertion::decode(&bytes[..bytes.len() - 1]).is_err(), "truncated");
    assert!(Assertion::decode(&[bytes.clone(), vec![0]].concat()).is_err(), "trailing bytes");
    let mut huge = vec![3u8];
    huge.extend(60000u16.to_be_bytes());
    assert!(Assertion::decode(&huge).is_err(), "oversized part");
}

fn dep(alice: serde_json::Value, ap1: serde_json::Value) -> Result<Deployment, String> {
    let ed = |seed: u8| hex::encode(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes());
    serde_json::from_value(json!({
        "salt": "5", "maxQueued": 3, "windowLen": 500, "freezeLen": 300,
        "accounts": [alice, {"id": 222, "key": ed(2), "balance": 0}],
        "approvers": [ap1, {"id": 2, "key": ed(4)}], "clock": {"id": 9000, "key": ed(9)} }))
    .map_err(|e| e.to_string())
}
fn spec(k: &P256, origins: &[&str]) -> serde_json::Value {
    json!({"publicKey": pk_hex(k), "rpId": RP, "origins": origins})
}

#[test]
fn passkey_accounts_pay_and_replay_from_the_log() {
    let k = key(1);
    let ed3 = hex::encode(ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes());
    let d = dep(json!({"id": 111, "passkey": spec(&k, &[ORIGIN]), "balance": "1000"}), json!({"id": 1, "key": ed3})).unwrap();
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    let cfg = s.cfg.clone();
    let path = std::env::temp_dir().join(format!("zv-passkey-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let p = path.to_str().unwrap();
    let mut j = Journal::open(p, &mut s, &auth).unwrap();
    let ev = Event::Submit { payer: 111, payee: 222, amount: 40, nonce: 1,
        sig: Sig::Passkey(sign_for_test(&k, RP, ORIGIN, UP_UV, &pay_msg(&cfg, 111, 222, 40, 1))) };
    assert!(s.apply(&auth, &ev), "a passkey-signed transfer is accepted");
    j.append(&ev).unwrap();
    let wrong_origin = Event::Submit { payer: 111, payee: 222, amount: 40, nonce: 2,
        sig: Sig::Passkey(sign_for_test(&k, RP, "https://evil.example.com", UP_UV, &pay_msg(&cfg, 111, 222, 40, 2))) };
    assert!(!s.apply(&auth, &wrong_origin));
    drop(j);
    let mut s2 = d.genesis().unwrap();
    assert_eq!(Journal::open(p, &mut s2, &auth).unwrap().seq, 1, "the passkey event replays from the log");
}

#[test]
fn deployment_rules_hold_for_passkeys() {
    let (k, other) = (key(1), key(7));
    let ed3 = || json!({"id": 1, "key": hex::encode(ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes())});
    // the same passkey behind two ids (even with different origins): refused
    assert!(dep(json!({"id": 111, "passkey": spec(&k, &[ORIGIN]), "balance": 5}),
                json!({"id": 1, "passkey": spec(&k, &["https://other.example.com"])})).unwrap().genesis().is_err());
    // passkey approvers mix with other kinds
    assert!(dep(json!({"id": 111, "passkey": spec(&k, &[ORIGIN]), "balance": 5}), json!({"id": 1, "passkey": spec(&other, &[ORIGIN])}))
        .unwrap().genesis().is_ok());
    // bad origins, missing parts, not a P-256 point: refused
    for bad in [spec(&k, &["http://pay.example.com"]), spec(&k, &["https://pay.example.com/"]), spec(&k, &[]),
                json!({"publicKey": "04abcd", "rpId": RP, "origins": [ORIGIN]}),
                json!({"publicKey": pk_hex(&k), "rpId": "", "origins": [ORIGIN]})] {
        assert!(dep(json!({"id": 111, "passkey": bad.clone(), "balance": 5}), ed3()).unwrap().genesis().is_err(), "{bad}");
    }
    // the allowed origins are part of the deployment: changing them changes the fingerprint
    let a = dep(json!({"id": 111, "passkey": spec(&k, &[ORIGIN]), "balance": 5}), ed3()).unwrap();
    let b = dep(json!({"id": 111, "passkey": spec(&k, &[ORIGIN, "https://evil.example.com"]), "balance": 5}), ed3()).unwrap();
    assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
}
