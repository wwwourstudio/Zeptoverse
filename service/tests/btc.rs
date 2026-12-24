//! Bitcoin wallets as signers in a deployment: accounts, approvers, opening, the log and the CLI's
//! wire forms. The signature itself is checked against the BIP-322 spec in tests/kat.rs.
use k256::ecdsa::SigningKey as BtcKey;
use serde_json::{json, Value};
use zeptoverse::bip322::{self, Kind};
use zeptoverse::crypto::{account_id, sign, verify_key, Deployment, PublicKey, Sig, WithOpen};
use zeptoverse::engine::{cancel_msg, open_msg, pay_msg, Event, N};
use zeptoverse::journal::Journal;
use zeptoverse::wire::{event_from_json, event_to_json};

fn btc(seed: u8, kind: Kind) -> (BtcKey, String) {
    let k = BtcKey::from_slice(&[seed; 32]).unwrap();
    let a = bip322::address_of(&k, kind).to_string();
    (k, a)
}
fn ed(seed: u8) -> String {
    hex::encode(edk(seed).verifying_key().to_bytes())
}
fn edk(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}
fn bsig(k: &BtcKey, kind: Kind, m: &[N]) -> Sig {
    Sig::Bitcoin(bip322::sign(k, kind, m).unwrap())
}
fn dep(alice: Value, ap1: Value, ap2: Value) -> Result<Deployment, String> {
    serde_json::from_value(json!({
        "salt": "5", "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 9,
        "accounts": [alice, {"id": 222, "key": ed(2), "balance": 0}],
        "approvers": [ap1, ap2], "clock": {"id": 9000, "key": ed(9)} }))
    .map_err(|e| e.to_string())
}

#[test]
fn bitcoin_accounts_pay_cancel_and_replay_from_the_log() {
    for (n, kind) in [Kind::P2wpkh, Kind::P2tr].into_iter().enumerate() {
        let (ak, aa) = btc(7, kind);
        let d = dep(json!({"id": 111, "bitcoinAddress": aa, "balance": "1000"}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap();
        let auth = d.auth().unwrap();
        let mut s = d.genesis().unwrap();
        let path = std::env::temp_dir().join(format!("zv-btc-{n}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let p = path.to_str().unwrap();
        let mut j = Journal::open(p, &mut s, &auth).unwrap();
        let cfg = s.cfg.clone();
        let pay = Event::Submit { payer: 111, payee: 222, amount: 40, nonce: 1, sig: bsig(&ak, kind, &pay_msg(&cfg, 111, 222, 40, 1)) };
        assert_eq!(event_from_json(&event_to_json(&pay)).unwrap(), pay, "the wire form round-trips");
        assert!(s.apply(&auth, &pay), "a Bitcoin-signed transfer is accepted");
        j.append(&pay).unwrap();
        let cancel = Event::Cancel { id: 0, sig: bsig(&ak, kind, &cancel_msg(&cfg, 0)) };
        assert!(s.apply(&auth, &cancel), "and cancelled");
        j.append(&cancel).unwrap();

        let pay2 = pay_msg(&cfg, 111, 222, 5, 2);
        let refuse = |s: &mut zeptoverse::engine::State<Sig>, sig: Sig, why: &str| {
            assert!(!s.apply(&auth, &Event::Submit { payer: 111, payee: 222, amount: 5, nonce: 2, sig }), "{why}");
        };
        refuse(&mut s, bsig(&ak, kind, &pay_msg(&cfg, 111, 222, 6, 2)), "a signature for another amount");
        let other_kind = if kind == Kind::P2tr { Kind::P2wpkh } else { Kind::P2tr };
        refuse(&mut s, bsig(&ak, other_kind, &pay2), "the same key's other address type");
        refuse(&mut s, bsig(&btc(8, kind).0, kind, &pay2), "someone else's wallet");
        refuse(&mut s, sign(&edk(7), &pay2), "an Ed25519 signature");
        refuse(&mut s, Sig::Eth(zeptoverse::eip712::sign(&ak, &pay2).unwrap()), "the same key signing as an Ethereum wallet");
        let mut foreign = cfg.clone();
        foreign.fingerprint ^= 1;
        refuse(&mut s, bsig(&ak, kind, &pay_msg(&foreign, 111, 222, 5, 2)), "a signature for another deployment");

        let want = (s.bal.get(111), s.next_id, s.queue.len());
        drop(j);
        let mut s2 = d.genesis().unwrap();
        let j2 = Journal::open(p, &mut s2, &auth).unwrap();
        assert_eq!((j2.seq, s2.bal.get(111), s2.next_id, s2.queue.len()), (2, want.0, want.1, want.2), "replays from the log");
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn a_bitcoin_wallet_opens_its_own_account() {
    let d = dep(json!({"id": 111, "key": ed(1), "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap();
    let (cfg, auth) = (d.config().unwrap(), d.auth().unwrap());
    for kind in [Kind::P2wpkh, Kind::P2tr] {
        let mut s = d.genesis().unwrap();
        let (k, a) = btc(21, kind);
        let pk = PublicKey::from_json(&json!({ "bitcoinAddress": a })).unwrap();
        let id = account_id(&pk);
        let m = open_msg(&cfg, id);
        let ev = Event::Open { id, key: pk.tagged_bytes(), sig: bsig(&k, kind, &m), approver: 1, approval: sign(&edk(3), &m) };
        assert_eq!(event_from_json(&event_to_json(&ev)).unwrap(), ev);
        assert_eq!(event_to_json(&ev)["key"], json!({ "bitcoinAddress": a }));
        let mut thief = ev.clone();
        if let Event::Open { sig, .. } = &mut thief {
            *sig = bsig(&btc(22, kind).0, kind, &m);
        }
        assert!(!s.apply(&WithOpen::new(&auth, &thief), &thief), "only the wallet itself can open its account");
        assert!(s.apply(&WithOpen::new(&auth, &ev), &ev), "opened by the wallet and an approver");
    }
}

/// Fixed for good: a log's opened accounts are found again by these ids.
#[test]
fn account_ids_come_from_the_address() {
    let id = |a: &str| account_id(&PublicKey::from_json(&json!({ "bitcoinAddress": a })).unwrap());
    let (a, b) = (btc(1, Kind::P2wpkh).1, btc(1, Kind::P2tr).1);
    assert_eq!(id(&a), id(&a.to_uppercase()), "one address, one id, however it is written");
    assert_ne!(id(&a), id(&b));
    assert!(id(&a) >> 127 == 1 && id(&b) >> 127 == 1);
    for kind in [Kind::P2wpkh, Kind::P2tr] {
        let pk = PublicKey::Bitcoin(bip322::address_of(&btc(1, kind).0, kind));
        let t = pk.tagged_bytes();
        assert_eq!(PublicKey::from_tagged(&t).unwrap(), pk);
        // The layout the ids are hashed from: tag 4, length, then the address's own script bytes.
        let script = if kind == Kind::P2tr { [0x51, 0x20] } else { [0x00, 0x14] };
        assert_eq!((t[0], t[1] as usize, &t[2..4]), (4, t.len() - 2, &script[..]));
        for bad in [&t[..t.len() - 1], &[&t[..], &[0]].concat()[..], &[&t[..2], &[0x52], &t[3..]].concat()[..]] {
            assert!(PublicKey::from_tagged(bad).is_err());
        }
    }
}

#[test]
fn deployment_rules_hold_for_bitcoin() {
    let (_, aa) = btc(7, Kind::P2wpkh);
    let (bk, bb) = btc(8, Kind::P2tr);
    let ok = |a: Value, b: Value, c: Value| dep(a, b, c).unwrap().genesis().is_ok();
    let alice = || json!({"id": 111, "key": ed(1), "balance": 5});
    let ap = |i: u8| json!({"id": i, "key": ed(2 + i)});
    assert!(!ok(alice(), json!({"id": 1, "bitcoinAddress": bb}), json!({"id": 2, "bitcoinAddress": bb.to_uppercase()})), "one wallet behind two approver ids");
    assert!(!ok(json!({"id": 111, "bitcoinAddress": aa, "balance": 5}), json!({"id": 1, "bitcoinAddress": aa}), ap(2)), "an account's wallet as an approver");
    assert!(!ok(json!({"id": 111, "key": ed(1), "bitcoinAddress": aa, "balance": 5}), ap(1), ap(2)), "two kinds of key at once");
    assert!(!ok(json!({"id": 111, "bitcoinAddress": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "balance": 5}), ap(1), ap(2)), "an old-style address");
    let d = dep(alice(), json!({"id": 1, "bitcoinAddress": bb}), ap(2)).unwrap();
    let (cfg, auth) = (d.config().unwrap(), d.auth().unwrap());
    // A Bitcoin approver freezes with an Ed25519 one: two people, two approvals.
    let m = zeptoverse::engine::freeze_msg(&cfg, 111, 0);
    let mut s = d.genesis().unwrap();
    assert!(s.apply(&auth, &Event::Freeze { key: 111, approvals: vec![(1, bsig(&bk, Kind::P2tr, &m)), (2, sign(&edk(4), &m))] }));
}

/// The address is part of the fingerprint, and deployments without one hash as they always did.
#[test]
fn fingerprints() {
    let with = |a: String| dep(json!({"id": 111, "bitcoinAddress": a, "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap().fingerprint().unwrap();
    let all = [with(btc(1, Kind::P2wpkh).1), with(btc(1, Kind::P2tr).1), with(btc(2, Kind::P2wpkh).1)];
    assert!(all[0] != all[1] && all[1] != all[2] && all[0] != all[2]);
    let mut d = dep(json!({"id": 111, "key": ed(1), "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap();
    d.max_accounts = 0;
    assert_eq!(format!("{:032x}", d.fingerprint().unwrap()), "3771fd35da1bfdbf91b2e41051885610", "pinned before wallets existed (tests/eth.rs)");
}

/// The hex form can't be mistaken for another kind of signature.
#[test]
fn wire_form() {
    let (k, _) = btc(7, Kind::P2tr);
    let m: [N; 3] = [2, 9, 1];
    for kind in [Kind::P2wpkh, Kind::P2tr] {
        let s = bsig(&k, kind, &m);
        assert!(s.to_hex().starts_with("04"));
        assert_eq!(Sig::from_hex(&s.to_hex()).unwrap(), s);
        assert!(verify_key(&PublicKey::Bitcoin(bip322::address_of(&k, kind)), &m, &s));
    }
    for bad in ["04", "0400", "0401", "040140", &format!("0403{}", "00".repeat(80)), &format!("0401{}", "40".repeat(300))] {
        assert!(Sig::from_hex(bad).is_err(), "{bad}");
    }
}
