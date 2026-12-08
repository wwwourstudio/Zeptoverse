//! Ethereum wallet signatures, checked against ethers.js (an independent EIP-712 implementation):
//! same digest, same typed data, same signer, and every tampered or malleated form refused.
use serde_json::Value;
use k256::elliptic_curve::bigint::Encoding;
use zeptoverse::eip712;
use zeptoverse::engine::N;

fn vectors() -> Vec<Value> {
    serde_json::from_str(&std::fs::read_to_string("tests/eth-vectors.json").unwrap()).unwrap()
}
fn msg(v: &Value) -> Vec<N> {
    v["msg"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().parse().unwrap()).collect()
}
fn sig(v: &Value) -> [u8; 65] {
    hex::decode(v["sig"].as_str().unwrap()).unwrap().try_into().unwrap()
}
fn addr(v: &Value) -> [u8; 20] {
    eip712::parse_address(v["address"].as_str().unwrap()).unwrap()
}

#[test]
fn same_digest_and_typed_data_as_ethers() {
    for v in vectors() {
        assert_eq!(hex::encode(eip712::digest(&msg(&v)).unwrap()), v["digest"].as_str().unwrap(), "digest differs: {}", v["msg"]);
        assert_eq!(eip712::typed_data(&msg(&v)).unwrap(), v["typedData"], "typed data differs: {}", v["msg"]);
    }
}

#[test]
fn ethers_signatures_recover_to_the_signer() {
    for v in vectors() {
        assert_eq!(eip712::recover(&msg(&v), &sig(&v)), Some(addr(&v)), "{}", v["msg"]);
    }
}

#[test]
fn tampering_and_malleability_are_refused() {
    let n: k256::U256 = <k256::Secp256k1 as k256::elliptic_curve::Curve>::ORDER; // secp256k1 group order
    for v in vectors() {
        let (m, s, a) = (msg(&v), sig(&v), addr(&v));
        // any changed field (amount, id, epoch, time, or the deployment) → a different signer
        for i in 1..m.len() {
            let mut t = m.clone();
            t[i] = t[i].wrapping_add(1);
            assert_ne!(eip712::recover(&t, &s), Some(a));
        }
        // a different message kind with the same numbers → different signer or refused
        let mut k = m.clone();
        k[0] = if k[0] == 3 { 4 } else if k[0] == 4 { 3 } else { k[0] };
        if k != m {
            assert_ne!(eip712::recover(&k, &s), Some(a), "freeze/release signatures must not swap");
        }
        // the high-s twin of a valid signature (valid for ecrecover, but a malleated copy)
        let sbig = k256::U256::from_be_slice(&s[32..64]);
        let twin = n.wrapping_sub(&sbig);
        let mut hs = s;
        hs[32..64].copy_from_slice(&twin.to_be_bytes());
        hs[64] = if s[64] == 27 { 28 } else { 27 };
        assert_eq!(eip712::recover(&m, &hs), None, "high-s accepted");
        // bad recovery bytes
        for bad in [2u8, 26, 29, 255] {
            let mut b = s;
            b[64] = bad;
            assert_eq!(eip712::recover(&m, &b), None);
        }
    }
}

#[test]
fn addresses_and_checksums() {
    for v in vectors() {
        let a = addr(&v);
        assert_eq!(format!("0x{}", eip712::checksum(&a)), v["address"].as_str().unwrap());
    }
    let good = vectors()[0]["address"].as_str().unwrap().to_string();
    let mut typo = good.clone().into_bytes();
    let i = typo.iter().rposition(|c| c.is_ascii_alphabetic() && *c != b'x').unwrap();
    typo[i] ^= 0x20; // flip one letter's case: breaks the EIP-55 checksum
    assert!(eip712::parse_address(std::str::from_utf8(&typo).unwrap()).is_err());
    assert!(eip712::parse_address(&good.to_lowercase()).is_ok()); // all-lowercase has no checksum
    assert!(eip712::parse_address("0x1234").is_err());
}

mod deployment {
    use k256::ecdsa::SigningKey as EthKey;
    use serde_json::json;
    use zeptoverse::crypto::{Deployment, Sig};
    use zeptoverse::eip712;
    use zeptoverse::engine::{pay_msg, Event};
    use zeptoverse::journal::Journal;

    fn eth(seed: u8) -> (EthKey, String) {
        let k = EthKey::from_slice(&[seed; 32]).unwrap();
        let a = format!("0x{}", eip712::checksum(&eip712::address_of(k.verifying_key())));
        (k, a)
    }
    fn ed(seed: u8) -> String {
        hex::encode(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes())
    }
    fn dep(alice: serde_json::Value, ap1: serde_json::Value, ap2: serde_json::Value) -> Result<Deployment, String> {
        serde_json::from_value(json!({
            "salt": "5", "maxQueued": 3, "windowLen": 500, "freezeLen": 300,
            "accounts": [alice, {"id": 222, "key": ed(2), "balance": 0}],
            "approvers": [ap1, ap2], "clock": {"id": 9000, "key": ed(9)} }))
        .map_err(|e| e.to_string())
    }

    #[test]
    fn wallet_accounts_pay_and_replay_from_the_log() {
        let (ak, aa) = eth(7);
        let d = dep(json!({"id": 111, "ethAddress": aa, "balance": "1000"}),
                    json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap();
        let auth = d.auth().unwrap();
        let mut s = d.genesis().unwrap();
        let path = std::env::temp_dir().join(format!("zv-eth-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let p = path.to_str().unwrap();
        let mut j = Journal::open(p, &mut s, &auth).unwrap();
        let cfg = s.cfg.clone();
        let wallet_sig = Sig::Eth(eip712::sign(&ak, &pay_msg(&cfg, 111, 222, 40, 1)).unwrap());
        let ev = Event::Submit { payer: 111, payee: 222, amount: 40, nonce: 1, sig: wallet_sig };
        assert!(s.apply(&auth, &ev), "a wallet-signed transfer is accepted");
        j.append(&ev).unwrap();
        // An Ed25519 signature can't stand in for a wallet account, nor a wallet signature for another payload.
        let wrong = Event::Submit { payer: 111, payee: 222, amount: 41, nonce: 2,
            sig: Sig::Eth(eip712::sign(&ak, &pay_msg(&cfg, 111, 222, 40, 2)).unwrap()) };
        assert!(!s.apply(&auth, &wrong));
        let ed_sig = zeptoverse::crypto::sign(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]), &pay_msg(&cfg, 111, 222, 5, 3));
        assert!(!s.apply(&auth, &Event::Submit { payer: 111, payee: 222, amount: 5, nonce: 3, sig: ed_sig }));
        drop(j);
        let mut s2 = d.genesis().unwrap();
        let j2 = Journal::open(p, &mut s2, &auth).unwrap();
        assert_eq!((j2.seq, s2.queue.len()), (1, 1), "the wallet-signed event replays from the log");
    }

    #[test]
    fn deployment_rules_hold_for_wallets() {
        let (_, aa) = eth(7);
        let (_, bb) = eth(8);
        // one wallet behind two approver ids: refused
        assert!(dep(json!({"id": 111, "key": ed(1), "balance": 5}), json!({"id": 1, "ethAddress": bb}), json!({"id": 2, "ethAddress": bb}))
            .unwrap().genesis().is_err());
        // same wallet as an account and an approver: refused
        assert!(dep(json!({"id": 111, "ethAddress": aa, "balance": 5}), json!({"id": 1, "ethAddress": aa}), json!({"id": 2, "key": ed(4)}))
            .unwrap().genesis().is_err());
        // both a key and an address, or neither: refused
        assert!(dep(json!({"id": 111, "key": ed(1), "ethAddress": aa, "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)}))
            .unwrap().genesis().is_err());
        assert!(dep(json!({"id": 111, "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)}))
            .unwrap().genesis().is_err());
        // a mistyped checksummed address: refused
        let mut typo = aa.clone().into_bytes();
        let i = typo.iter().rposition(|c| c.is_ascii_alphabetic() && *c != b'x').unwrap();
        typo[i] ^= 0x20;
        assert!(dep(json!({"id": 111, "ethAddress": String::from_utf8(typo).unwrap(), "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)}))
            .unwrap().genesis().is_err());
        // wallets and Ed25519 approvers mix freely: two different people, two approvals
        assert!(dep(json!({"id": 111, "key": ed(1), "balance": 5}), json!({"id": 1, "ethAddress": aa}), json!({"id": 2, "key": ed(4)}))
            .unwrap().genesis().is_ok());
    }

    #[test]
    fn ed25519_only_fingerprints_are_unchanged() {
        // Pinned before wallet support existed: adding wallets must not change any running deployment.
        let d = dep(json!({"id": 111, "key": ed(1), "balance": 5}), json!({"id": 1, "key": ed(3)}), json!({"id": 2, "key": ed(4)})).unwrap();
        assert_eq!(format!("{:032x}", d.fingerprint().unwrap()), "3771fd35da1bfdbf91b2e41051885610");
    }
}
