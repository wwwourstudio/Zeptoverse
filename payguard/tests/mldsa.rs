//! Approvers with ML-DSA-65 (post-quantum) keys, next to approvers with passkeys.
use payguard::store::{verify, write_unchecked, Command, Store, StoreError};
use payguard::*;
use zeptoverse::approver::{ApproverKey, ApproverSig};
use zeptoverse::mldsa::SecretKey;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const SITE: &str = "payguard.example";

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: SITE.into(), origins: vec![format!("https://{SITE}")] }
}
fn pass_sig(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&p256(seed), SITE, &format!("https://{SITE}"), 5, msg)
}
fn pq(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32])
}
fn pq_key(seed: u8) -> ApproverKey {
    ApproverKey::ml_dsa(&pq(seed), SITE)
}
fn pq_sig(seed: u8, msg: &[u128]) -> ApproverSig {
    ApproverSig::ml_dsa(&pq(seed), SITE, msg)
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: BankAccount { routing: "021000021".into(), number: n.into() } }
}
/// Approver 0 has a passkey, approver 1 an ML-DSA key; payment 0 is held.
fn guard() -> Guard {
    let mut g = Guard::new(vec![passkey(1).into(), pq_key(2)], 48);
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222")], 0);
    g.submit(1, 48_200, 10).unwrap();
    g
}
fn log(tag: &str) -> String {
    let p = std::env::temp_dir().join(format!("payguard-mldsa-{tag}-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(format!("{}.snap", p.display()));
    p.display().to_string()
}

#[test]
fn an_ml_dsa_approver_releases_and_refuses_like_a_passkey_one() {
    let mut g = guard();
    let m = g.payment(0).unwrap().approval_message();
    g.approve(0, 1, &pq_sig(2, &m), 11).unwrap();
    assert_eq!(g.payment(0).unwrap().status, Status::Released);

    let mut g = guard();
    let m = g.payment(0).unwrap().refusal_message();
    g.refuse(0, 1, &pq_sig(2, &m), 11).unwrap();
    assert_eq!(g.payment(0).unwrap().status, Status::Cancelled(CancelReason::Refused));

    let mut g = guard();
    let m = g.payment(0).unwrap().approval_message();
    g.approve(0, 0, &pass_sig(1, &m), 11).unwrap(); // and the passkey approver still can
}

#[test]
fn a_signature_that_does_not_fit_releases_nothing() {
    let mut g = guard();
    let p = g.payment(0).unwrap();
    let (yes, no) = (p.approval_message(), p.refusal_message());
    let mut flipped = pq_sig(2, &yes);
    if let ApproverSig::MlDsa65(b) = &mut flipped {
        b[100] ^= 1;
    }
    let tries: Vec<(&str, usize, ApproverSig)> = vec![
        ("another ML-DSA key", 1, pq_sig(3, &yes)),
        ("the refusal's signature", 1, pq_sig(2, &no)),
        ("one flipped bit", 1, flipped),
        ("a passkey for the ML-DSA approver", 1, pass_sig(1, &yes).into()),
        ("an ML-DSA key for the passkey approver", 0, pq_sig(2, &yes)),
        // A passkey only signs for its own site; an ML-DSA key signs which site it means.
        ("the same key's approval at another site", 1, ApproverSig::ml_dsa(&pq(2), "other.example", &yes)),
        // What the same key would sign as a ledger account, over the same numbers.
        ("a bare ledger signature", 1, match pq(2).sign(&yes) { zeptoverse::crypto::Sig::MlDsa65(b) => ApproverSig::MlDsa65(b), _ => unreachable!() }),
    ];
    for (what, who, sig) in tries {
        assert_eq!(g.approve(0, who, &sig, 11), Err(Error::BadPasskey), "{what}");
        assert!(matches!(g.payment(0).unwrap().status, Status::Held { .. }), "{what}");
    }
    assert_eq!(g.approve(0, 1, &pq_sig(2, &yes), 59), Err(Error::PastDeadline));
}

#[test]
fn an_approver_can_be_moved_from_a_passkey_to_ml_dsa() {
    let mut g = Guard::new(vec![passkey(1)], 48);
    let m = g.add_approver_message(&pq_key(2));
    assert_ne!(m, g.add_approver_message(&ApproverKey::ml_dsa(&pq(2), "other.example")), "the approval names the site too");
    assert_eq!(g.add_approver(pq_key(3), 0, &pass_sig(1, &m)), Err(Error::BadPasskey), "approved another key");
    assert_eq!(g.add_approver(pq_key(2), 0, &pass_sig(1, &m)), Ok(1));
    // The new one removes the old one; from here on only ML-DSA counts.
    let m = g.remove_approver_message(0);
    g.remove_approver(0, 1, &pq_sig(2, &m)).unwrap();
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222")], 0);
    let p = g.submit(1, 5, 10).unwrap();
    let m = g.payment(p).unwrap().approval_message();
    assert_eq!(g.approve(p, 0, &pass_sig(1, &m), 11), Err(Error::BadPasskey));
    g.approve(p, 0, &pq_sig(2, &m), 11).unwrap();
}

#[test]
fn the_log_keeps_ml_dsa_keys_and_checks_their_signatures_again() {
    let path = log("log");
    let mut s = Store::create(&path, vec![passkey(1).into(), pq_key(2)], 48).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222")], now: 0 }).unwrap();
    s.apply(&Command::Submit { supplier: 1, amount: 48_200, now: 10 }).unwrap();
    let m = s.guard().payment(0).unwrap().approval_message();
    let forged = Command::Approve { payment: 0, approver: 1, sig: pq_sig(3, &m).into(), now: 11 };
    assert_eq!(s.apply(&forged), Err(StoreError::Rejected(Error::BadPasskey)));
    let good = pq_sig(2, &m).to_hex();
    for bad in [&good[..good.len() - 2], &format!("{good}00"), "05", ""] {
        assert!(matches!(s.apply(&Command::Approve { payment: 0, approver: 1, sig: payguard::store::Hex(bad.into()), now: 11 }), Err(StoreError::Malformed(_))));
    }
    s.apply(&Command::Approve { payment: 0, approver: 1, sig: pq_sig(2, &m).into(), now: 11 }).unwrap();
    let add = s.guard().add_approver_message(&pq_key(4));
    s.apply(&Command::AddApprover { passkey: (&pq_key(4)).into(), by: 1, sig: pq_sig(2, &add).into() }).unwrap();
    let receipts = s.guard().receipts().to_vec();
    s.snapshot().unwrap();
    drop(s);
    verify(&path).unwrap(); // from the first line, every signature
    let mut s = Store::open(&path).unwrap(); // from the snapshot
    assert_eq!(s.guard().receipts(), &receipts[..]);
    let rm = s.guard().remove_approver_message(0);
    s.apply(&Command::RemoveApprover { index: 0, by: 2, sig: pq_sig(4, &rm).into() }).unwrap();
    drop(s);

    // Someone rewrites the log with fresh hashes: they still need the approver's key.
    let path = log("forged");
    write_unchecked(&path, vec![pq_key(2)], 48, &[
        Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222")], now: 0 },
        Command::Submit { supplier: 1, amount: 48_200, now: 10 },
        Command::Approve { payment: 0, approver: 0, sig: pq_sig(3, &m).into(), now: 11 },
    ]).unwrap();
    assert!(Store::open(&path).err().unwrap().contains("line 4"));
}

/// Logs written before ML-DSA keys existed: a passkey is written, and read, exactly as it was.
#[test]
fn a_passkey_is_written_as_it_always_was() {
    let path = log("old");
    drop(Store::create(&path, vec![passkey(1)], 48).unwrap());
    let first = std::fs::read_to_string(&path).unwrap();
    let p = hex::encode(p256(1).verifying_key().to_sec1_point(false).as_bytes());
    let want = format!(r#""body":{{"approvers":[{{"key":"{p}","origins":["https://{SITE}"],"rp_id":"{SITE}"}}],"hold_ticks":48,"payguard_log":1}}"#);
    assert!(first.contains(&want), "{first}");
}
