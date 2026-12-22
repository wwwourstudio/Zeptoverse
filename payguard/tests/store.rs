//! The durable log: payguard survives a restart, and a log someone edited is refused, even if they
//! recompute every hash, because every passkey signature is checked again on replay.
use payguard::store::{Command, Store};
use payguard::*;
use std::sync::atomic::{AtomicU32, Ordering};
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn sig(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&p256(seed), RP, ORIGIN, 5, msg)
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: BankAccount { routing: "021000021".into(), number: n.into() } }
}
fn tmp() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("payguard-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("payguard.log").to_string_lossy().into_owned()
}

/// Acme known good, then its details change and a $48,200 payment is held (payment 0).
fn setup(path: &str) -> Store {
    let mut s = Store::create(path, vec![passkey(1)], 48).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222")], now: 0 }).unwrap();
    let m = s.guard().known_good_message(1).unwrap();
    s.apply(&Command::MarkKnownGood { supplier: 1, approver: 0, sig: sig(1, &m).into() }).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "99998888")], now: 5 }).unwrap();
    assert_eq!(s.apply(&Command::Submit { supplier: 1, amount: 48_200, now: 10 }).unwrap(), Some(0));
    s
}

#[test]
fn a_restart_keeps_every_supplier_payment_and_receipt() {
    let path = tmp();
    let before = {
        let s = setup(&path);
        assert!(matches!(s.guard().payment(0).unwrap().status, Status::Held { .. }));
        s.guard().receipts().to_vec()
    };
    let mut s = Store::open(&path).unwrap();
    assert_eq!(s.guard().receipts(), &before[..]);
    assert!(matches!(s.guard().payment(0).unwrap().status, Status::Held { deadline: 58 }));
    // The held payment can still be approved after the restart, and that is saved too.
    let m = s.guard().payment(0).unwrap().approval_message();
    s.apply(&Command::Approve { payment: 0, approver: 0, sig: sig(1, &m).into(), now: 20 }).unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.guard().payment(0).unwrap().status, Status::Released);
}

#[test]
fn a_rejected_command_is_not_written() {
    let path = tmp();
    let mut s = setup(&path);
    let lines = std::fs::read_to_string(&path).unwrap().lines().count();
    let m = s.guard().payment(0).unwrap().approval_message();
    let r = s.apply(&Command::Approve { payment: 0, approver: 0, sig: sig(9, &m).into(), now: 20 });
    assert_eq!(r, Err(payguard::store::StoreError::Rejected(Error::BadPasskey)));
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), lines);
}

#[test]
fn an_edited_line_is_refused() {
    let path = tmp();
    drop(setup(&path));
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("48200", "1")).unwrap();
    let e = Store::open(&path).err().unwrap();
    assert!(e.contains("line 5"), "{e}");
}

#[test]
fn a_removed_line_is_refused() {
    let path = tmp();
    drop(setup(&path));
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.remove(2);
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    assert!(Store::open(&path).err().unwrap().contains("line 3"));
}

#[test]
fn a_rewritten_log_with_fresh_hashes_still_fails_its_passkey_checks() {
    // An insider rewrites the log so the "paid before" approval names the scam account, and
    // recomputes every hash. The chain is consistent; the owner's signature no longer matches.
    let path = tmp();
    drop(setup(&path));
    let text = std::fs::read_to_string(&path).unwrap();
    let mut cmds: Vec<Command> = text.lines().skip(1).map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).map(|v| serde_json::from_value(v["body"].clone()).unwrap()).collect();
    // Move the known-good mark after the change, so it applies to the scam account.
    let mark = cmds.remove(1);
    cmds.insert(2, mark);
    // Forge: write the reordered commands directly, with a valid chain.
    let path2 = tmp();
    payguard::store::write_unchecked(&path2, vec![passkey(1)], 48, &cmds).unwrap();
    let e = Store::open(&path2).err().unwrap();
    assert!(e.contains("passkey") || e.contains("BadPasskey"), "{e}");
}

#[test]
fn a_torn_last_line_from_a_crash_is_dropped() {
    let path = tmp();
    drop(setup(&path));
    let good = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{good}{{\"seq\":6,\"prev\":\"ab")).unwrap();
    let mut s = Store::open(&path).unwrap();
    assert!(matches!(s.guard().payment(0).unwrap().status, Status::Held { .. }));
    // Writing continues cleanly after the dropped fragment.
    s.apply(&Command::Tick { now: 100 }).unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.guard().payment(0).unwrap().status, Status::Cancelled(CancelReason::NoAnswer));
}

#[test]
fn only_one_writer_at_a_time() {
    let path = tmp();
    let _s = setup(&path);
    assert!(Store::open(&path).err().unwrap().contains("locked"));
}

#[test]
fn create_refuses_to_overwrite_an_existing_log() {
    let path = tmp();
    drop(setup(&path));
    assert!(Store::create(&path, vec![passkey(1)], 48).is_err());
    assert!(Store::open(&path).is_ok());
}

#[test]
fn every_command_kind_survives_a_restart() {
    use ed25519_dalek::Signer;
    let path = tmp();
    let receipts = {
        let mut s = setup(&path);
        let m = s.guard().payment(0).unwrap().refusal_message();
        s.apply(&Command::Refuse { payment: 0, approver: 0, sig: sig(1, &m).into(), now: 11 }).unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let m = s.guard().supplier_key_message(1, &sk.verifying_key()).unwrap();
        s.apply(&Command::RegisterSupplierKey { supplier: 1, key: sk.verifying_key().into(), approver: 0, sig: sig(1, &m).into() }).unwrap();
        let acct = BankAccount { routing: "021000021".into(), number: "55554444".into() };
        let m = zeptoverse::crypto::msg_bytes(&s.guard().supplier_change_message(1, &acct).unwrap());
        s.apply(&Command::SupplierChange { supplier: 1, account: acct, sig: sk.sign(&m).into(), now: 12 }).unwrap();
        let m = s.guard().add_approver_message(&passkey(2));
        s.apply(&Command::AddApprover { passkey: (&passkey(2)).into(), by: 0, sig: sig(1, &m).into() }).unwrap();
        let m = s.guard().remove_approver_message(0);
        s.apply(&Command::RemoveApprover { index: 0, by: 1, sig: sig(2, &m).into() }).unwrap();
        assert_eq!(s.apply(&Command::Submit { supplier: 1, amount: 7, now: 13 }).unwrap(), Some(1));
        s.guard().receipts().to_vec()
    };
    let s = Store::open(&path).unwrap();
    assert_eq!(s.guard().receipts(), &receipts[..]);
    assert_eq!(s.guard().payment(1).unwrap().status, Status::Released);
    assert_eq!(verify_receipts(s.guard().receipts()), Ok(()));
}

#[test]
fn verify_checks_a_log_without_changing_it() {
    let path = tmp();
    drop(setup(&path));
    let good = std::fs::read_to_string(&path).unwrap();
    let torn = format!("{good}{{\"seq\":5");
    std::fs::write(&path, &torn).unwrap();
    let sum = payguard::store::verify(&path).unwrap();
    assert_eq!((sum.lines, sum.payments, sum.torn_tail), (5, 1, true));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), torn, "verify must not modify the file");
    // It works while a writer holds the lock, and it refuses an edited log.
    std::fs::write(&path, &good).unwrap();
    let s = Store::open(&path).unwrap();
    assert_eq!(payguard::store::verify(&path).unwrap().head, s.head());
    drop(s);
    std::fs::write(&path, good.replace("48200", "1")).unwrap();
    assert!(payguard::store::verify(&path).unwrap_err().contains("line 5"));
}
