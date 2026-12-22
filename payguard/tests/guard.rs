//! What payguard promises, as tests. The core promise: money never goes to a bank account that
//! changed (or that we have never paid) unless a named approver confirmed that exact payment with
//! a passkey before its deadline.
use ed25519_dalek::Signer;
use payguard::*;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";
const UP_UV: u8 = 0x05;

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn approve_sig(seed: u8, msg: &[u128]) -> zeptoverse::webauthn::Assertion {
    sign_for_test(&p256(seed), RP, ORIGIN, UP_UV, msg)
}
fn acct(n: &str) -> BankAccount {
    BankAccount { routing: "021000021".into(), number: n.into() }
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: acct(n) }
}

/// Owner (seed 1) is the only approver. Acme was paid before at 11112222 (imported as known good).
fn guard() -> Guard {
    let mut g = Guard::new(vec![passkey(1)], 48);
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "33334444")], 0);
    known_good(&mut g, 1);
    known_good(&mut g, 2);
    g
}

fn known_good(g: &mut Guard, id: u64) {
    let m = g.known_good_message(id).unwrap();
    g.mark_known_good(id, 0, &approve_sig(1, &m)).unwrap();
}

fn register_key(g: &mut Guard, id: u64, key: ed25519_dalek::VerifyingKey) {
    let m = g.supplier_key_message(id, &key).unwrap();
    g.register_supplier_key(id, key, 0, &approve_sig(1, &m)).unwrap();
}

#[test]
fn known_good_account_is_paid_without_a_hold() {
    let mut g = guard();
    let p = g.submit(1, 48_200, 10).unwrap();
    assert_eq!(g.payment(p).unwrap().status, Status::Released);
}

#[test]
fn changed_bank_details_hold_the_next_payment() {
    let mut g = guard();
    let ev = g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    assert!(ev.iter().any(|e| matches!(e, Event::BankDetailsChanged { supplier: 1, .. })));
    let p = g.submit(1, 48_200, 10).unwrap();
    let pay = g.payment(p).unwrap();
    assert_eq!(pay.status, Status::Held { deadline: 58 });
    assert!(pay.reasons.contains(&HoldReason::AccountNotConfirmed));
    // Other suppliers keep flowing.
    let q = g.submit(2, 900, 10).unwrap();
    assert_eq!(g.payment(q).unwrap().status, Status::Released);
}

#[test]
fn new_supplier_is_held_until_confirmed() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "33334444"), rec(3, "Fabrikam", "55556666")], 1);
    let p = g.submit(3, 100, 2).unwrap();
    assert!(matches!(g.payment(p).unwrap().status, Status::Held { .. }));
}

#[test]
fn passkey_confirmation_releases_and_trusts_the_account() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().approval_message();
    g.approve(p, 0, &approve_sig(1, &msg), 20).unwrap();
    assert_eq!(g.payment(p).unwrap().status, Status::Released);
    // The next payment to the now-confirmed account goes straight through.
    let q = g.submit(1, 1_000, 30).unwrap();
    assert_eq!(g.payment(q).unwrap().status, Status::Released);
}

#[test]
fn no_answer_by_the_deadline_cancels_never_releases() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    g.tick(59);
    assert_eq!(g.payment(p).unwrap().status, Status::Cancelled(CancelReason::NoAnswer));
    // A late approval does nothing.
    let msg = g.payment(p).unwrap().approval_message();
    assert_eq!(g.approve(p, 0, &approve_sig(1, &msg), 60), Err(Error::NotHeld));
}

#[test]
fn an_approval_after_the_deadline_is_refused_even_before_tick() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().approval_message();
    assert_eq!(g.approve(p, 0, &approve_sig(1, &msg), 59), Err(Error::PastDeadline));
    assert!(matches!(g.payment(p).unwrap().status, Status::Held { .. }));
}

#[test]
fn approval_is_bound_to_the_exact_payment() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let a = g.submit(1, 100, 10).unwrap();
    let b = g.submit(1, 48_200, 10).unwrap();
    // The owner approved the small payment; that approval cannot release the big one.
    let msg_a = g.payment(a).unwrap().approval_message();
    assert_eq!(g.approve(b, 0, &approve_sig(1, &msg_a), 11), Err(Error::BadPasskey));
    assert!(matches!(g.payment(b).unwrap().status, Status::Held { .. }));
}

#[test]
fn wrong_key_unknown_approver_and_missing_user_verification_are_refused() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().approval_message();
    assert_eq!(g.approve(p, 0, &approve_sig(9, &msg), 11), Err(Error::BadPasskey));
    assert_eq!(g.approve(p, 7, &approve_sig(1, &msg), 11), Err(Error::UnknownApprover));
    let no_uv = sign_for_test(&p256(1), RP, ORIGIN, 0x01, &msg);
    assert_eq!(g.approve(p, 0, &no_uv, 11), Err(Error::BadPasskey));
}

#[test]
fn a_changed_account_after_submit_cannot_ride_an_old_approval() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().approval_message();
    // The payment is pinned to the account it was submitted for.
    g.sync(&[rec(1, "Acme Supplies Ltd", "77776666"), rec(2, "Northwind Traders", "33334444")], 12);
    g.approve(p, 0, &approve_sig(1, &msg), 13).unwrap();
    assert_eq!(g.payment(p).unwrap().account, acct("99998888").fingerprint());
    // The newer account is still unconfirmed.
    let q = g.submit(1, 10, 14).unwrap();
    assert!(matches!(g.payment(q).unwrap().status, Status::Held { .. }));
}

#[test]
fn refusing_cancels_and_flags_the_account_everywhere() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().refusal_message();
    g.refuse(p, 0, &approve_sig(1, &msg), 11).unwrap();
    assert_eq!(g.payment(p).unwrap().status, Status::Cancelled(CancelReason::Refused));
    assert!(g.is_flagged(&acct("99998888")));
    // Any later payment to that account, for any supplier, is blocked outright.
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "99998888")], 12);
    let q = g.submit(2, 5, 13).unwrap();
    assert_eq!(g.payment(q).unwrap().status, Status::Cancelled(CancelReason::FlaggedAccount));
}

#[test]
fn look_alike_supplier_names_are_flagged() {
    let mut g = guard();
    let ev = g.sync(
        &[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "33334444"), rec(3, "Acrne Supplies Limited", "12345678")],
        1,
    );
    assert!(ev.iter().any(|e| matches!(e, Event::LookAlike { supplier: 3, resembles: 1 })), "{ev:?}");
    let p = g.submit(3, 100, 2).unwrap();
    assert!(g.payment(p).unwrap().reasons.contains(&HoldReason::LooksLike(1)));
}

#[test]
fn an_account_shared_with_another_supplier_is_flagged() {
    let mut g = guard();
    let ev = g.sync(&[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "11112222")], 1);
    assert!(ev.iter().any(|e| matches!(e, Event::SharedAccount { supplier: 2, with: 1 })), "{ev:?}");
    let p = g.submit(2, 100, 2).unwrap();
    assert!(g.payment(p).unwrap().reasons.contains(&HoldReason::SharedAccount(1)));
}

#[test]
fn a_supplier_signed_change_is_trusted_without_a_hold() {
    let mut g = guard();
    let sk = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    register_key(&mut g, 1, sk.verifying_key());
    let new = acct("55554444");
    let msg = zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &new).unwrap());
    let ev = g.supplier_change(1, new.clone(), &sk.sign(&msg), 7).unwrap();
    assert!(matches!(ev, Event::SupplierSignedChange { supplier: 1, .. }));
    let p = g.submit(1, 100, 8).unwrap();
    assert_eq!(g.payment(p).unwrap().status, Status::Released);
    // The same signature can't be replayed to switch back later.
    assert_eq!(g.supplier_change(1, new, &sk.sign(&msg), 9), Err(Error::BadSignature));
}

#[test]
fn a_forged_supplier_change_is_refused() {
    let mut g = guard();
    let sk = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    register_key(&mut g, 1, sk.verifying_key());
    let new = acct("55554444");
    let msg = zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &new).unwrap());
    let thief = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    assert_eq!(g.supplier_change(1, new, &thief.sign(&msg), 7), Err(Error::BadSignature));
}

#[test]
fn approvers_change_only_with_an_existing_approvers_passkey() {
    let mut g = guard();
    let msg = g.add_approver_message(&passkey(2));
    assert_eq!(g.add_approver(passkey(2), 0, &approve_sig(2, &msg)), Err(Error::BadPasskey));
    g.add_approver(passkey(2), 0, &approve_sig(1, &msg)).unwrap();
    // The same approval can't add the key twice (the message carries a counter).
    assert_eq!(g.add_approver(passkey(2), 0, &approve_sig(1, &msg)), Err(Error::BadPasskey));
    // The last approver can't be removed.
    let rm = g.remove_approver_message(1);
    g.remove_approver(1, 0, &approve_sig(1, &rm)).unwrap();
    let rm = g.remove_approver_message(0);
    assert_eq!(g.remove_approver(0, 0, &approve_sig(1, &rm)), Err(Error::LastApprover));
}

#[test]
fn receipts_form_a_chain_and_tampering_is_found() {
    let mut g = guard();
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let p = g.submit(1, 48_200, 10).unwrap();
    let msg = g.payment(p).unwrap().approval_message();
    g.approve(p, 0, &approve_sig(1, &msg), 20).unwrap();
    let mut r = g.receipts().to_vec();
    assert!(r.len() >= 4);
    assert_eq!(verify_receipts(&r), Ok(()));
    let i = r.iter().position(|x| x.event.contains("48200")).unwrap();
    r[i].event = r[i].event.replace("48200", "1");
    assert_eq!(verify_receipts(&r), Err(i));
    let mut r = g.receipts().to_vec();
    r.remove(1);
    assert_eq!(verify_receipts(&r), Err(1));
}

#[test]
fn unknown_supplier_and_zero_amount_are_rejected() {
    let mut g = guard();
    assert_eq!(g.submit(99, 1, 0), Err(Error::UnknownSupplier));
    assert_eq!(g.submit(1, 0, 0), Err(Error::ZeroAmount));
}

#[test]
fn marking_an_account_known_good_needs_an_approvers_passkey() {
    let mut g = guard();
    // A scammer who changed the details can't then declare the new account "paid before".
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 5);
    let m = g.known_good_message(1).unwrap();
    assert_eq!(g.mark_known_good(1, 0, &approve_sig(9, &m)), Err(Error::BadPasskey));
    let p = g.submit(1, 100, 6).unwrap();
    assert!(matches!(g.payment(p).unwrap().status, Status::Held { .. }));
    // The approval names the account: it can't be reused after the details change again.
    let m = g.known_good_message(1).unwrap();
    let sig = approve_sig(1, &m);
    g.sync(&[rec(1, "Acme Supplies Ltd", "77776666"), rec(2, "Northwind Traders", "33334444")], 7);
    assert_eq!(g.mark_known_good(1, 0, &sig), Err(Error::BadPasskey));
}

#[test]
fn registering_a_supplier_key_needs_an_approvers_passkey() {
    let mut g = guard();
    let thief = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    let m = g.supplier_key_message(1, &thief.verifying_key()).unwrap();
    assert_eq!(g.register_supplier_key(1, thief.verifying_key(), 0, &approve_sig(9, &m)), Err(Error::BadPasskey));
    let new = acct("55554444");
    let msg = zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &new).unwrap());
    assert_eq!(g.supplier_change(1, new, &thief.sign(&msg), 7), Err(Error::NoSupplierKey));
}

#[test]
fn a_deadline_far_in_the_future_does_not_overflow() {
    let mut g = Guard::new(vec![passkey(1)], u64::MAX);
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222")], 0);
    let p = g.submit(1, 1, 5).unwrap();
    assert_eq!(g.payment(p).unwrap().status, Status::Held { deadline: u64::MAX });
}
