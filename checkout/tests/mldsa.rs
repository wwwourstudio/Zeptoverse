//! Buyers and guardians with ML-DSA-65 (post-quantum) keys, next to ones with passkeys.
use checkout::escrow::ModelEscrow;
use checkout::*;
use zeptoverse::approver::{ApproverKey, ApproverSig};
use zeptoverse::mldsa::SecretKey;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const SITE: &str = "pay.example";
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const HOUR: u64 = 3600;

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: SITE.into(), origins: vec![format!("https://{SITE}")] }
}
fn pass_sig(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&p256(seed), SITE, &format!("https://{SITE}"), 5, msg)
}
fn pq(seed: u8) -> ApproverKey {
    ApproverKey::ml_dsa(&SecretKey::from_seed(&[seed; 32]), SITE)
}
fn pq_sig(seed: u8, msg: &[u128]) -> ApproverSig {
    ApproverSig::ml_dsa(&SecretKey::from_seed(&[seed; 32]), SITE, msg)
}
fn cfg() -> Config {
    Config::default_for(Addr::test(1), Addr::test(2), Addr::test(3), 100, [7; 32])
}
/// One held order of 5,000 for a buyer with these keys.
fn held(mut svc: Service, key: ApproverKey, guardian: Option<ApproverKey>) -> (Service, ModelEscrow, u64) {
    let mut esc = ModelEscrow::new();
    esc.mint(BUYER, 10_000);
    svc.add_buyer_keys(BUYER, key, guardian).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    let info = svc.quote(BUYER, SHOP, 5_000, 0).unwrap();
    let pid = esc.pay(BUYER, &info, 5_000).unwrap();
    let o = svc.open(&mut esc, pid, 0).unwrap();
    (svc, esc, o)
}

#[test]
fn an_ml_dsa_buyer_cancels_or_confirms_delivery() {
    let (mut s, mut esc, o) = held(Service::new(cfg()), pq(1), None);
    let m = s.order(o).unwrap().cancel_message();
    s.cancel(&mut esc, o, Canceller::Buyer, &pq_sig(1, &m), HOUR).unwrap();
    assert_eq!(esc.balance(BUYER), 10_000);

    let (mut s, mut esc, o) = held(Service::new(cfg()), pq(1), None);
    let m = s.order(o).unwrap().release_message();
    s.release_early(&mut esc, o, &pq_sig(1, &m), HOUR).unwrap();
    assert_eq!(s.order(o).unwrap().status, Status::Released);
}

#[test]
fn buyer_and_guardian_can_use_different_kinds() {
    let (mut s, mut esc, o) = held(Service::new(cfg()), passkey(1).into(), Some(pq(2)));
    let m = s.order(o).unwrap().cancel_message();
    s.cancel(&mut esc, o, Canceller::Guardian, &pq_sig(2, &m), HOUR).unwrap();
    assert_eq!(esc.balance(BUYER), 10_000);

    let (mut s, mut esc, o) = held(Service::new(cfg()), pq(1), Some(passkey(2).into()));
    let m = s.order(o).unwrap().cancel_message();
    s.cancel(&mut esc, o, Canceller::Guardian, &pass_sig(2, &m), HOUR).unwrap();
    assert_eq!(esc.balance(BUYER), 10_000);
}

#[test]
fn a_signature_that_does_not_fit_moves_nothing() {
    let (mut s, mut esc, o) = held(Service::new(cfg()), pq(1), Some(pq(2)));
    let (cancel, release) = (s.order(o).unwrap().cancel_message(), s.order(o).unwrap().release_message());
    let other_site = ApproverSig::ml_dsa(&SecretKey::from_seed(&[1; 32]), "other.example", &release);
    for sig in [pq_sig(3, &release), pq_sig(2, &release), pq_sig(1, &cancel), pass_sig(1, &release).into(), other_site] {
        assert_eq!(s.release_early(&mut esc, o, &sig, HOUR), Err(Error::BadPasskey));
    }
    for (by, sig) in [(Canceller::Buyer, pq_sig(2, &cancel)), (Canceller::Guardian, pq_sig(1, &cancel)), (Canceller::Buyer, pq_sig(1, &release))] {
        assert_eq!(s.cancel(&mut esc, o, by, &sig, HOUR), Err(Error::BadPasskey));
    }
    assert_eq!((esc.held(), esc.balance(SHOP), esc.balance(BUYER)), (5_000, 0, 5_000));
}

#[test]
fn a_restart_keeps_the_keys_and_checks_the_signatures_again() {
    let path = std::env::temp_dir().join(format!("checkout-{}-mldsa.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let p = path.to_str().unwrap();
    let (s, mut esc, o) = held(Service::create(p, cfg()).unwrap(), pq(1), Some(passkey(2).into()));
    let m = s.order(o).unwrap().cancel_message();
    drop(s);
    let mut s = Service::reopen(p, &mut esc).unwrap();
    assert_eq!(s.cancel(&mut esc, o, Canceller::Buyer, &pq_sig(3, &m), HOUR), Err(Error::BadPasskey));
    s.cancel(&mut esc, o, Canceller::Buyer, &pq_sig(1, &m), HOUR).unwrap();
    drop(s);
    let s = Service::reopen(p, &mut esc).unwrap(); // replays the cancel, signature included
    assert_eq!(s.order(o).unwrap().status, Status::Cancelled(CancelReason::Buyer));
    let _ = std::fs::remove_file(&path);
}

/// Logs written before ML-DSA keys existed: a passkey is written exactly as it was.
#[test]
fn a_passkey_is_written_as_it_always_was() {
    let path = std::env::temp_dir().join(format!("checkout-{}-oldkeys.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut s = Service::create(path.to_str().unwrap(), cfg()).unwrap();
    s.add_buyer(BUYER, passkey(1), None).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let k = hex::encode(p256(1).verifying_key().to_sec1_point(false).as_bytes());
    let want = format!(r#""passkey":{{"key":"{k}","rp_id":"{SITE}","origins":["https://{SITE}"]}},"guardian":null}}"#);
    assert!(text.contains(&want), "{text}");
    let _ = std::fs::remove_file(&path);
}
