//! The plan's "Rules by trust level", one test each, plus the escrow's money guarantees.
use checkout::escrow::{Escrow, EscrowError, ModelEscrow, PaymentId, PaymentInfo, PaymentState};
use checkout::*;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const RP: &str = "pay.example";
const ORIGIN: &str = "https://pay.example";
const OPERATOR: Addr = Addr::test(1);
const FEES: Addr = Addr::test(2);
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const OTHER_SHOP: Addr = Addr::test(21);
const THIEF: Addr = Addr::test(99);
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *key(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn sign(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&key(seed), RP, ORIGIN, 5, msg)
}

struct World {
    svc: Service,
    esc: ModelEscrow,
}

/// One buyer (passkey seed 1, guardian seed 2) with $10,000; shops 20 and 21.
fn world() -> World {
    let mut svc = Service::new(Config::default_for(OPERATOR, FEES, Addr::test(3), 100, [7; 32]));
    svc.add_buyer(BUYER, passkey(1), Some(passkey(2))).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    svc.add_merchant(OTHER_SHOP, 0).unwrap();
    let mut esc = ModelEscrow::new();
    esc.mint(BUYER, 1_000_000);
    World { svc, esc }
}

/// The buyer's wallet pays exactly what the checkout quoted, then the service decides.
fn buy(w: &mut World, merchant: Addr, amount: u64, now: u64) -> u64 {
    let info = w.svc.quote(BUYER, merchant, amount, now).unwrap();
    let pid = w.esc.pay(BUYER, &info, amount).unwrap();
    w.svc.open(&mut w.esc, pid, now).unwrap()
}

fn net(amount: u64) -> u64 {
    amount - amount * 40 / 10_000
}

#[test]
fn a_first_order_from_an_unknown_shop_is_held_up_to_seven_days() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Held { until: 7 * DAY, reason: HoldReason::FirstOrder });
    assert_eq!(w.esc.balance(SHOP), 0);
    // Nobody cancelled: it settles once the window ends.
    w.svc.tick(&mut w.esc, 7 * DAY);
    assert_eq!(w.esc.balance(SHOP), 0, "not before the window ends");
    w.svc.tick(&mut w.esc, 7 * DAY + 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    assert_eq!(w.esc.balance(SHOP), net(5_000));
    assert_eq!(w.esc.balance(FEES), 5_000 - net(5_000));
}

#[test]
fn a_familiar_shop_under_the_daily_limit_is_paid_at_once() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    w.svc.tick(&mut w.esc, 7 * DAY + 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    let o2 = buy(&mut w, SHOP, 5_000, 8 * DAY);
    assert_eq!(w.svc.order(o2).unwrap().status, Status::Released);
    assert_eq!(w.esc.balance(SHOP), 2 * net(5_000));
}

#[test]
fn confirming_delivery_releases_early() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let m = w.svc.order(o).unwrap().release_message();
    w.svc.release_early(&mut w.esc, o, &sign(1, &m), HOUR).unwrap();
    assert_eq!(w.esc.balance(SHOP), net(5_000));
}

#[test]
fn the_buyer_cancels_and_gets_every_cent_back() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let m = w.svc.order(o).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, o, Canceller::Buyer, &sign(1, &m), DAY).unwrap();
    assert_eq!(w.svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Buyer));
    assert_eq!(w.esc.balance(BUYER), 1_000_000);
    assert_eq!(w.esc.balance(SHOP), 0);
    assert_eq!(w.esc.balance(FEES), 0, "no fee on a cancelled order");
}

#[test]
fn a_guardian_can_cancel_but_never_release() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let rel = w.svc.order(o).unwrap().release_message();
    assert_eq!(w.svc.release_early(&mut w.esc, o, &sign(2, &rel), HOUR), Err(Error::BadPasskey));
    let m = w.svc.order(o).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, o, Canceller::Guardian, &sign(2, &m), HOUR).unwrap();
    assert_eq!(w.esc.balance(BUYER), 1_000_000);
}

#[test]
fn a_large_purchase_from_a_familiar_shop_waits_a_day() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    w.svc.tick(&mut w.esc, 7 * DAY + 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    let big = buy(&mut w, SHOP, 60_000, 8 * DAY);
    assert_eq!(w.svc.order(big).unwrap().status, Status::Held { until: 9 * DAY, reason: HoldReason::Large });
}

#[test]
fn spending_past_the_daily_limit_is_held() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 1_000, 0);
    w.svc.tick(&mut w.esc, 7 * DAY + 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    // Daily limit is $1,000. Four $300 orders: the fourth crosses it.
    let t = 8 * DAY;
    for _ in 0..3 {
        let o = buy(&mut w, SHOP, 30_000, t);
        assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    }
    let o = buy(&mut w, SHOP, 30_000, t);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Held { until: t + DAY, reason: HoldReason::DailyLimit });
    // A new day resets it.
    let o = buy(&mut w, SHOP, 30_000, t + DAY);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
}

#[test]
fn a_shop_with_a_refund_deposit_is_instant_even_on_a_first_order() {
    let mut w = world();
    w.svc.add_merchant(OTHER_SHOP, 20_000).unwrap();
    let o = buy(&mut w, OTHER_SHOP, 15_000, 0);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    // An order bigger than the deposit gets no badge treatment.
    let o = buy(&mut w, OTHER_SHOP, 25_000, 0);
    assert!(matches!(w.svc.order(o).unwrap().status, Status::Held { .. }));
}

#[test]
fn a_cancelled_shop_stays_unfamiliar() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let m = w.svc.order(o).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, o, Canceller::Buyer, &sign(1, &m), HOUR).unwrap();
    let o = buy(&mut w, SHOP, 5_000, DAY);
    assert!(matches!(w.svc.order(o).unwrap().status, Status::Held { reason: HoldReason::FirstOrder, .. }));
}

#[test]
fn cancel_after_the_window_or_twice_is_refused() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let m = w.svc.order(o).unwrap().cancel_message();
    assert_eq!(w.svc.cancel(&mut w.esc, o, Canceller::Buyer, &sign(1, &m), 7 * DAY + 1), Err(Error::PastDeadline));
    w.svc.cancel(&mut w.esc, o, Canceller::Buyer, &sign(1, &m), HOUR).unwrap();
    assert_eq!(w.svc.cancel(&mut w.esc, o, Canceller::Buyer, &sign(1, &m), HOUR), Err(Error::NotHeld));
}

#[test]
fn a_signature_for_one_order_does_not_work_on_another() {
    let mut w = world();
    let a = buy(&mut w, SHOP, 5_000, 0);
    let b = buy(&mut w, OTHER_SHOP, 5_000, 0);
    let m = w.svc.order(a).unwrap().cancel_message();
    assert_eq!(w.svc.cancel(&mut w.esc, b, Canceller::Buyer, &sign(1, &m), HOUR), Err(Error::BadPasskey));
    let rel = w.svc.order(a).unwrap().cancel_message();
    assert_eq!(w.svc.release_early(&mut w.esc, a, &sign(1, &rel), HOUR), Err(Error::BadPasskey), "a cancel signature can't release");
}

#[test]
fn the_service_only_opens_payments_it_quoted() {
    let mut w = world();
    let mut info = w.svc.quote(BUYER, SHOP, 5_000, 0).unwrap();
    info.max_fee_bps = 9_000; // the payer's signed terms differ from the quote
    let pid = w.esc.pay(BUYER, &info, 5_000).unwrap();
    assert_eq!(w.svc.open(&mut w.esc, pid, 0), Err(Error::NotQuoted));
    // The buyer is never stuck: they reclaim after the authorization expires.
    assert_eq!(w.esc.reclaim(BUYER, pid, info.authorization_expiry - 1), Err(EscrowError::NotExpired));
    w.esc.reclaim(BUYER, pid, info.authorization_expiry).unwrap();
    assert_eq!(w.esc.balance(BUYER), 1_000_000);
}

#[test]
fn a_quote_is_used_once() {
    let mut w = world();
    let info = w.svc.quote(BUYER, SHOP, 5_000, 0).unwrap();
    let p1 = w.esc.pay(BUYER, &info, 5_000).unwrap();
    w.svc.open(&mut w.esc, p1, 0).unwrap();
    assert_eq!(w.esc.pay(BUYER, &info, 5_000), Err(EscrowError::AlreadyExists));
    assert_eq!(w.svc.open(&mut w.esc, p1, 0), Err(Error::AlreadyOpen));
}

#[test]
fn the_escrow_only_pays_the_merchant_or_the_buyer() {
    let mut esc = ModelEscrow::new();
    esc.mint(BUYER, 10_000);
    let info = PaymentInfo { operator: OPERATOR, payer: BUYER, receiver: SHOP, token: Addr::test(3), max_amount: 10_000, pre_approval_expiry: 50, authorization_expiry: 100, refund_expiry: 100, min_fee_bps: 0, max_fee_bps: 100, fee_receiver: FEES, salt: [7; 32] };
    // Only the payer can put money in.
    assert_eq!(esc.pay(THIEF, &info, 10_000), Err(EscrowError::NotPayer));
    let id = esc.pay(BUYER, &info, 10_000).unwrap();
    // Nobody but the operator captures or voids, and the destination is fixed.
    assert_eq!(esc.capture(SHOP, id, 10_000, 0, 1), Err(EscrowError::NotOperator));
    assert_eq!(esc.void(THIEF, id), Err(EscrowError::NotOperator));
    assert_eq!(esc.reclaim(THIEF, id, 200), Err(EscrowError::NotPayer));
    assert_eq!(esc.capture(OPERATOR, id, 10_001, 0, 1), Err(EscrowError::OverCapturable));
    assert_eq!(esc.capture(OPERATOR, id, 10_000, 101, 1), Err(EscrowError::FeeTooHigh));
    assert_eq!(esc.capture(OPERATOR, id, 10_000, 100, 100), Err(EscrowError::Expired));
    esc.capture(OPERATOR, id, 10_000, 100, 99).unwrap();
    assert_eq!((esc.balance(SHOP), esc.balance(FEES), esc.balance(THIEF)), (9_900, 100, 0));
    assert_eq!(esc.capture(OPERATOR, id, 1, 0, 99), Err(EscrowError::OverCapturable));
    assert_eq!(esc.total(), 10_000);
}

#[test]
fn receipts_record_every_step_and_detect_tampering() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    let m = w.svc.order(o).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, o, Canceller::Guardian, &sign(2, &m), HOUR).unwrap();
    let mut r = w.svc.receipts().to_vec();
    assert_eq!(verify_receipts(&r), Ok(()));
    assert!(r.iter().any(|x| x.event.contains("held") && x.event.contains("first order")));
    assert!(r.iter().any(|x| x.event.contains("cancelled by guardian")));
    r[0].event = r[0].event.replace("5000", "1");
    assert_eq!(verify_receipts(&r), Err(0));
}

#[test]
fn if_the_service_is_down_past_expiry_the_buyer_reclaims() {
    let mut w = world();
    let info = w.svc.quote(BUYER, SHOP, 5_000, 0).unwrap();
    let pid = w.esc.pay(BUYER, &info, 5_000).unwrap();
    let o = w.svc.open(&mut w.esc, pid, 0).unwrap();
    assert!(info.authorization_expiry > 7 * DAY, "the hold always ends before the escrow expires");
    w.esc.reclaim(BUYER, pid, info.authorization_expiry).unwrap();
    // The service, back up late, can't release what the buyer took back.
    w.svc.tick(&mut w.esc, info.authorization_expiry + 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Reclaimed));
    assert_eq!(w.esc.balance(BUYER), 1_000_000);
}

#[test]
fn a_large_first_order_gets_the_longer_hold() {
    // A scam shop must not get a shorter hold by charging more.
    let mut w = world();
    let o = buy(&mut w, SHOP, 60_000, 0);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Held { until: 7 * DAY, reason: HoldReason::FirstOrder });
    let o = buy(&mut w, OTHER_SHOP, 60_000, 0); // also over the daily limit
    assert_eq!(w.svc.order(o).unwrap().status, Status::Held { until: 7 * DAY, reason: HoldReason::FirstOrder });
}

#[test]
fn one_deposit_does_not_back_unlimited_orders() {
    let mut w = world();
    w.svc.add_merchant(OTHER_SHOP, 20_000).unwrap();
    let a = buy(&mut w, OTHER_SHOP, 15_000, 0);
    assert_eq!(w.svc.order(a).unwrap().status, Status::Released);
    let b = buy(&mut w, OTHER_SHOP, 15_000, HOUR);
    assert!(matches!(w.svc.order(b).unwrap().status, Status::Held { .. }), "only $50 of the deposit is free");
    let m = w.svc.order(b).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, b, Canceller::Buyer, &sign(1, &m), HOUR).unwrap();
    // The first order's cover ends after the 7-day window.
    let c = buy(&mut w, OTHER_SHOP, 15_000, 7 * DAY + 1);
    assert_eq!(w.svc.order(c).unwrap().status, Status::Released);
}

#[test]
fn registering_a_buyer_again_cannot_replace_their_passkey() {
    let mut w = world();
    assert_eq!(w.svc.add_buyer(BUYER, passkey(9), None), Err(Error::AlreadyRegistered));
    let o = buy(&mut w, SHOP, 5_000, 0);
    let rel = w.svc.order(o).unwrap().release_message();
    assert_eq!(w.svc.release_early(&mut w.esc, o, &sign(9, &rel), HOUR), Err(Error::BadPasskey));
}

/// An escrow whose network drops out. `before`: the step never arrives. `after`: it happens, but
/// the answer is lost. `reads`: even asking for the state fails.
struct Flaky {
    esc: ModelEscrow,
    before: bool,
    after: bool,
    reads: bool,
}
impl Flaky {
    fn call(&mut self, f: impl FnOnce(&mut ModelEscrow) -> Result<(), EscrowError>) -> Result<(), EscrowError> {
        if self.before {
            return Err(EscrowError::Unavailable);
        }
        let r = f(&mut self.esc);
        if self.after { Err(EscrowError::Unavailable) } else { r }
    }
}
impl Escrow for Flaky {
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId {
        self.esc.remember(info)
    }
    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError> {
        if self.reads { Err(EscrowError::Unavailable) } else { self.esc.payment(id) }
    }
    fn capture(&mut self, c: Addr, id: PaymentId, amount: u64, fee: u64, now: u64) -> Result<(), EscrowError> {
        self.call(|e| e.capture(c, id, amount, fee, now))
    }
    fn void(&mut self, c: Addr, id: PaymentId) -> Result<(), EscrowError> {
        self.call(|e| e.void(c, id))
    }
}

/// A held order, and an escrow whose network can be switched off.
fn flaky() -> (Service, Flaky, u64) {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    (w.svc, Flaky { esc: w.esc, before: false, after: false, reads: false }, o)
}

#[test]
fn an_outage_never_turns_a_cancel_into_a_release() {
    let (mut svc, mut f, o) = flaky();
    let m = svc.order(o).unwrap().cancel_message();
    let rel = svc.order(o).unwrap().release_message();
    f.before = true;
    svc.cancel(&mut f, o, Canceller::Buyer, &sign(1, &m), HOUR).unwrap();
    assert_eq!(svc.order(o).unwrap().status, Status::Cancelling(CancelReason::Buyer));
    // Still down when the hold ends: it must not release, now or later.
    svc.tick(&mut f, 7 * DAY + 1);
    f.before = false;
    assert_eq!(svc.release_early(&mut f, o, &sign(1, &rel), 7 * DAY + 1), Err(Error::NotHeld));
    svc.tick(&mut f, 7 * DAY + 2);
    assert_eq!(svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Buyer));
    assert_eq!((f.esc.balance(BUYER), f.esc.balance(SHOP)), (1_000_000, 0));
}

#[test]
fn a_step_that_went_through_without_an_answer_is_recorded_as_what_happened() {
    // The capture landed but the answer was lost: released, once, not "reclaimed".
    let (mut svc, mut f, o) = flaky();
    f.after = true;
    svc.tick(&mut f, 7 * DAY + 1);
    assert!(matches!(svc.order(o).unwrap().status, Status::Held { .. }));
    f.after = false;
    svc.tick(&mut f, 7 * DAY + 2);
    assert_eq!(svc.order(o).unwrap().status, Status::Released);
    assert_eq!(f.esc.balance(SHOP), net(5_000));
    // The same for a cancel.
    let (mut svc, mut f, o) = flaky();
    let m = svc.order(o).unwrap().cancel_message();
    f.after = true;
    svc.cancel(&mut f, o, Canceller::Guardian, &sign(2, &m), HOUR).unwrap();
    f.after = false;
    svc.tick(&mut f, HOUR + 1);
    assert_eq!(svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Guardian));
    assert_eq!(f.esc.balance(BUYER), 1_000_000);
}

#[test]
fn an_unreachable_escrow_changes_nothing() {
    let (mut svc, mut f, o) = flaky();
    f.reads = true;
    assert_eq!(svc.tick(&mut f, 7 * DAY + 1), Vec::<u64>::new());
    assert!(matches!(svc.order(o).unwrap().status, Status::Held { .. }), "not mistaken for a reclaimed payment");
    f.reads = false;
    svc.tick(&mut f, 7 * DAY + 2);
    assert_eq!(svc.order(o).unwrap().status, Status::Released);
}

#[test]
fn an_instant_payment_interrupted_by_an_outage_finishes_on_the_next_tick() {
    let mut w = world();
    w.svc.add_merchant(OTHER_SHOP, 20_000).unwrap();
    let info = w.svc.quote(BUYER, OTHER_SHOP, 5_000, 0).unwrap();
    let pid = w.esc.pay(BUYER, &info, 5_000).unwrap();
    let mut f = Flaky { esc: w.esc, before: true, after: false, reads: false };
    let o = w.svc.open(&mut f, pid, 0).unwrap();
    f.before = false;
    w.svc.tick(&mut f, 1);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
}

#[test]
fn if_the_service_comes_back_after_expiry_it_refunds_the_buyer() {
    let mut w = world();
    let o = buy(&mut w, SHOP, 5_000, 0);
    w.svc.tick(&mut w.esc, 30 * DAY);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Expired));
    assert_eq!(w.esc.balance(BUYER), 1_000_000);
}

#[test]
fn confirming_delivery_again_after_a_lost_answer_succeeds() {
    let (mut svc, mut f, o) = flaky();
    let m = svc.order(o).unwrap().release_message();
    f.after = true;
    assert_eq!(svc.release_early(&mut f, o, &sign(1, &m), HOUR), Err(Error::Escrow(EscrowError::Unavailable)));
    f.after = false;
    svc.release_early(&mut f, o, &sign(1, &m), HOUR).unwrap();
    assert_eq!(svc.order(o).unwrap().status, Status::Released);
    assert_eq!(f.esc.balance(SHOP), net(5_000));
}
