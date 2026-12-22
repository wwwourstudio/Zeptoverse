//! The service stops, at any moment, and starts again: nothing it promised may be lost, and no
//! money may move twice. The model escrow plays the chain: it survives while the service dies.
use checkout::escrow::{Escrow, EscrowError, ModelEscrow, PaymentId, PaymentInfo, PaymentState};
use checkout::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const OPERATOR: Addr = Addr::test(1);
const FEES: Addr = Addr::test(2);
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const SHOP2: Addr = Addr::test(21);
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const START: u64 = 1_000_000;

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *key(seed).verifying_key(), rp_id: "pay.example".into(), origins: vec!["https://pay.example".into()] }
}
fn sign(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&key(seed), "pay.example", "https://pay.example", 5, msg)
}
fn cfg() -> Config {
    Config::default_for(OPERATOR, FEES, Addr::test(3), 100, [7; 32])
}

/// A log file of its own for each test, removed at the end.
struct Log(PathBuf);
impl Log {
    fn new(name: &str) -> Log {
        let p = std::env::temp_dir().join(format!("checkout-{}-{name}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        Log(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn text(&self) -> String {
        std::fs::read_to_string(&self.0).unwrap()
    }
}
impl Drop for Log {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// An escrow the service can lose touch with: it can stop answering, or the service can be killed
/// just before or just after one of its calls takes effect.
struct Chain {
    model: ModelEscrow,
    down: bool,
    calls: std::cell::Cell<usize>,
    kill: Option<(usize, bool)>,
    other_ids: bool,
}
impl Chain {
    fn new() -> Chain {
        let mut model = ModelEscrow::new();
        model.mint(BUYER, START);
        Chain { model, down: false, calls: 0.into(), kill: None, other_ids: false }
    }
    fn step<T>(&self, f: impl FnOnce() -> Result<T, EscrowError>) -> Result<T, EscrowError> {
        if self.down {
            return Err(EscrowError::Unavailable);
        }
        let n = self.calls.get();
        self.calls.set(n + 1);
        if self.kill == Some((n, false)) {
            std::panic::resume_unwind(Box::new("killed"));
        }
        let r = f();
        if self.kill == Some((n, true)) {
            std::panic::resume_unwind(Box::new("killed"));
        }
        r
    }
}
impl Escrow for Chain {
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId {
        let mut id = self.model.remember(info);
        if self.other_ids {
            id[0] ^= 1;
        }
        id
    }
    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError> {
        self.step(|| self.model.payment(id))
    }
    fn capture(&mut self, caller: Addr, id: PaymentId, amount: u64, fee: u64, now: u64) -> Result<(), EscrowError> {
        let mut m = std::mem::take(&mut self.model);
        let r = catch_unwind(AssertUnwindSafe(|| self.step(|| m.capture(caller, id, amount, fee, now))));
        self.model = m;
        r.unwrap_or_else(|p| std::panic::resume_unwind(p))
    }
    fn void(&mut self, caller: Addr, id: PaymentId) -> Result<(), EscrowError> {
        let mut m = std::mem::take(&mut self.model);
        let r = catch_unwind(AssertUnwindSafe(|| self.step(|| m.void(caller, id))));
        self.model = m;
        r.unwrap_or_else(|p| std::panic::resume_unwind(p))
    }
}

fn start(log: &Log) -> Service {
    let mut s = Service::create(log.path(), cfg()).unwrap();
    s.add_buyer(BUYER, passkey(1), Some(passkey(2))).unwrap();
    s.add_merchant(SHOP, 0).unwrap();
    s.add_merchant(SHOP2, 5_000).unwrap();
    s
}
fn restart(s: Service, log: &Log, esc: &mut Chain) -> Service {
    drop(s);
    Service::reopen(log.path(), esc).unwrap()
}
fn pay(s: &mut Service, esc: &mut Chain, shop: Addr, amount: u64, now: u64) -> PaymentId {
    let info = s.quote(BUYER, shop, amount, now).unwrap();
    esc.model.pay(BUYER, &info, amount).unwrap()
}
fn buy(s: &mut Service, esc: &mut Chain, shop: Addr, amount: u64, now: u64) -> u64 {
    let p = pay(s, esc, shop, amount, now);
    s.open(esc, p, now).unwrap()
}
fn status(s: &Service, o: u64) -> Status {
    s.order(o).unwrap().status
}
fn net(amount: u64) -> u64 {
    amount - amount * 40 / 10_000
}

#[test]
fn a_restart_keeps_orders_receipts_and_everything_the_rules_look_at() {
    let (log, mut esc) = (Log::new("keeps"), Chain::new());
    let mut s = start(&log);
    let a = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    s.tick(&mut esc, 7 * DAY + 1);
    let t = 8 * DAY;
    let covered = buy(&mut s, &mut esc, SHOP2, 4_000, t); // the deposit backs it
    let big = buy(&mut s, &mut esc, SHOP, 60_000, t); // large, and $640 spent today
    let (orders, receipts) = (s.orders().to_vec(), s.receipts().to_vec());
    let mut s = restart(s, &log, &mut esc);
    assert_eq!(s.orders(), orders);
    assert_eq!(s.receipts(), receipts);
    assert_eq!(verify_receipts(s.receipts()), Ok(()));
    assert_eq!((status(&s, a), status(&s, covered)), (Status::Released, Status::Released));
    assert!(matches!(status(&s, big), Status::Held { reason: HoldReason::Large, .. }));
    // Still familiar: paid at once.
    let again = buy(&mut s, &mut esc, SHOP, 1_000, t);
    assert_eq!(status(&s, again), Status::Released);
    // The deposit is still used up.
    let uncovered = buy(&mut s, &mut esc, SHOP2, 4_000, t);
    assert!(matches!(status(&s, uncovered), Status::Held { reason: HoldReason::FirstOrder, .. }));
    // Today's spending still counts: $690 before this one.
    let over = buy(&mut s, &mut esc, SHOP, 40_000, t);
    assert!(matches!(status(&s, over), Status::Held { reason: HoldReason::DailyLimit, .. }));
    // A second registration is still refused.
    assert_eq!(s.add_buyer(BUYER, passkey(9), None), Err(Error::AlreadyRegistered));
    // And a held order still settles.
    s.tick(&mut esc, t + DAY + 1);
    assert_eq!(status(&s, big), Status::Released);
}

#[test]
fn an_accepted_cancel_stays_a_cancel_after_a_restart() {
    let (log, mut esc) = (Log::new("cancel"), Chain::new());
    let mut s = start(&log);
    let o = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let m = s.order(o).unwrap().cancel_message();
    esc.down = true;
    s.cancel(&mut esc, o, Canceller::Guardian, &sign(2, &m), 7 * DAY).unwrap();
    let mut s = restart(s, &log, &mut esc);
    assert_eq!(status(&s, o), Status::Cancelling(CancelReason::Guardian));
    esc.down = false;
    s.tick(&mut esc, 7 * DAY + 1); // the hold is over: without the log this would pay the shop
    assert_eq!(status(&s, o), Status::Cancelled(CancelReason::Guardian));
    assert_eq!((esc.model.balance(BUYER), esc.model.balance(SHOP)), (START, 0));
}

#[test]
fn a_buyer_can_cancel_after_a_restart() {
    let (log, mut esc) = (Log::new("cancel-after"), Chain::new());
    let mut s = start(&log);
    let o = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let m = s.order(o).unwrap().cancel_message();
    let mut s = restart(s, &log, &mut esc);
    assert_eq!(s.order(o).unwrap().cancel_message(), m, "the buyer signs the same thing as before");
    s.cancel(&mut esc, o, Canceller::Buyer, &sign(1, &m), DAY).unwrap();
    assert_eq!(esc.model.balance(BUYER), START);
}

#[test]
fn a_quote_can_be_paid_after_a_restart_and_the_next_quote_is_new() {
    let (log, mut esc) = (Log::new("quote"), Chain::new());
    let mut s = start(&log);
    let info = s.quote(BUYER, SHOP, 5_000, 0).unwrap();
    let mut s = restart(s, &log, &mut esc);
    assert_ne!(s.quote(BUYER, SHOP, 5_000, 0).unwrap().salt, info.salt);
    let p = esc.model.pay(BUYER, &info, 5_000).unwrap();
    assert!(s.open(&mut esc, p, 60).is_ok());
    let mut s = restart(s, &log, &mut esc);
    assert_eq!(s.open(&mut esc, p, 60), Err(Error::AlreadyOpen));
}

#[test]
fn money_that_arrived_just_before_the_crash_becomes_an_order() {
    let (log, mut esc) = (Log::new("arrived"), Chain::new());
    let mut s = start(&log);
    pay(&mut s, &mut esc, SHOP, 5_000, 0); // paid, and then the service dies before `open`
    let mut s = restart(s, &log, &mut esc);
    esc.down = true;
    assert!(s.tick(&mut esc, HOUR).is_empty());
    esc.down = false;
    assert_eq!(s.tick(&mut esc, HOUR), vec![0]);
    assert_eq!(status(&s, 0), Status::Held { until: HOUR + 7 * DAY, reason: HoldReason::FirstOrder });
    assert!(s.tick(&mut esc, HOUR).is_empty(), "once");
}

#[test]
fn money_that_arrives_after_the_restart_becomes_an_order_too() {
    // The payment was sent before the crash, but the network confirms it only afterwards.
    let (log, mut esc) = (Log::new("late"), Chain::new());
    let mut s = start(&log);
    let info = s.quote(BUYER, SHOP, 5_000, 0).unwrap();
    let mut s = restart(s, &log, &mut esc);
    assert!(s.tick(&mut esc, 60).is_empty());
    esc.model.pay(BUYER, &info, 5_000).unwrap();
    assert_eq!(s.tick(&mut esc, 120), vec![0]);
}

#[test]
fn money_found_too_late_to_open_goes_back_to_the_buyer() {
    let (log, mut esc) = (Log::new("too-late"), Chain::new());
    let mut s = start(&log);
    pay(&mut s, &mut esc, SHOP, 5_000, 0);
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 2 * DAY);
    assert_eq!((esc.model.balance(BUYER), esc.model.held()), (START, 0));
    assert!(s.orders().is_empty());
    assert!(s.receipts().last().unwrap().event.contains("refunded"), "{:?}", s.receipts());
    let n = s.receipts().len();
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 2 * DAY);
    assert_eq!(s.receipts().len(), n);
}

#[test]
fn quotes_nobody_paid_are_forgotten_so_restarts_stay_quick() {
    let (log, mut esc) = (Log::new("unpaid"), Chain::new());
    let mut s = start(&log);
    for _ in 0..5 {
        s.quote(BUYER, SHOP, 5_000, 0).unwrap();
    }
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, HOUR);
    s.tick(&mut esc, DAY);
    let mut s = restart(s, &log, &mut esc);
    let before = esc.calls.get();
    s.tick(&mut esc, DAY);
    assert_eq!(esc.calls.get(), before, "nothing left to ask about");
}

/// A $50 first order at time 0, held 7 days, with the service last seen working at `last`.
fn held_then_down(log: &Log, esc: &mut Chain, last: u64) -> Service {
    let mut s = start(log);
    buy(&mut s, esc, SHOP, 5_000, 0);
    s.tick(esc, last);
    restart(s, log, esc)
}

#[test]
fn a_hold_that_ended_during_an_outage_can_still_be_cancelled() {
    for tick_first in [false, true] {
        let (log, mut esc) = (Log::new("grace"), Chain::new());
        let mut s = held_then_down(&log, &mut esc, 7 * DAY - 12 * HOUR);
        // Signed while the service was down; the buyer's app sends it again once we're back.
        let sig = sign(1, &s.order(0).unwrap().cancel_message());
        let back = 7 * DAY + 6 * HOUR;
        if tick_first {
            assert!(s.tick(&mut esc, back).is_empty());
        }
        s.cancel(&mut esc, 0, Canceller::Buyer, &sig, back + 60).unwrap();
        assert_eq!((esc.model.balance(BUYER), esc.model.balance(SHOP)), (START, 0));
    }
}

#[test]
fn after_an_outage_the_buyer_gets_the_lost_time_back_and_then_the_shop_is_paid() {
    let (log, mut esc) = (Log::new("lost"), Chain::new());
    // The last 12 hours of the hold were lost.
    let mut s = held_then_down(&log, &mut esc, 7 * DAY - 12 * HOUR);
    let back = 7 * DAY + 6 * HOUR;
    s.tick(&mut esc, back);
    assert_eq!(s.order(0).unwrap().deadline(), back + 12 * HOUR);
    assert!(s.receipts().last().unwrap().event.contains("more time to cancel"));
    // Another restart keeps the extra time and doesn't add to it.
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, back + 60);
    assert_eq!(s.order(0).unwrap().deadline(), back + 12 * HOUR);
    s.tick(&mut esc, back + 12 * HOUR);
    assert_eq!(esc.model.balance(SHOP), 0, "not before the extra time ends");
    let sig = sign(1, &s.order(0).unwrap().cancel_message());
    assert_eq!(s.cancel(&mut esc, 0, Canceller::Buyer, &sig, back + 12 * HOUR + 1), Err(Error::PastDeadline));
    s.tick(&mut esc, back + 12 * HOUR + 1);
    assert_eq!(esc.model.balance(SHOP), net(5_000));
}

#[test]
fn a_hold_still_running_after_an_outage_gets_longer_by_the_time_lost() {
    let (log, mut esc) = (Log::new("running"), Chain::new());
    let mut s = held_then_down(&log, &mut esc, DAY);
    s.tick(&mut esc, DAY + 10 * HOUR);
    assert_eq!(s.order(0).unwrap().deadline(), 7 * DAY + 10 * HOUR);
    // A second outage, of three days: the extra time stops an hour before the escrow expires (day 8).
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 5 * DAY);
    assert_eq!(s.order(0).unwrap().deadline(), 8 * DAY - HOUR);
    s.tick(&mut esc, 8 * DAY - HOUR + 1);
    assert_eq!(esc.model.balance(SHOP), net(5_000), "the shop can still be paid");
}

#[test]
fn after_a_long_outage_the_buyer_has_as_long_left_as_when_it_began() {
    let (log, mut esc) = (Log::new("long"), Chain::new());
    let mut s = start(&log);
    buy(&mut s, &mut esc, SHOP, 5_000, 0);
    s.tick(&mut esc, 7 * DAY + 1);
    let big = buy(&mut s, &mut esc, SHOP, 60_000, 8 * DAY); // held until day 9
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 12 * DAY);
    assert_eq!(s.order(big).unwrap().deadline(), 13 * DAY);
}

#[test]
fn a_quick_restart_delays_nobody_unless_the_hold_ended_meanwhile() {
    let (log, mut esc) = (Log::new("quick"), Chain::new());
    let mut s = held_then_down(&log, &mut esc, 5 * DAY);
    s.tick(&mut esc, 5 * DAY + 60);
    assert_eq!(s.order(0).unwrap().deadline(), 7 * DAY);
    s.tick(&mut esc, 7 * DAY - 30);
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 7 * DAY + 30);
    assert_eq!(s.order(0).unwrap().deadline(), 7 * DAY + 30 + HOUR, "an hour at least");
}

#[test]
fn a_quiet_service_that_is_running_is_not_an_outage() {
    let (log, mut esc) = (Log::new("quiet"), Chain::new());
    let mut s = start(&log);
    buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let lines = log.text().lines().count();
    for t in 0..1_200 {
        s.tick(&mut esc, t); // twice a second or every second, it's a line every few minutes
    }
    assert!((1..=4).contains(&(log.text().lines().count() - lines)), "{}", log.text());
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 1_260);
    assert_eq!(s.order(0).unwrap().deadline(), 7 * DAY);
}

#[test]
fn orders_with_nothing_left_to_cancel_are_not_delayed() {
    let (log, mut esc) = (Log::new("nothing"), Chain::new());
    let mut s = start(&log);
    let held = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let paid = pay(&mut s, &mut esc, SHOP2, 4_000, 7 * DAY + 1);
    s.open(&mut Unanswered(&mut esc), paid, 7 * DAY + 1).unwrap(); // instant, but not confirmed
    esc.down = true;
    s.tick(&mut esc, 7 * DAY + 600); // the hold ended while we were up; the network was down
    esc.down = false;
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 7 * DAY + 12 * HOUR);
    assert_eq!((status(&s, held), status(&s, 1)), (Status::Released, Status::Released));
}

#[test]
fn an_instant_order_unfinished_at_the_crash_is_paid_at_once_after_it() {
    let (log, mut esc) = (Log::new("instant"), Chain::new());
    let mut s = start(&log);
    let paid = pay(&mut s, &mut esc, SHOP2, 4_000, 0);
    s.open(&mut Unanswered(&mut esc), paid, 0).unwrap();
    let mut s = restart(s, &log, &mut esc);
    s.tick(&mut esc, 12 * HOUR);
    assert_eq!(status(&s, 0), Status::Released);
}

#[test]
fn a_forged_line_cannot_pay_the_shop_during_the_extra_time() {
    let (log, mut esc) = (Log::new("forged-extra"), Chain::new());
    let mut s = held_then_down(&log, &mut esc, 7 * DAY - 12 * HOUR);
    s.tick(&mut esc, 7 * DAY + 6 * HOUR); // cancellable until day 7, 18:00
    drop(s);
    let bodies: Vec<String> = log.text().lines().map(|l| l.split_once(' ').unwrap().1.to_string()).collect();
    for (at, ok) in [(7 * DAY + 18 * HOUR, false), (7 * DAY + 18 * HOUR + 1, true)] {
        let mut b = bodies.clone();
        b.push(format!(r#"{{"ev":"Released","id":0,"how":"HoldEnded","now":{at}}}"#));
        std::fs::write(&log.0, store::chained(&b)).unwrap();
        assert_eq!(Service::reopen(log.path(), &mut esc).is_ok(), ok);
    }
}

/// Reads work, but nothing sent gets an answer.
struct Unanswered<'a>(&'a mut Chain);
impl Escrow for Unanswered<'_> {
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId {
        self.0.remember(info)
    }
    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError> {
        self.0.payment(id)
    }
    fn capture(&mut self, _: Addr, _: PaymentId, _: u64, _: u64, _: u64) -> Result<(), EscrowError> {
        Err(EscrowError::Unavailable)
    }
    fn void(&mut self, _: Addr, _: PaymentId) -> Result<(), EscrowError> {
        Err(EscrowError::Unavailable)
    }
}

#[test]
fn an_outage_until_just_before_the_escrow_expires_still_pays_the_shop() {
    let (log, mut esc) = (Log::new("last-hour"), Chain::new());
    let mut s = held_then_down(&log, &mut esc, 6 * DAY);
    s.tick(&mut esc, 8 * DAY - 60);
    assert_eq!(status(&s, 0), Status::Released);
}

/// A few purchases that touch every kind of step. Every action checks first whether it is still
/// needed, so running it again after a crash carries on from wherever it stopped.
fn day_at_the_shops(s: &mut Service, esc: &mut Chain, paid: &mut Vec<PaymentId>) {
    let shops = [(SHOP, 7_000, 0), (SHOP, 6_000, 0), (SHOP2, 4_000, 0), (SHOP, 5_000, 0), (SHOP, 3_000, 8 * DAY)];
    for (i, &(shop, amount, t)) in shops.iter().enumerate() {
        if i == 4 {
            // Order 1's hold ends and pays the shop, an hour later if we were down when it ended.
            for t in [7 * DAY - 1, 7 * DAY + 2, 7 * DAY + 2 * HOUR] {
                s.tick(esc, t);
            }
        }
        if paid.len() == i {
            paid.push(pay(s, esc, shop, amount, t));
        }
        if !s.orders().iter().any(|o| o.payment == paid[i]) {
            let _ = s.open(esc, paid[i], t);
        }
        let o = s.orders().iter().find(|o| o.payment == paid[i]).unwrap().clone();
        if let (0, Status::Held { .. }) = (i, o.status) {
            s.cancel(esc, o.id, Canceller::Buyer, &sign(1, &o.cancel_message()), t + 1).unwrap();
        }
        if let (3, Status::Held { .. }) = (i, o.status) {
            s.release_early(esc, o.id, &sign(1, &o.release_message()), t + 1).unwrap();
        }
    }
    s.tick(esc, 8 * DAY + 1);
}

#[test]
fn killed_at_every_step_and_nothing_is_lost_or_paid_twice() {
    // How many calls a run without a crash makes.
    let (log, mut esc) = (Log::new("every"), Chain::new());
    let mut s = start(&log);
    day_at_the_shops(&mut s, &mut esc, &mut Vec::new());
    drop(s);
    drop(log);
    let steps = esc.calls.get();
    let want = |esc: &Chain| {
        let shop = net(5_000) + net(6_000) + net(3_000);
        assert_eq!((esc.model.balance(SHOP), esc.model.balance(SHOP2)), (shop, net(4_000)));
        assert_eq!(esc.model.balance(BUYER), START - 18_000, "the cancelled order came back in full");
        assert_eq!((esc.model.held(), esc.model.total()), (0, START));
    };
    want(&esc);
    assert!(steps >= 12, "{steps}");
    let mut kills = 0;
    for n in 0..steps {
        for after in [false, true] {
            for torn in [false, true] {
                let (log, mut esc) = (Log::new("every"), Chain::new());
                let mut s = start(&log);
                let mut paid = Vec::new();
                esc.kill = Some((n, after));
                let died = catch_unwind(AssertUnwindSafe(|| day_at_the_shops(&mut s, &mut esc, &mut paid))).is_err();
                assert!(died, "step {n}");
                kills += 1;
                esc.kill = None;
                drop(s);
                if torn {
                    // The crash also cut off a line that was being written.
                    std::fs::write(&log.0, log.text() + "0123abcd {\"ev\":\"Rel").unwrap();
                }
                let mut s = Service::reopen(log.path(), &mut esc).unwrap();
                day_at_the_shops(&mut s, &mut esc, &mut paid);
                want(&esc);
                assert_eq!(s.orders().len(), 5, "step {n}, after {after}: one order per payment");
                assert!(matches!(status(&s, 0), Status::Cancelled(_)), "step {n}, after {after}");
                assert!(s.orders().iter().filter(|o| o.id != 0).all(|o| o.status == Status::Released));
                assert_eq!(verify_receipts(s.receipts()), Ok(()));
                let ends = s.receipts().iter().filter(|r| r.event.contains("released to") || r.event.contains("refunded")).count();
                assert_eq!(ends, 5, "each order ends once: {:?}", s.receipts());
                // And what was written after the crash can be read back in turn.
                let receipts = s.receipts().to_vec();
                assert_eq!(restart(s, &log, &mut esc).receipts(), receipts);
            }
        }
    }
    println!("killed {kills} times over {steps} steps: every cent where it belongs");
}

#[test]
fn a_refused_step_is_not_written() {
    let (log, mut esc) = (Log::new("refused"), Chain::new());
    let mut s = start(&log);
    let o = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let before = log.text();
    let m = s.order(o).unwrap().cancel_message();
    assert_eq!(s.cancel(&mut esc, o, Canceller::Buyer, &sign(3, &m), 1), Err(Error::BadPasskey));
    assert_eq!(s.cancel(&mut esc, o, Canceller::Buyer, &sign(1, &m), 8 * DAY), Err(Error::PastDeadline));
    assert_eq!(s.quote(BUYER, SHOP, 0, 0), Err(Error::ZeroAmount));
    assert!(s.tick(&mut esc, 1).is_empty());
    assert_eq!(log.text(), before);
}

#[test]
fn a_changed_moved_or_missing_line_is_refused_by_number() {
    let (log, mut esc) = (Log::new("edited"), Chain::new());
    let mut s = start(&log);
    buy(&mut s, &mut esc, SHOP, 5_000, 0);
    drop(s);
    let good = log.text();
    let lines: Vec<&str> = good.lines().collect();
    let mut try_it = |l: Vec<String>| {
        std::fs::write(&log.0, l.join("\n") + "\n").unwrap();
        Service::reopen(log.path(), &mut esc).err().expect("refused")
    };
    let own = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut edited = own(&lines);
    assert!(edited[3].contains("5000"), "{}", edited[3]);
    edited[3] = edited[3].replace("5000", "9000");
    assert!(try_it(edited).contains("line 4"));
    let mut missing = own(&lines);
    missing.remove(2);
    assert!(try_it(missing).contains("line 3"));
    let mut moved = own(&lines);
    moved.swap(1, 2);
    assert!(try_it(moved).contains("line 2"));
    std::fs::write(&log.0, &good).unwrap();
    assert!(Service::reopen(log.path(), &mut esc).is_ok());
}

#[test]
fn a_rewritten_log_with_fresh_hashes_still_needs_the_buyers_passkey() {
    let (log, mut esc) = (Log::new("rewritten"), Chain::new());
    let mut s = start(&log);
    let o = buy(&mut s, &mut esc, SHOP, 5_000, 0);
    let ok = sign(1, &s.order(o).unwrap().cancel_message());
    let bad = sign(9, &s.order(o).unwrap().cancel_message());
    s.cancel(&mut esc, o, Canceller::Buyer, &ok, 1).unwrap();
    drop(s);
    let bodies: Vec<String> = log.text().lines().map(|l| l.split_once(' ').unwrap().1.to_string()).collect();
    assert_eq!(store::chained(&bodies), log.text());
    let (from, to) = (hex::encode(ok.encode()), hex::encode(bad.encode()));
    let forged: Vec<String> = bodies.iter().map(|b| b.replace(&from, &to)).collect();
    assert_ne!(forged, bodies);
    std::fs::write(&log.0, store::chained(&forged)).unwrap();
    let e = Service::reopen(log.path(), &mut esc).err().expect("refused");
    assert!(e.contains("BadPasskey"), "{e}");
    // The same for an early release nobody confirmed.
    let mut early: Vec<String> = bodies[..bodies.len() - 2].to_vec();
    early.push(format!(r#"{{"ev":"Released","id":0,"how":{{"Confirmed":"{from}"}},"now":1}}"#));
    std::fs::write(&log.0, store::chained(&early)).unwrap();
    let e = Service::reopen(log.path(), &mut esc).err().expect("refused");
    assert!(e.contains("BadPasskey"), "{e}");
    // And for a hold that hadn't ended.
    *early.last_mut().unwrap() = r#"{"ev":"Released","id":0,"how":"HoldEnded","now":604800}"#.into();
    std::fs::write(&log.0, store::chained(&early)).unwrap();
    let e = Service::reopen(log.path(), &mut esc).err().expect("refused");
    assert!(e.contains("NotHeld"), "{e}");
}

#[test]
fn one_service_at_a_time_and_never_over_an_old_log() {
    let (log, mut esc) = (Log::new("one"), Chain::new());
    let s = start(&log);
    assert!(Service::reopen(log.path(), &mut esc).err().unwrap().contains("in use"));
    assert!(Service::create(log.path(), cfg()).is_err());
    drop(s);
    assert!(Service::create(log.path(), cfg()).is_err(), "an old log is never overwritten");
    assert!(Service::reopen(log.path(), &mut esc).is_ok());
}

#[test]
fn a_log_from_another_network_or_contract_is_refused() {
    let (log, mut esc) = (Log::new("other"), Chain::new());
    let mut s = start(&log);
    buy(&mut s, &mut esc, SHOP, 5_000, 0);
    drop(s);
    esc.other_ids = true;
    let e = Service::reopen(log.path(), &mut esc).err().expect("refused");
    assert!(e.contains("another"), "{e}");
}
