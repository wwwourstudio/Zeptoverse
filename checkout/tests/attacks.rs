//! Red army: each round sets up an honest purchase, lets one attacker try one strategy, then
//! finishes honestly. After every step the money is checked: nothing created or lost, nothing
//! paid to anyone but the merchant, the buyer or the fee address, fees never above the cap, and
//! the honest outcome (merchant paid, or buyer refunded) exactly as the rules say.
//!
//! Rounds: CHECKOUT_ATTACKS (default 20,000).
use checkout::escrow::{Escrow, ModelEscrow, PaymentInfo};
use checkout::*;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const RP: &str = "pay.example";
const ORIGIN: &str = "https://pay.example";
const OPERATOR: Addr = Addr::test(1);
const FEES: Addr = Addr::test(2);
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const SHOP2: Addr = Addr::test(21);
const THIEF: Addr = Addr::test(99);
const DAY: u64 = 86_400;
const MINT: u64 = 10_000_000;
const KINDS: u64 = 14;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *key(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn sign(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&key(seed), RP, ORIGIN, 5, msg)
}

/// The service ticking every six hours, as a running one would.
fn run(svc: &mut Service, esc: &mut ModelEscrow, from: u64, to: u64) {
    let mut t = from;
    while t < to {
        t = (t + DAY / 4).min(to);
        svc.tick(esc, t);
    }
}

/// The money checks, after every step.
fn check(svc: &Service, esc: &ModelEscrow, orders: &[u64], strays: u64) -> Result<(), String> {
    if esc.total() != MINT {
        return Err(format!("money created or lost: {} != {MINT}", esc.total()));
    }
    if esc.balance(THIEF) != 0 || esc.balance(OPERATOR) != 0 {
        return Err("money reached the thief or the operator".into());
    }
    let (mut shop, mut shop2, mut fees, mut held) = (0u64, 0u64, 0u64, 0u64);
    for &id in orders {
        let o = svc.order(id).unwrap();
        match o.status {
            Status::Released => {
                let fee = o.amount * 40 / 10_000;
                fees += fee;
                if o.merchant == SHOP { shop += o.amount - fee } else { shop2 += o.amount - fee }
            }
            Status::Held { .. } | Status::Cancelling(_) => held += o.amount,
            // A running service releases every hold well before the escrow expires.
            Status::Cancelled(CancelReason::Expired) => return Err(format!("order {id} expired unreleased")),
            Status::Cancelled(_) => {}
        }
    }
    if esc.balance(SHOP) != shop || esc.balance(SHOP2) != shop2 {
        return Err(format!("merchant paid {} / {} but released orders say {shop} / {shop2}", esc.balance(SHOP), esc.balance(SHOP2)));
    }
    if esc.balance(FEES) != fees {
        return Err(format!("fees {} != {fees}", esc.balance(FEES)));
    }
    if esc.held() != held + strays {
        return Err(format!("escrow holds {} but held orders and unopened payments say {}", esc.held(), held + strays));
    }
    if esc.balance(BUYER) + shop + shop2 + fees + held + strays != MINT {
        return Err("buyer's balance doesn't add up".into());
    }
    Ok(())
}

fn round(rng: &mut Rng, kind: u64) -> Result<(), String> {
    let mut svc = Service::new(Config::default_for(OPERATOR, FEES, Addr::test(3), 100, [7; 32]));
    svc.add_buyer(BUYER, passkey(1), Some(passkey(2))).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    svc.add_merchant(SHOP2, if rng.below(4) == 0 { 30_000 } else { 0 }).unwrap();
    let mut esc = ModelEscrow::new();
    esc.mint(BUYER, MINT);
    let mut orders = Vec::new();
    let mut strays = 0u64;
    let mut now = rng.below(1_000);

    // Some honest history: a few orders, some released, some cancelled.
    for _ in 0..rng.below(4) {
        let m = if rng.below(2) == 0 { SHOP } else { SHOP2 };
        let amount = 1 + rng.below(80_000);
        let info = svc.quote(BUYER, m, amount, now).unwrap();
        let pid = esc.pay(BUYER, &info, amount).unwrap();
        let id = svc.open(&mut esc, pid, now).map_err(|e| format!("honest open: {e:?}"))?;
        orders.push(id);
        if matches!(svc.order(id).unwrap().status, Status::Held { .. }) && rng.below(3) == 0 {
            let msg = svc.order(id).unwrap().cancel_message();
            svc.cancel(&mut esc, id, Canceller::Buyer, &sign(1, &msg), now).map_err(|e| format!("honest cancel: {e:?}"))?;
        }
        let to = now + rng.below(3 * DAY);
        run(&mut svc, &mut esc, now, to);
        now = to;
        check(&svc, &esc, &orders, strays)?;
    }

    // The target: a fresh held order to SHOP.
    let amount = 1 + rng.below(40_000);
    let info = svc.quote(BUYER, SHOP, amount, now).unwrap();
    let pid = esc.pay(BUYER, &info, amount).unwrap();
    let target = svc.open(&mut esc, pid, now).map_err(|e| format!("target open: {e:?}"))?;
    orders.push(target);
    let before = svc.order(target).unwrap().status;
    let held = matches!(before, Status::Held { .. });
    let until = match before { Status::Held { until, .. } => until, _ => now };
    let other = if orders.len() > 1 { orders[rng.below(orders.len() as u64 - 1) as usize] } else { target };
    let wrong = 3 + rng.below(200) as u8;

    match kind {
        0 => { let _ = esc.capture(SHOP, pid, amount, 0, now); } // merchant takes it directly
        1 => { let _ = esc.void(THIEF, pid); let _ = esc.reclaim(THIEF, pid, u64::MAX); } // stranger
        2 => { let _ = esc.capture(OPERATOR, pid, amount + 1 + rng.below(1_000), 0, now); } // over-capture
        3 => { let _ = esc.capture(OPERATOR, pid, amount, amount * 50 / 10_000 + 1 + rng.below(amount), now); } // fee over the cap
        4 => { // forged cancel
            let m = svc.order(target).unwrap().cancel_message();
            let _ = svc.cancel(&mut esc, target, Canceller::Buyer, &sign(wrong, &m), now);
        }
        5 => { // guardian tries to release
            let m = svc.order(target).unwrap().release_message();
            let _ = svc.release_early(&mut esc, target, &sign(2, &m), now);
        }
        6 => { // replay another order's cancel
            let m = svc.order(other).unwrap().cancel_message();
            if other != target { let _ = svc.cancel(&mut esc, target, Canceller::Buyer, &sign(1, &m), now); }
        }
        7 => { let _ = esc.reclaim(BUYER, pid, now); } // buyer reclaims early
        8 => { // buyer tricked into signing terms that pay the thief
            let mut bad = svc.quote(BUYER, SHOP, amount, now).unwrap();
            bad.receiver = THIEF;
            if let Ok(p) = esc.pay(BUYER, &bad, amount) {
                strays += amount;
                if svc.open(&mut esc, p, now).is_ok() { return Err("opened terms it never quoted".into()); }
                // Only the buyer gets it back, after expiry.
                esc.reclaim(BUYER, p, bad.authorization_expiry).map_err(|e| format!("stray reclaim: {e:?}"))?;
                strays -= amount;
            }
        }
        9 => { // reopen, or pay the same quote twice
            let _ = svc.open(&mut esc, pid, now);
            let _ = esc.pay(BUYER, &info, amount);
        }
        10 => { // cancel too late
            let m = svc.order(target).unwrap().cancel_message();
            let _ = svc.cancel(&mut esc, target, Canceller::Buyer, &sign(1, &m), until + 1 + rng.below(DAY));
        }
        11 => { // a cancel signature used to release
            let m = svc.order(target).unwrap().cancel_message();
            let _ = svc.release_early(&mut esc, target, &sign(1, &m), now);
        }
        12 => { // the operator key captures after expiry
            let _ = esc.capture(OPERATOR, pid, amount, 0, info.authorization_expiry + rng.below(DAY));
        }
        13 => { // forged quote with a fee cap above ours, the buyer signs it
            let mut q = svc.quote(BUYER, SHOP, amount, now).unwrap();
            q.max_fee_bps = 10_000;
            if let Ok(p) = esc.pay(BUYER, &PaymentInfo { ..q.clone() }, amount) {
                strays += amount;
                if svc.open(&mut esc, p, now).is_ok() { return Err("opened a payment with a bigger fee cap".into()); }
                esc.reclaim(BUYER, p, q.authorization_expiry).map_err(|e| format!("stray reclaim: {e:?}"))?;
                strays -= amount;
            }
        }
        _ => unreachable!(),
    }
    // The model's own bookkeeping can't see attacks that hit the escrow directly: compare it to the service.
    let after = svc.order(target).unwrap().status;
    if after != before {
        return Err(format!("the attack changed the order: {before:?} -> {after:?}"));
    }
    if held && esc.payment(pid).unwrap().unwrap().held != amount {
        return Err("the attack moved escrowed money".into());
    }
    check(&svc, &esc, &orders, strays)?;

    // Honest finish: the buyer cancels or lets it settle, and gets exactly what the rules say.
    if held {
        if rng.below(2) == 0 {
            let m = svc.order(target).unwrap().cancel_message();
            svc.cancel(&mut esc, target, Canceller::Buyer, &sign(1, &m), now).map_err(|e| format!("honest cancel after attack: {e:?}"))?;
            if svc.order(target).unwrap().status != Status::Cancelled(CancelReason::Buyer) { return Err("not cancelled".into()); }
        } else {
            run(&mut svc, &mut esc, now, until + 1);
            if svc.order(target).unwrap().status != Status::Released { return Err("honest order not released".into()); }
        }
    }
    check(&svc, &esc, &orders, strays)
}

#[test]
fn red_army() {
    let n: u64 = std::env::var("CHECKOUT_ATTACKS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    // Each thread takes every `threads`-th round. Each round has its own seed, so a failing round
    // number replays the same way on any machine.
    let parts: Vec<_> = (0..threads)
        .map(|t| {
            std::thread::spawn(move || {
                let mut bad = Vec::new();
                for i in (t..n).step_by(threads as usize) {
                    let mut rng = Rng((i + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                    for _ in 0..4 {
                        rng.next();
                    }
                    if let Err(e) = round(&mut rng, i % KINDS) {
                        bad.push((i, i % KINDS, e));
                    }
                }
                bad
            })
        })
        .collect();
    let mut bad: Vec<_> = parts.into_iter().flat_map(|p| p.join().unwrap()).collect();
    bad.sort();
    let mut fails = vec![0u64; KINDS as usize];
    bad.iter().for_each(|b| fails[b.1 as usize] += 1);
    let first = bad.first();
    println!("checkout red army: {n} rounds, {KINDS} strategies, {} break-ins", fails.iter().sum::<u64>());
    assert!(first.is_none(), "break-ins per strategy {fails:?}; first: {first:?}");
}
