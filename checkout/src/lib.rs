//! The release service for a protected stablecoin checkout.
//!
//! A buyer's payment sits in an escrow contract. This service decides, by trust level, when it
//! goes to the merchant: at once, or after a hold the buyer (or their guardian) can cancel.
//! Nothing here can send money anywhere but the merchant or back to the buyer: the escrow fixes
//! the destination when the buyer pays, and this service only captures (pays the merchant) or
//! voids (refunds the buyer).
//!
//! Like Zeptoverse, a hold settles when it ends unless someone cancels it.
#![forbid(unsafe_code)]

pub mod escrow;

use escrow::{Escrow, EscrowError, PaymentInfo};
use std::collections::{BTreeMap, BTreeSet};
use zeptoverse::webauthn::{self, Assertion, Passkey};

/// An address on the chain (a stand-in for a 20-byte address in this prototype).
pub type Addr = u64;
type N = u128;

const TAG_CANCEL: N = 0x6368_6563_6b6f_7574_0001;
const TAG_RELEASE: N = 0x6368_6563_6b6f_7574_0002;
const DAY: u64 = 86_400;

/// Starting defaults from the plan; amounts in cents, times in seconds.
#[derive(Clone, Debug)]
pub struct Config {
    pub operator: Addr,
    pub fee_receiver: Addr,
    /// Fee taken at release, in hundredths of a percent.
    pub fee_bps: u16,
    /// The published maximum, written into every payment's terms; the escrow enforces it.
    pub max_fee_bps: u16,
    pub first_order_hold: u64,
    pub large_hold: u64,
    pub large_over: u64,
    pub daily_limit: u64,
    /// How long after the longest hold the escrow's authorization expires.
    pub expiry_margin: u64,
}

impl Config {
    pub fn default_for(operator: Addr, fee_receiver: Addr) -> Config {
        Config {
            operator,
            fee_receiver,
            fee_bps: 40,
            max_fee_bps: 50,
            first_order_hold: 7 * DAY,
            large_hold: DAY,
            large_over: 50_000,
            daily_limit: 100_000,
            expiry_margin: DAY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldReason {
    FirstOrder,
    Large,
    DailyLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    Buyer,
    Guardian,
    /// The buyer took the money back from the escrow after it expired.
    Reclaimed,
    /// The escrow expired before the service could release; the buyer can reclaim.
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Held { until: u64, reason: HoldReason },
    Released,
    Cancelled(CancelReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Canceller {
    Buyer,
    Guardian,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    AlreadyRegistered,
    UnknownBuyer,
    UnknownMerchant,
    UnknownOrder,
    UnknownPayment,
    ZeroAmount,
    NotQuoted,
    AlreadyOpen,
    TooLate,
    NotHeld,
    PastDeadline,
    NoGuardian,
    BadPasskey,
    Escrow(EscrowError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub id: u64,
    pub payment: u64,
    pub buyer: Addr,
    pub merchant: Addr,
    pub amount: u64,
    pub status: Status,
}

impl Order {
    fn until(&self) -> u64 {
        match self.status {
            Status::Held { until, .. } => until,
            _ => 0,
        }
    }
    /// What the buyer or guardian signs to cancel this exact order.
    pub fn cancel_message(&self) -> Vec<N> {
        vec![TAG_CANCEL, self.id as N, self.payment as N, self.amount as N, self.merchant as N, self.until() as N]
    }
    /// What the buyer signs to confirm delivery and release this exact order early.
    pub fn release_message(&self) -> Vec<N> {
        vec![TAG_RELEASE, self.id as N, self.payment as N, self.amount as N, self.merchant as N, self.until() as N]
    }
}

struct Buyer {
    passkey: Passkey,
    guardian: Option<Passkey>,
    familiar: BTreeSet<Addr>,
    day: u64,
    spent_today: u64,
}

#[derive(Default)]
struct Merchant {
    /// The refund deposit posted (0 for none).
    deposit: u64,
    /// Instant orders the deposit is backing: (when the cover ends, amount).
    backing: Vec<(u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub seq: u64,
    pub prev: String,
    pub event: String,
    pub hash: String,
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn receipt_hash(seq: u64, prev: &str, event: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("checkout receipt v1");
    h.update(&seq.to_be_bytes());
    h.update(prev.as_bytes());
    h.update(&(event.len() as u64).to_be_bytes());
    h.update(event.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

/// Checks a receipt list; on failure, the index of the first entry that doesn't fit.
pub fn verify_receipts(r: &[Receipt]) -> Result<(), usize> {
    let mut prev = GENESIS.to_string();
    for (i, x) in r.iter().enumerate() {
        if x.seq != i as u64 || x.prev != prev || x.hash != receipt_hash(x.seq, &x.prev, &x.event) {
            return Err(i);
        }
        prev = x.hash.clone();
    }
    Ok(())
}

pub struct Service {
    cfg: Config,
    buyers: BTreeMap<Addr, Buyer>,
    merchants: BTreeMap<Addr, Merchant>,
    quotes: BTreeMap<u64, (PaymentInfo, bool)>,
    next_salt: u64,
    orders: Vec<Order>,
    opened: BTreeSet<u64>,
    receipts: Vec<Receipt>,
}

impl Service {
    pub fn new(cfg: Config) -> Service {
        Service { cfg, buyers: BTreeMap::new(), merchants: BTreeMap::new(), quotes: BTreeMap::new(), next_salt: 0, orders: Vec::new(), opened: BTreeSet::new(), receipts: Vec::new() }
    }

    /// Registers a buyer once. Replacing a passkey would let whoever calls this take over the
    /// account, so a second registration is refused.
    pub fn add_buyer(&mut self, addr: Addr, passkey: Passkey, guardian: Option<Passkey>) -> Result<(), Error> {
        if self.buyers.contains_key(&addr) {
            return Err(Error::AlreadyRegistered);
        }
        self.buyers.insert(addr, Buyer { passkey, guardian, familiar: BTreeSet::new(), day: 0, spent_today: 0 });
        Ok(())
    }

    /// A merchant, with the refund deposit it has posted (0 for none).
    pub fn add_merchant(&mut self, addr: Addr, deposit: u64) {
        self.merchants.entry(addr).or_default().deposit = deposit;
    }

    pub fn order(&self, id: u64) -> Option<&Order> {
        self.orders.get(id as usize)
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    fn log(&mut self, event: String) {
        let seq = self.receipts.len() as u64;
        let prev = self.receipts.last().map_or(GENESIS.to_string(), |r| r.hash.clone());
        let hash = receipt_hash(seq, &prev, &event);
        self.receipts.push(Receipt { seq, prev, event, hash });
    }

    fn longest_hold(&self) -> u64 {
        self.cfg.first_order_hold.max(self.cfg.large_hold)
    }

    /// The terms the checkout page asks the buyer's wallet to sign.
    pub fn quote(&mut self, buyer: Addr, merchant: Addr, amount: u64, now: u64) -> Result<PaymentInfo, Error> {
        if !self.buyers.contains_key(&buyer) {
            return Err(Error::UnknownBuyer);
        }
        if !self.merchants.contains_key(&merchant) {
            return Err(Error::UnknownMerchant);
        }
        if amount == 0 {
            return Err(Error::ZeroAmount);
        }
        let salt = self.next_salt;
        self.next_salt += 1;
        let info = PaymentInfo {
            operator: self.cfg.operator,
            payer: buyer,
            receiver: merchant,
            max_amount: amount,
            authorization_expiry: now.saturating_add(self.longest_hold()).saturating_add(self.cfg.expiry_margin),
            max_fee_bps: self.cfg.max_fee_bps,
            fee_receiver: self.cfg.fee_receiver,
            salt,
        };
        self.quotes.insert(salt, (info.clone(), false));
        Ok(info)
    }

    /// The buyer has paid into escrow: decide now, by trust level, whether to release or hold.
    pub fn open<E: Escrow>(&mut self, esc: &mut E, payment: u64, now: u64) -> Result<u64, Error> {
        let (info, held) = esc.payment(payment).ok_or(Error::UnknownPayment)?;
        if self.opened.contains(&payment) {
            return Err(Error::AlreadyOpen);
        }
        match self.quotes.get(&info.salt) {
            Some((q, used)) if *q == info && held == q.max_amount => {
                if *used {
                    return Err(Error::AlreadyOpen);
                }
            }
            _ => return Err(Error::NotQuoted),
        }
        if now.saturating_add(self.longest_hold()) >= info.authorization_expiry {
            return Err(Error::TooLate);
        }
        self.quotes.get_mut(&info.salt).unwrap().1 = true;
        self.opened.insert(payment);

        let (buyer_addr, merchant, amount) = (info.payer, info.receiver, held);
        let b = self.buyers.get_mut(&buyer_addr).ok_or(Error::UnknownBuyer)?;
        let day = now / DAY;
        if b.day != day {
            b.day = day;
            b.spent_today = 0;
        }
        b.spent_today = b.spent_today.saturating_add(amount);
        let over_limit = b.spent_today > self.cfg.daily_limit;
        let familiar = b.familiar.contains(&merchant);

        // The longest hold that applies wins, so charging more never shortens the wait.
        let mut holds = Vec::new();
        if !familiar {
            holds.push((HoldReason::FirstOrder, self.cfg.first_order_hold));
        }
        if amount > self.cfg.large_over {
            holds.push((HoldReason::Large, self.cfg.large_hold));
        }
        // A deposit replaces those holds while it covers this order on top of the others it backs.
        if !holds.is_empty() && !over_limit {
            let m = self.merchants.get_mut(&merchant).ok_or(Error::UnknownMerchant)?;
            m.backing.retain(|&(ends, _)| ends >= now);
            let used: u128 = m.backing.iter().map(|&(_, a)| a as u128).sum();
            if used + amount as u128 <= m.deposit as u128 {
                m.backing.push((now + self.cfg.first_order_hold, amount));
                holds.clear();
            }
        }
        // The daily limit guards against a stolen phone, which a merchant's deposit doesn't.
        if over_limit {
            holds.push((HoldReason::DailyLimit, self.cfg.large_hold));
        }
        let hold = holds.into_iter().rev().max_by_key(|h| h.1);

        let id = self.orders.len() as u64;
        let status = match hold {
            Some((reason, len)) => Status::Held { until: now + len, reason },
            None => Status::Held { until: now, reason: HoldReason::FirstOrder },
        };
        self.orders.push(Order { id, payment, buyer: buyer_addr, merchant, amount, status });
        match hold {
            Some((reason, len)) => {
                let why = match reason {
                    HoldReason::FirstOrder => "first order from this shop",
                    HoldReason::Large => "large purchase",
                    HoldReason::DailyLimit => "over the daily limit",
                };
                self.log(format!("order {id}: {amount} cents to {merchant} held until {} ({why})", now + len));
            }
            None => {
                self.log(format!("order {id}: {amount} cents to {merchant} accepted"));
                self.release(esc, id, now, "instant")?;
            }
        }
        Ok(id)
    }

    fn release<E: Escrow>(&mut self, esc: &mut E, id: u64, now: u64, how: &str) -> Result<(), Error> {
        let o = self.orders[id as usize].clone();
        esc.capture(self.cfg.operator, o.payment, o.amount, self.cfg.fee_bps, now).map_err(Error::Escrow)?;
        self.orders[id as usize].status = Status::Released;
        // A shop becomes familiar only once an order to it has gone through a hold the buyer
        // could cancel. An instant release (already familiar, or backed by a deposit) earns nothing.
        if how != "instant" {
            if let Some(b) = self.buyers.get_mut(&o.buyer) {
                b.familiar.insert(o.merchant);
            }
        }
        self.log(format!("order {id}: released to {} ({how}), fee {} bps", o.merchant, self.cfg.fee_bps));
        Ok(())
    }

    fn held(&self, id: u64) -> Result<&Order, Error> {
        let o = self.orders.get(id as usize).ok_or(Error::UnknownOrder)?;
        match o.status {
            Status::Held { .. } => Ok(o),
            _ => Err(Error::NotHeld),
        }
    }

    /// The buyer, or their guardian, cancels a held order: the money goes back to the buyer.
    pub fn cancel<E: Escrow>(&mut self, esc: &mut E, id: u64, by: Canceller, sig: &Assertion, now: u64) -> Result<(), Error> {
        let o = self.held(id)?;
        if now > o.until() {
            return Err(Error::PastDeadline);
        }
        let b = self.buyers.get(&o.buyer).ok_or(Error::UnknownBuyer)?;
        let key = match by {
            Canceller::Buyer => &b.passkey,
            Canceller::Guardian => b.guardian.as_ref().ok_or(Error::NoGuardian)?,
        };
        if webauthn::check(key, &o.cancel_message(), sig).is_err() {
            return Err(Error::BadPasskey);
        }
        let payment = o.payment;
        esc.void(self.cfg.operator, payment).map_err(Error::Escrow)?;
        let (reason, who) = match by {
            Canceller::Buyer => (CancelReason::Buyer, "buyer"),
            Canceller::Guardian => (CancelReason::Guardian, "guardian"),
        };
        self.orders[id as usize].status = Status::Cancelled(reason);
        self.log(format!("order {id}: cancelled by {who}, refunded to buyer"));
        Ok(())
    }

    /// The buyer confirms delivery: release a held order early. Only the buyer, never a guardian.
    pub fn release_early<E: Escrow>(&mut self, esc: &mut E, id: u64, sig: &Assertion, now: u64) -> Result<(), Error> {
        let o = self.held(id)?;
        let b = self.buyers.get(&o.buyer).ok_or(Error::UnknownBuyer)?;
        if webauthn::check(&b.passkey, &o.release_message(), sig).is_err() {
            return Err(Error::BadPasskey);
        }
        self.release(esc, id, now, "buyer confirmed delivery")
    }

    /// Releases every hold that has ended without a cancel. Returns the orders that changed.
    pub fn tick<E: Escrow>(&mut self, esc: &mut E, now: u64) -> Vec<u64> {
        let due: Vec<u64> = self.orders.iter().filter(|o| matches!(o.status, Status::Held { until, .. } if now > until)).map(|o| o.id).collect();
        for &id in &due {
            let o = &self.orders[id as usize];
            let left = esc.payment(o.payment).map_or(0, |p| p.1);
            if left == 0 {
                self.orders[id as usize].status = Status::Cancelled(CancelReason::Reclaimed);
                self.log(format!("order {id}: buyer reclaimed the payment"));
                continue;
            }
            if let Err(Error::Escrow(EscrowError::Expired)) = self.release(esc, id, now, "hold ended") {
                self.orders[id as usize].status = Status::Cancelled(CancelReason::Expired);
                self.log(format!("order {id}: escrow expired before release; buyer can reclaim"));
            }
        }
        due
    }
}
