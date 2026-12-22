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

#[cfg(feature = "chain")]
pub mod chain;
pub mod escrow;

use escrow::{fee_of, Escrow, EscrowError, PaymentId, PaymentInfo};
use std::collections::{BTreeMap, BTreeSet};
use zeptoverse::webauthn::{self, Assertion, Passkey};

/// An address on the chain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Addr(pub [u8; 20]);

impl Addr {
    /// A small made-up address, for tests and demos.
    pub const fn test(n: u8) -> Addr {
        let mut b = [0u8; 20];
        b[19] = n;
        Addr(b)
    }
}
impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}
impl std::fmt::Debug for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

type N = u128;

const TAG_CANCEL: N = 0x6368_6563_6b6f_7574_0001;
const TAG_RELEASE: N = 0x6368_6563_6b6f_7574_0002;
const DAY: u64 = 86_400;

/// Starting defaults from the plan; amounts in the token's smallest unit, times in seconds.
#[derive(Clone, Debug)]
pub struct Config {
    pub operator: Addr,
    pub fee_receiver: Addr,
    pub token: Addr,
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
    /// How long the buyer has to sign and pay a quote.
    pub quote_valid: u64,
    /// Makes this service's payment ids its own. Pick a fresh random value for every start.
    pub salt_seed: [u8; 32],
}

impl Config {
    /// `dollar` is one dollar in the token's smallest unit: 1,000,000 for USDC.
    pub fn default_for(operator: Addr, fee_receiver: Addr, token: Addr, dollar: u64, salt_seed: [u8; 32]) -> Config {
        Config {
            operator,
            fee_receiver,
            token,
            fee_bps: 40,
            max_fee_bps: 50,
            first_order_hold: 7 * DAY,
            large_hold: DAY,
            large_over: 500 * dollar,
            daily_limit: 1_000 * dollar,
            expiry_margin: DAY,
            quote_valid: 3_600,
            salt_seed,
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
    /// The escrow expired before the service could release, so the buyer is refunded.
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Held { until: u64, reason: HoldReason },
    /// A cancel was accepted but the escrow hasn't confirmed the refund. `tick` keeps trying, and
    /// the order can no longer be released.
    Cancelling(CancelReason),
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
    pub payment: PaymentId,
    pub buyer: Addr,
    pub merchant: Addr,
    pub amount: u64,
    pub status: Status,
    /// No hold applied when it was opened.
    pub instant: bool,
}

impl Order {
    fn until(&self) -> u64 {
        match self.status {
            Status::Held { until, .. } => until,
            _ => 0,
        }
    }
    /// Everything about the order, the escrow's own payment id included, so a signature fits only
    /// this order on this chain and contract.
    fn message(&self, tag: N) -> Vec<N> {
        let n = |b: &[u8]| b.iter().fold(0, |x: N, &y| x << 8 | y as N);
        let (p, m) = (&self.payment, &self.merchant.0);
        vec![tag, self.id as N, n(&p[..16]), n(&p[16..]), self.amount as N, n(&m[..4]), n(&m[4..]), self.until() as N]
    }
    /// What the buyer or guardian signs to cancel this exact order.
    pub fn cancel_message(&self) -> Vec<N> {
        self.message(TAG_CANCEL)
    }
    /// What the buyer signs to confirm delivery and release this exact order early.
    pub fn release_message(&self) -> Vec<N> {
        self.message(TAG_RELEASE)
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
    quotes: BTreeMap<[u8; 32], (PaymentInfo, bool)>,
    next_salt: u64,
    orders: Vec<Order>,
    opened: BTreeSet<PaymentId>,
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
        let mut h = blake3::Hasher::new_derive_key("checkout quote salt v1");
        h.update(&self.cfg.salt_seed);
        h.update(&self.next_salt.to_be_bytes());
        let salt = *h.finalize().as_bytes();
        self.next_salt += 1;
        let authorization_expiry = now.saturating_add(self.longest_hold()).saturating_add(self.cfg.expiry_margin);
        let info = PaymentInfo {
            operator: self.cfg.operator,
            payer: buyer,
            receiver: merchant,
            token: self.cfg.token,
            max_amount: amount,
            pre_approval_expiry: now.saturating_add(self.cfg.quote_valid),
            authorization_expiry,
            refund_expiry: authorization_expiry,
            min_fee_bps: 0,
            max_fee_bps: self.cfg.max_fee_bps,
            fee_receiver: self.cfg.fee_receiver,
            salt,
        };
        self.quotes.insert(salt, (info.clone(), false));
        Ok(info)
    }

    /// The buyer has paid into escrow: decide now, by trust level, whether to release or hold.
    pub fn open<E: Escrow>(&mut self, esc: &mut E, payment: PaymentId, now: u64) -> Result<u64, Error> {
        let state = esc.payment(payment).map_err(Error::Escrow)?.ok_or(Error::UnknownPayment)?;
        let (info, held) = (state.info, state.held);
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
        self.orders.push(Order { id, payment, buyer: buyer_addr, merchant, amount, status, instant: hold.is_none() });
        match hold {
            Some((reason, len)) => {
                let why = match reason {
                    HoldReason::FirstOrder => "first order from this shop",
                    HoldReason::Large => "large purchase",
                    HoldReason::DailyLimit => "over the daily limit",
                };
                self.log(format!("order {id}: {amount} to {merchant} held until {} ({why})", now + len));
            }
            None => {
                self.log(format!("order {id}: {amount} to {merchant} accepted"));
                match self.release(esc, id, now, "instant") {
                    // Not confirmed yet: the order is open and `tick` finishes it.
                    Ok(()) | Err(Error::Escrow(EscrowError::Unavailable)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(id)
    }

    fn release<E: Escrow>(&mut self, esc: &mut E, id: u64, now: u64, how: &str) -> Result<(), Error> {
        let o = &self.orders[id as usize];
        let (payment, amount) = (o.payment, o.amount);
        esc.capture(self.cfg.operator, payment, amount, fee_of(amount, self.cfg.fee_bps), now).map_err(Error::Escrow)?;
        self.mark_released(id, how);
        Ok(())
    }

    fn mark_released(&mut self, id: u64, how: &str) {
        self.orders[id as usize].status = Status::Released;
        let o = &self.orders[id as usize];
        let (buyer, merchant, instant, fee) = (o.buyer, o.merchant, o.instant, fee_of(o.amount, self.cfg.fee_bps));
        // A shop becomes familiar only once an order to it has gone through a hold the buyer
        // could cancel. An instant release (already familiar, or backed by a deposit) earns nothing.
        if !instant {
            if let Some(b) = self.buyers.get_mut(&buyer) {
                b.familiar.insert(merchant);
            }
        }
        self.log(format!("order {id}: released to {merchant} ({how}), fee {fee}"));
    }

    fn mark_cancelled(&mut self, id: u64, reason: CancelReason) {
        self.orders[id as usize].status = Status::Cancelled(reason);
        let why = match reason {
            CancelReason::Buyer => "cancelled by buyer",
            CancelReason::Guardian => "cancelled by guardian",
            CancelReason::Reclaimed => "reclaimed by buyer",
            CancelReason::Expired => "escrow expired before release",
        };
        self.log(format!("order {id}: {why}, refunded to buyer"));
    }

    /// Tries to finish an accepted cancel. If the escrow can't confirm it, the order stays
    /// `Cancelling` and `tick` tries again.
    fn finish_cancel<E: Escrow>(&mut self, esc: &mut E, id: u64, reason: CancelReason) {
        if esc.void(self.cfg.operator, self.orders[id as usize].payment).is_ok() {
            self.mark_cancelled(id, reason);
        }
    }

    /// If the escrow no longer holds the money, an earlier step went through without us hearing.
    /// Records what actually happened. Returns whether the order is now finished.
    fn catch_up<E: Escrow>(&mut self, esc: &E, id: u64) -> Result<bool, EscrowError> {
        let o = &self.orders[id as usize];
        let p = esc.payment(o.payment)?.ok_or(EscrowError::Unknown)?;
        if p.held > 0 {
            return Ok(false);
        }
        match (p.captured > 0, o.status) {
            (true, _) => self.mark_released(id, "confirmed late"),
            (false, Status::Cancelling(reason)) => self.mark_cancelled(id, reason),
            (false, _) => self.mark_cancelled(id, CancelReason::Reclaimed),
        }
        Ok(true)
    }

    fn held(&self, id: u64) -> Result<&Order, Error> {
        let o = self.orders.get(id as usize).ok_or(Error::UnknownOrder)?;
        match o.status {
            Status::Held { .. } => Ok(o),
            _ => Err(Error::NotHeld),
        }
    }

    /// The buyer, or their guardian, cancels a held order: the money goes back to the buyer. `Ok`
    /// means the cancel stands; the status says whether the refund is confirmed yet.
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
        let reason = match by {
            Canceller::Buyer => CancelReason::Buyer,
            Canceller::Guardian => CancelReason::Guardian,
        };
        // Accept first, so a network failure can never turn a cancel into a release.
        self.orders[id as usize].status = Status::Cancelling(reason);
        self.log(format!("order {id}: cancel accepted"));
        self.finish_cancel(esc, id, reason);
        Ok(())
    }

    /// The buyer confirms delivery: release a held order early. Only the buyer, never a guardian.
    pub fn release_early<E: Escrow>(&mut self, esc: &mut E, id: u64, sig: &Assertion, now: u64) -> Result<(), Error> {
        let o = self.held(id)?;
        let b = self.buyers.get(&o.buyer).ok_or(Error::UnknownBuyer)?;
        if webauthn::check(&b.passkey, &o.release_message(), sig).is_err() {
            return Err(Error::BadPasskey);
        }
        // An earlier try may have gone through without an answer.
        if self.catch_up(esc, id).map_err(Error::Escrow)? {
            return if self.orders[id as usize].status == Status::Released { Ok(()) } else { Err(Error::NotHeld) };
        }
        self.release(esc, id, now, "buyer confirmed delivery")
    }

    /// Releases every hold that has ended without a cancel, and retries anything the escrow hasn't
    /// confirmed. If the escrow can't be reached, orders wait for the next tick. Returns the
    /// orders that changed.
    pub fn tick<E: Escrow>(&mut self, esc: &mut E, now: u64) -> Vec<u64> {
        let due = |s: Status| matches!(s, Status::Held { until, .. } if now > until) || matches!(s, Status::Cancelling(_));
        let todo: Vec<(u64, Status)> = self.orders.iter().filter(|o| due(o.status)).map(|o| (o.id, o.status)).collect();
        for &(id, status) in &todo {
            match (self.catch_up(esc, id), status) {
                (Ok(false), Status::Cancelling(reason)) => self.finish_cancel(esc, id, reason),
                (Ok(false), _) => {
                    let how = if self.orders[id as usize].instant { "instant" } else { "hold ended" };
                    if let Err(Error::Escrow(EscrowError::Expired)) = self.release(esc, id, now, how) {
                        self.orders[id as usize].status = Status::Cancelling(CancelReason::Expired);
                        self.finish_cancel(esc, id, CancelReason::Expired);
                    }
                }
                _ => {}
            }
        }
        todo.into_iter().filter(|&(id, s)| self.orders[id as usize].status != s).map(|(id, _)| id).collect()
    }
}
