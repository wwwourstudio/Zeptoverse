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
pub mod store;

use escrow::{fee_of, Escrow, EscrowError, PaymentId, PaymentInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use store::{Event, How, Log, Unopened};
use zeptoverse::approver::{ApproverKey, ApproverSig, AsApproval};
use zeptoverse::webauthn::Passkey;

/// An address on the chain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Addr(#[serde(with = "hex::serde")] pub [u8; 20]);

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
const HOUR: u64 = 3_600;

/// A running service writes down that it's alive about this often, so an outage can be measured.
const ALIVE_EVERY: u64 = 300;
/// Shorter stops than this don't lengthen a hold that is still running.
const OUTAGE: u64 = 2 * ALIVE_EVERY;
/// The least time a buyer gets when the hold ended during the outage.
const LEAST_BACK: u64 = HOUR;
/// Kept free before the escrow expires, so the shop can still be paid.
const TO_PAY: u64 = HOUR;

/// Starting defaults from the plan; amounts in the token's smallest unit, times in seconds.
#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Makes this service's payment ids its own. Pick a fresh random value for every new service;
    /// a reopened one carries on with the value in its log.
    #[serde(with = "hex::serde")]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The signature (a passkey's, or an ML-DSA key's) isn't for exactly this.
    BadPasskey,
    Escrow(EscrowError),
    /// The log couldn't be written. The service does nothing more until it is reopened.
    Storage(String),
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
    /// When the escrow stops paying out.
    pub expires: u64,
    /// Added to the hold after an outage. Not part of what the buyer signs, so a cancel signed
    /// before or during the outage still counts.
    pub extra: u64,
}

impl Order {
    fn until(&self) -> u64 {
        match self.status {
            Status::Held { until, .. } => until,
            _ => 0,
        }
    }
    /// The last moment a held order can be cancelled: the end of its hold, plus any time given back
    /// after an outage. 0 if it isn't held.
    pub fn deadline(&self) -> u64 {
        self.until().saturating_add(self.extra)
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
    key: ApproverKey,
    guardian: Option<ApproverKey>,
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

/// A quote, and the payment it became once opened.
struct Quote {
    info: PaymentInfo,
    opened: Option<PaymentId>,
}

/// The release service. `new` keeps everything in memory, for tests and demos; `create` and
/// `reopen` keep it in a log on disk, so a restart loses nothing.
pub struct Service {
    cfg: Config,
    buyers: BTreeMap<Addr, Buyer>,
    merchants: BTreeMap<Addr, Merchant>,
    quotes: BTreeMap<[u8; 32], Quote>,
    next_salt: u64,
    orders: Vec<Order>,
    opened: BTreeSet<PaymentId>,
    receipts: Vec<Receipt>,
    store: Option<Log>,
    /// Set once the log fails: memory may be ahead of the disk, so nothing more is done.
    failed: Option<String>,
    /// Quotes from before a restart that may have been paid without us recording it.
    unsure: BTreeSet<[u8; 32]>,
    /// The latest time in the log: when the service was last known to be working.
    seen: u64,
    /// Reopened, and hasn't yet been told what time it is now.
    waking: bool,
    #[cfg(feature = "net")]
    alerts: Option<std::sync::Arc<zeptoverse::alerts::Alerts>>,
}

impl Service {
    pub fn new(cfg: Config) -> Service {
        Service {
            cfg,
            buyers: BTreeMap::new(),
            merchants: BTreeMap::new(),
            quotes: BTreeMap::new(),
            next_salt: 0,
            orders: Vec::new(),
            opened: BTreeSet::new(),
            receipts: Vec::new(),
            store: None,
            failed: None,
            unsure: BTreeSet::new(),
            seen: 0,
            waking: false,
            #[cfg(feature = "net")]
            alerts: None,
        }
    }

    /// Sends an urgent phone or webhook alert for each order held, and for money that left the
    /// escrow without an order. Only steps taken from now on raise alerts; reopening raises none.
    #[cfg(feature = "net")]
    pub fn set_alerts(&mut self, alerts: std::sync::Arc<zeptoverse::alerts::Alerts>) {
        self.alerts = Some(alerts);
    }

    /// The alert for a step just written, if it calls for one.
    #[cfg(feature = "net")]
    fn alert(&self, ev: &Event) {
        let Some(a) = &self.alerts else { return };
        let (kind, title, message, detail) = match ev {
            Event::Open { .. } => {
                let Some(o) = self.orders.last() else { return };
                let Status::Held { until, reason } = o.status else { return };
                if o.instant {
                    return;
                }
                let why = match reason {
                    HoldReason::FirstOrder => "first order from this shop",
                    HoldReason::Large => "large purchase",
                    HoldReason::DailyLimit => "over the daily limit",
                };
                ("hold", "DON'T TRUST YET: order held".to_string(),
                 format!("Order {} of {} to {} is held until {until} ({why}). If you didn't buy this, cancel it with your passkey before then.", o.id, o.amount, o.merchant),
                 serde_json::json!({ "order": o.id, "amount": o.amount, "merchant": o.merchant.to_string(), "until": until, "reason": format!("{reason:?}") }))
            }
            Event::Unopened { why: Unopened::PaidOut, .. } => ("warning", "Money left the escrow without an order".to_string(),
                "A payment left the escrow without an order this service opened. This service never does that: check the escrow and the operator key.".to_string(),
                serde_json::json!({})),
            _ => return,
        };
        let json = serde_json::json!({ "source": "checkout", "type": kind, "title": title, "message": message, "detail": detail }).to_string();
        a.raise(zeptoverse::alerts::Alert { urgent: true, title, message, json });
    }

    /// A new service that keeps its log at `path`. Refuses if the file exists.
    pub fn create(path: &str, cfg: Config) -> Result<Service, String> {
        let store = Log::create(path, &cfg)?;
        Ok(Service { store: Some(store), ..Service::new(cfg) })
    }

    /// Starts again from the log at `path`: repeats every step, re-checking the rules and every
    /// buyer's and guardian's signature, and tells the escrow adapter which payments to follow.
    /// The next `tick`s settle whatever was in progress, including money that reached the escrow
    /// just before the stop.
    pub fn reopen<E: Escrow>(path: &str, esc: &mut E) -> Result<Service, String> {
        let (store, cfg, events) = Log::open(path)?;
        let mut s = Service::new(cfg);
        for (line, ev) in &events {
            s.apply(ev).map_err(|e| format!("{path} line {line}: refused: {e:?}"))?;
        }
        for (salt, q) in &s.quotes {
            let id = esc.remember(&q.info);
            match q.opened {
                Some(p) if p != id => return Err(format!("{path} belongs to another network or escrow contract")),
                Some(_) => {}
                None => {
                    s.unsure.insert(*salt);
                }
            }
        }
        s.store = Some(store);
        s.waking = true;
        Ok(s)
    }

    /// Why the log can't be written, if it can't. The service then does nothing until reopened.
    pub fn storage_error(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// The hash of the log's last line. Kept elsewhere, it shows later whether the log was cut short.
    pub fn log_head(&self) -> Option<&str> {
        self.store.as_ref().map(Log::head)
    }

    /// Every call that knows the time starts here. The first one after a restart gives buyers back
    /// the time they couldn't cancel in.
    fn wake(&mut self, now: u64) -> Result<(), Error> {
        self.ready()?;
        if self.waking {
            self.commit(Event::Back { now })?;
            self.waking = false;
        }
        Ok(())
    }

    /// The service was down from `seen` to `now`. Each hold a buyer could have cancelled in that
    /// time gets the lost part back.
    fn apply_back(&mut self, now: u64) {
        let (seen, mut given) = (self.seen, Vec::new());
        for o in &mut self.orders {
            let Status::Held { until, .. } = o.status else { continue };
            let end = o.deadline();
            let ended = end < now;
            if o.instant || end < seen || (!ended && now.saturating_sub(seen) < OUTAGE) {
                continue;
            }
            // As much time left as when the service stopped.
            let mut new = now + (end - seen);
            if ended {
                new = new.max(now + LEAST_BACK);
            }
            new = new.min(o.expires.saturating_sub(TO_PAY));
            if new > end {
                o.extra = new - until;
                given.push((o.id, new));
            }
        }
        for (id, new) in given {
            self.log(format!("order {id}: more time to cancel after an outage, until {new}"));
        }
    }

    fn ready(&self) -> Result<(), Error> {
        self.failed.clone().map_or(Ok(()), |e| Err(Error::Storage(e)))
    }

    /// The only way state changes: check and apply the step, then write it to disk. Callers act on
    /// a step (move money, answer someone) only after this returns `Ok`.
    fn commit(&mut self, ev: Event) -> Result<(), Error> {
        self.ready()?;
        self.apply(&ev)?;
        if let Some(Err(e)) = self.store.as_mut().map(|l| l.write(&ev)) {
            self.failed = Some(e);
        }
        self.ready()?;
        // Alerts only for what is on disk (or, without a log, for what was accepted).
        #[cfg(feature = "net")]
        self.alert(&ev);
        Ok(())
    }

    /// Checks a step and applies it to memory; a refused step changes nothing. Depends only on the
    /// step and the state, so repeating the log gives the same state.
    fn apply(&mut self, ev: &Event) -> Result<(), Error> {
        match ev {
            Event::Alive { .. } => {}
            Event::Back { now } => self.apply_back(*now),
            Event::Buyer { addr, passkey, guardian } => {
                if self.buyers.contains_key(addr) {
                    return Err(Error::AlreadyRegistered);
                }
                let key = passkey.key().map_err(|_| Error::BadPasskey)?;
                let guardian = guardian.as_ref().map(|g| g.key()).transpose().map_err(|_| Error::BadPasskey)?;
                self.buyers.insert(*addr, Buyer { key, guardian, familiar: BTreeSet::new(), day: 0, spent_today: 0 });
            }
            Event::Merchant { addr, deposit } => self.merchants.entry(*addr).or_default().deposit = *deposit,
            Event::Quote { buyer, merchant, amount, now } => self.apply_quote(*buyer, *merchant, *amount, *now)?,
            Event::Unopened { salt, why } => {
                match self.quotes.get(salt) {
                    Some(q) if q.opened.is_none() => {}
                    _ => return Err(Error::NotQuoted),
                }
                let q = self.quotes.remove(salt).ok_or(Error::NotQuoted)?;
                self.unsure.remove(salt);
                let (amount, merchant) = (q.info.max_amount, q.info.receiver);
                match why {
                    Unopened::Unpaid => {}
                    Unopened::Refunded => self.log(format!("payment of {amount} to {merchant} never became an order, refunded to buyer")),
                    Unopened::PaidOut => self.log(format!("payment of {amount} to {merchant} left the escrow without an order")),
                }
            }
            Event::Open { salt, payment, now } => self.apply_open(salt, *payment, *now)?,
            Event::Cancel { id, by, sig, now } => {
                let o = self.held(*id)?;
                if *now > o.deadline() {
                    return Err(Error::PastDeadline);
                }
                let b = self.buyers.get(&o.buyer).ok_or(Error::UnknownBuyer)?;
                let (key, reason) = match by {
                    Canceller::Buyer => (&b.key, CancelReason::Buyer),
                    Canceller::Guardian => (b.guardian.as_ref().ok_or(Error::NoGuardian)?, CancelReason::Guardian),
                };
                let sig = sig.approval().ok_or(Error::BadPasskey)?;
                key.check(&o.cancel_message(), &sig).map_err(|_| Error::BadPasskey)?;
                self.orders[*id as usize].status = Status::Cancelling(reason);
                self.log(format!("order {id}: cancel accepted"));
            }
            Event::Expired { id } => {
                self.held(*id)?;
                self.orders[*id as usize].status = Status::Cancelling(CancelReason::Expired);
            }
            Event::Released { id, how, now } => {
                let o = self.orders.get(*id as usize).ok_or(Error::UnknownOrder)?;
                let fits = match (how, o.status) {
                    (How::Instant, Status::Held { .. }) => o.instant,
                    (How::HoldEnded, Status::Held { .. }) => *now > o.deadline(),
                    (How::Confirmed(_), Status::Held { .. }) => true,
                    (How::FoundLate, Status::Held { .. } | Status::Cancelling(_)) => true,
                    _ => false,
                };
                if !fits {
                    return Err(Error::NotHeld);
                }
                if let How::Confirmed(sig) = how {
                    self.check_release(*id, &sig.approval().ok_or(Error::BadPasskey)?)?;
                }
                self.apply_released(*id, how);
            }
            Event::Cancelled { id, reason } => {
                let o = self.orders.get(*id as usize).ok_or(Error::UnknownOrder)?;
                match o.status {
                    Status::Cancelling(r) if r == *reason => {}
                    Status::Held { .. } if *reason == CancelReason::Reclaimed => {}
                    _ => return Err(Error::NotHeld),
                }
                self.orders[*id as usize].status = Status::Cancelled(*reason);
                let why = match reason {
                    CancelReason::Buyer => "cancelled by buyer",
                    CancelReason::Guardian => "cancelled by guardian",
                    CancelReason::Reclaimed => "reclaimed by buyer",
                    CancelReason::Expired => "escrow expired before release",
                };
                self.log(format!("order {id}: {why}, refunded to buyer"));
            }
        }
        self.seen = self.seen.max(ev.time().unwrap_or(0));
        Ok(())
    }

    /// Registers a buyer once. Replacing a passkey would let whoever calls this take over the
    /// account, so a second registration is refused.
    pub fn add_buyer(&mut self, addr: Addr, passkey: Passkey, guardian: Option<Passkey>) -> Result<(), Error> {
        self.add_buyer_keys(addr, passkey.into(), guardian.map(Into::into))
    }

    /// The same, for keys of either kind: a passkey, or an ML-DSA-65 (post-quantum) key.
    pub fn add_buyer_keys(&mut self, addr: Addr, key: ApproverKey, guardian: Option<ApproverKey>) -> Result<(), Error> {
        self.commit(Event::Buyer { addr, passkey: (&key).into(), guardian: guardian.as_ref().map(Into::into) })
    }

    /// A merchant, with the refund deposit it has posted (0 for none).
    pub fn add_merchant(&mut self, addr: Addr, deposit: u64) -> Result<(), Error> {
        self.commit(Event::Merchant { addr, deposit })
    }

    pub fn orders(&self) -> &[Order] {
        &self.orders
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

    fn salt(&self, n: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("checkout quote salt v1");
        h.update(&self.cfg.salt_seed);
        h.update(&n.to_be_bytes());
        *h.finalize().as_bytes()
    }

    /// The terms the checkout page asks the buyer's wallet to sign.
    pub fn quote(&mut self, buyer: Addr, merchant: Addr, amount: u64, now: u64) -> Result<PaymentInfo, Error> {
        self.wake(now)?;
        let salt = self.salt(self.next_salt);
        self.commit(Event::Quote { buyer, merchant, amount, now })?;
        self.quotes.get(&salt).map(|q| q.info.clone()).ok_or(Error::NotQuoted)
    }

    fn apply_quote(&mut self, buyer: Addr, merchant: Addr, amount: u64, now: u64) -> Result<(), Error> {
        if !self.buyers.contains_key(&buyer) {
            return Err(Error::UnknownBuyer);
        }
        if !self.merchants.contains_key(&merchant) {
            return Err(Error::UnknownMerchant);
        }
        if amount == 0 {
            return Err(Error::ZeroAmount);
        }
        let salt = self.salt(self.next_salt);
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
        self.quotes.insert(salt, Quote { info, opened: None });
        Ok(())
    }

    /// The buyer has paid into escrow: decide now, by trust level, whether to release or hold.
    pub fn open<E: Escrow>(&mut self, esc: &mut E, payment: PaymentId, now: u64) -> Result<u64, Error> {
        self.wake(now)?;
        let state = esc.payment(payment).map_err(Error::Escrow)?.ok_or(Error::UnknownPayment)?;
        let (info, held) = (state.info, state.held);
        if self.opened.contains(&payment) {
            return Err(Error::AlreadyOpen);
        }
        match self.quotes.get(&info.salt) {
            Some(q) if q.info == info && held == info.max_amount => {}
            _ => return Err(Error::NotQuoted),
        }
        self.commit(Event::Open { salt: info.salt, payment, now })?;
        let id = self.orders.len() as u64 - 1;
        if self.orders[id as usize].instant {
            match self.release(esc, id, How::Instant, now) {
                // Not confirmed yet: the order is open and `tick` finishes it.
                Ok(()) | Err(Error::Escrow(EscrowError::Unavailable)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(id)
    }

    fn apply_open(&mut self, salt: &[u8; 32], payment: PaymentId, now: u64) -> Result<(), Error> {
        let longest = self.longest_hold();
        let q = self.quotes.get_mut(salt).ok_or(Error::NotQuoted)?;
        if q.opened.is_some() || self.opened.contains(&payment) {
            return Err(Error::AlreadyOpen);
        }
        if now.saturating_add(longest) >= q.info.authorization_expiry {
            return Err(Error::TooLate);
        }
        let expires = q.info.authorization_expiry;
        let (buyer_addr, merchant, amount) = (q.info.payer, q.info.receiver, q.info.max_amount);
        let b = self.buyers.get_mut(&buyer_addr).ok_or(Error::UnknownBuyer)?;
        let m = self.merchants.get_mut(&merchant).ok_or(Error::UnknownMerchant)?;
        q.opened = Some(payment);
        self.opened.insert(payment);
        self.unsure.remove(salt);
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
        self.orders.push(Order { id, payment, buyer: buyer_addr, merchant, amount, status, instant: hold.is_none(), expires, extra: 0 });
        match hold {
            Some((reason, len)) => {
                let why = match reason {
                    HoldReason::FirstOrder => "first order from this shop",
                    HoldReason::Large => "large purchase",
                    HoldReason::DailyLimit => "over the daily limit",
                };
                self.log(format!("order {id}: {amount} to {merchant} held until {} ({why})", now + len));
            }
            None => self.log(format!("order {id}: {amount} to {merchant} accepted")),
        }
        Ok(())
    }

    fn release<E: Escrow>(&mut self, esc: &mut E, id: u64, how: How, now: u64) -> Result<(), Error> {
        let o = &self.orders[id as usize];
        let (payment, amount) = (o.payment, o.amount);
        esc.capture(self.cfg.operator, payment, amount, fee_of(amount, self.cfg.fee_bps), now).map_err(Error::Escrow)?;
        self.commit(Event::Released { id, how, now })
    }

    fn apply_released(&mut self, id: u64, how: &How) {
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
        let how = match how {
            How::Instant => "instant",
            How::HoldEnded => "hold ended",
            How::Confirmed(_) => "buyer confirmed delivery",
            How::FoundLate => "confirmed late",
        };
        self.log(format!("order {id}: released to {merchant} ({how}), fee {fee}"));
    }

    /// Tries to finish an accepted cancel. If the escrow can't confirm it, the order stays
    /// `Cancelling` and `tick` tries again.
    fn finish_cancel<E: Escrow>(&mut self, esc: &mut E, id: u64, reason: CancelReason) -> Result<(), Error> {
        if esc.void(self.cfg.operator, self.orders[id as usize].payment).is_ok() {
            self.commit(Event::Cancelled { id, reason })?;
        }
        Ok(())
    }

    /// If the escrow no longer holds the money, an earlier step went through without us hearing.
    /// Records what actually happened. Returns whether the order is now finished.
    fn catch_up<E: Escrow>(&mut self, esc: &E, id: u64, now: u64) -> Result<bool, Error> {
        let o = &self.orders[id as usize];
        let status = o.status;
        let p = esc.payment(o.payment).map_err(Error::Escrow)?.ok_or(Error::Escrow(EscrowError::Unknown))?;
        if p.held > 0 {
            return Ok(false);
        }
        self.commit(match (p.captured > 0, status) {
            (true, _) => Event::Released { id, how: How::FoundLate, now },
            (false, Status::Cancelling(reason)) => Event::Cancelled { id, reason },
            (false, _) => Event::Cancelled { id, reason: CancelReason::Reclaimed },
        })?;
        Ok(true)
    }

    /// After a restart: looks up a quote that may have been paid without us recording it. Opens
    /// the order, or refunds the buyer if it's too late for that. Returns the new order.
    fn pick_up<E: Escrow>(&mut self, esc: &mut E, salt: [u8; 32], now: u64) -> Result<Option<u64>, Error> {
        let Some(info) = self.quotes.get(&salt).map(|q| q.info.clone()) else { return Ok(None) };
        let payment = esc.remember(&info);
        let why = match esc.payment(payment).map_err(Error::Escrow)? {
            // It may still be on its way. Well after the buyer's signature ran out, it can't be.
            None if now <= info.pre_approval_expiry.saturating_add(self.cfg.quote_valid) => return Ok(None),
            None => Unopened::Unpaid,
            Some(p) if p.held == 0 && p.captured > 0 => Unopened::PaidOut,
            Some(p) if p.held == 0 => Unopened::Refunded,
            Some(_) => match self.open(esc, payment, now) {
                Err(Error::TooLate | Error::NotQuoted) => {
                    esc.void(self.cfg.operator, payment).map_err(Error::Escrow)?;
                    Unopened::Refunded
                }
                r => return r.map(Some),
            },
        };
        self.commit(Event::Unopened { salt, why })?;
        Ok(None)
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
    pub fn cancel<E: Escrow>(&mut self, esc: &mut E, id: u64, by: Canceller, sig: &impl AsApproval, now: u64) -> Result<(), Error> {
        let sig = sig.approval();
        // Accepted and on disk first, so neither a network failure nor a crash can turn a cancel
        // into a release.
        self.wake(now)?;
        self.commit(Event::Cancel { id, by, sig: (&sig).into(), now })?;
        let Status::Cancelling(reason) = self.orders[id as usize].status else { return Ok(()) };
        self.finish_cancel(esc, id, reason)
    }

    fn check_release(&self, id: u64, sig: &ApproverSig) -> Result<(), Error> {
        let o = self.held(id)?;
        let b = self.buyers.get(&o.buyer).ok_or(Error::UnknownBuyer)?;
        b.key.check(&o.release_message(), sig).map_err(|_| Error::BadPasskey)
    }

    /// The buyer confirms delivery: release a held order early. Only the buyer, never a guardian.
    pub fn release_early<E: Escrow>(&mut self, esc: &mut E, id: u64, sig: &impl AsApproval, now: u64) -> Result<(), Error> {
        let sig = sig.approval();
        self.wake(now)?;
        self.check_release(id, &sig)?;
        // An earlier try may have gone through without an answer.
        if self.catch_up(esc, id, now)? {
            return if self.orders[id as usize].status == Status::Released { Ok(()) } else { Err(Error::NotHeld) };
        }
        self.release(esc, id, How::Confirmed((&sig).into()), now)
    }

    /// Releases every hold that has ended without a cancel, and retries anything the escrow hasn't
    /// confirmed. If the escrow can't be reached, orders wait for the next tick. Returns the
    /// orders that changed or, after a restart, were picked up. If the log can't be written it
    /// does nothing: check `storage_error`.
    pub fn tick<E: Escrow>(&mut self, esc: &mut E, now: u64) -> Vec<u64> {
        if self.wake(now).is_err() {
            return Vec::new();
        }
        let quiet = now >= self.seen.saturating_add(ALIVE_EVERY);
        if self.store.is_some() && quiet && self.commit(Event::Alive { now }).is_err() {
            return Vec::new();
        }
        let due = |o: &Order| match o.status {
            Status::Held { .. } => now > o.deadline(),
            s => matches!(s, Status::Cancelling(_)),
        };
        let todo: Vec<(u64, Status)> = self.orders.iter().filter(|o| due(o)).map(|o| (o.id, o.status)).collect();
        for &(id, status) in &todo {
            if self.failed.is_some() {
                break;
            }
            // Whatever fails here is tried again on the next tick.
            let _ = self.settle(esc, id, status, now);
        }
        let mut changed: Vec<u64> = todo.into_iter().filter(|&(id, s)| self.orders[id as usize].status != s).map(|(id, _)| id).collect();
        for salt in self.unsure.clone() {
            if self.failed.is_some() {
                break;
            }
            let before = self.orders.len() as u64;
            let _ = self.pick_up(esc, salt, now);
            changed.extend(before..self.orders.len() as u64);
        }
        changed
    }

    fn settle<E: Escrow>(&mut self, esc: &mut E, id: u64, status: Status, now: u64) -> Result<(), Error> {
        if self.catch_up(esc, id, now)? {
            return Ok(());
        }
        if let Status::Cancelling(reason) = status {
            return self.finish_cancel(esc, id, reason);
        }
        let how = if self.orders[id as usize].instant { How::Instant } else { How::HoldEnded };
        match self.release(esc, id, how, now) {
            Err(Error::Escrow(EscrowError::Expired)) => {
                self.commit(Event::Expired { id })?;
                self.finish_cancel(esc, id, CancelReason::Expired)
            }
            r => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use escrow::ModelEscrow;
    use zeptoverse::webauthn::sign_for_test;

    /// The disk stops taking writes: no answer, no money moved, nothing more until it's reopened.
    #[test]
    fn when_the_disk_fails_the_service_stops_before_money_moves() {
        let path = std::env::temp_dir().join(format!("checkout-{}-disk.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let p = path.to_str().unwrap();
        let (op, buyer, shop) = (Addr::test(1), Addr::test(10), Addr::test(20));
        let key = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let pk = Passkey { key: *key.verifying_key(), rp_id: "a.example".into(), origins: vec!["https://a.example".into()] };
        let mut esc = ModelEscrow::new();
        esc.mint(buyer, 10_000);
        let mut s = Service::create(p, Config::default_for(op, Addr::test(2), Addr::test(3), 100, [7; 32])).unwrap();
        s.add_buyer(buyer, pk, None).unwrap();
        s.add_merchant(shop, 0).unwrap();
        let info = s.quote(buyer, shop, 5_000, 0).unwrap();
        let pid = esc.pay(buyer, &info, 5_000).unwrap();
        let o = s.open(&mut esc, pid, 0).unwrap();
        let sig = sign_for_test(&key, "a.example", "https://a.example", 5, &s.order(o).unwrap().cancel_message());

        // A read-only handle: every write fails, as on a full or broken disk.
        let good = std::mem::replace(&mut s.store.as_mut().unwrap().file, std::fs::File::open(p).unwrap());
        assert!(matches!(s.cancel(&mut esc, o, Canceller::Buyer, &sig, 1), Err(Error::Storage(_))));
        assert_eq!(esc.held(), 5_000, "no refund for a cancel that isn't on disk");
        assert!(s.storage_error().is_some());
        // Even if the disk comes back, memory and disk differ now: refuse everything.
        s.store.as_mut().unwrap().file = good;
        assert!(matches!(s.quote(buyer, shop, 1, 0), Err(Error::Storage(_))));
        assert!(s.tick(&mut esc, 8 * DAY).is_empty());
        assert_eq!(esc.held(), 5_000);
        drop(s);
        // Reopened, the order is where the disk says, and the buyer can cancel again.
        let mut s = Service::reopen(p, &mut esc).unwrap();
        s.cancel(&mut esc, o, Canceller::Buyer, &sig, 1).unwrap();
        assert_eq!(esc.balance(buyer), 10_000);
        let _ = std::fs::remove_file(&path);
    }
}
