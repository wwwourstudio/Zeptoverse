//! The escrow the release service drives, as a trait, and a model of it for tests.
//!
//! The model follows Coinbase's Commerce Payments Protocol (`AuthCaptureEscrow` v1.1.0). It is a
//! stand-in, not the contract: `tests/chain.rs` runs random steps on both and compares them.
//!
//! What the model guarantees, and the tests check:
//! - only the payer puts money in, and the payment's terms (receiver, fee cap, expiry) are fixed
//!   when they pay;
//! - money leaves only to the receiver (less a fee no higher than the cap) or back to the payer;
//! - only the operator captures or voids, and never after the authorization expires;
//! - after expiry the payer can always take back whatever is left.
use crate::Addr;
use std::collections::BTreeMap;

/// The terms the buyer's wallet signs: the same fields as the contract's `PaymentInfo`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PaymentInfo {
    pub operator: Addr,
    pub payer: Addr,
    pub receiver: Addr,
    pub token: Addr,
    pub max_amount: u64,
    /// The buyer's signature can't be used after this.
    pub pre_approval_expiry: u64,
    /// No capture from here on; the buyer can reclaim.
    pub authorization_expiry: u64,
    pub refund_expiry: u64,
    pub min_fee_bps: u16,
    pub max_fee_bps: u16,
    pub fee_receiver: Addr,
    pub salt: [u8; 32],
}

/// The escrow's own name for a payment: a hash of its terms.
pub type PaymentId = [u8; 32];

/// What the escrow says about a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentState {
    pub info: PaymentInfo,
    /// Still in escrow.
    pub held: u64,
    /// Already paid to the receiver (fee included).
    pub captured: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowError {
    NotPayer,
    NotOperator,
    AlreadyExists,
    Unknown,
    ZeroAmount,
    OverMax,
    Insufficient,
    OverCapturable,
    FeeTooHigh,
    Expired,
    NotExpired,
    /// Nothing left in escrow to give back.
    NothingHeld,
    /// Refused for a reason not listed here.
    Rejected,
    /// The network failed or timed out. The step **may still have happened**: ask `payment`.
    Unavailable,
}

/// What the release service needs from an escrow.
pub trait Escrow {
    /// Follows a payment with these terms, and returns the escrow's name for it. Asks nobody.
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId;
    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError>;
    /// Pays `amount - fee` to the receiver and `fee` to the fee receiver.
    fn capture(&mut self, caller: Addr, id: PaymentId, amount: u64, fee: u64, now: u64) -> Result<(), EscrowError>;
    /// Returns everything still held to the payer.
    fn void(&mut self, caller: Addr, id: PaymentId) -> Result<(), EscrowError>;
}

/// `bps` hundredths of a percent of `amount`, rounded down as the contract does.
pub fn fee_of(amount: u64, bps: u16) -> u64 {
    (amount as u128 * bps as u128 / 10_000) as u64
}

#[derive(Default)]
pub struct ModelEscrow {
    balances: BTreeMap<Addr, u64>,
    payments: BTreeMap<PaymentId, PaymentState>,
}

impl ModelEscrow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test money.
    pub fn mint(&mut self, to: Addr, amount: u64) {
        *self.balances.entry(to).or_default() += amount;
    }

    pub fn balance(&self, a: Addr) -> u64 {
        self.balances.get(&a).copied().unwrap_or(0)
    }

    /// Everything held by accounts plus everything in escrow. Never changes after minting.
    pub fn total(&self) -> u64 {
        self.balances.values().sum::<u64>() + self.held()
    }

    pub fn held(&self) -> u64 {
        self.payments.values().map(|p| p.held).sum()
    }

    /// The buyer signs the terms and the operator moves the money into escrow, in one step.
    /// `caller` stands for whoever signed.
    pub fn pay(&mut self, caller: Addr, info: &PaymentInfo, amount: u64) -> Result<PaymentId, EscrowError> {
        if caller != info.payer {
            return Err(EscrowError::NotPayer);
        }
        if amount == 0 {
            return Err(EscrowError::ZeroAmount);
        }
        if amount > info.max_amount {
            return Err(EscrowError::OverMax);
        }
        let id = model_id(info);
        if self.payments.contains_key(&id) {
            return Err(EscrowError::AlreadyExists);
        }
        let bal = self.balances.entry(caller).or_default();
        if *bal < amount {
            return Err(EscrowError::Insufficient);
        }
        *bal -= amount;
        self.payments.insert(id, PaymentState { info: info.clone(), held: amount, captured: 0 });
        Ok(id)
    }

    /// After expiry, the payer takes back whatever is still held.
    pub fn reclaim(&mut self, caller: Addr, id: PaymentId, now: u64) -> Result<(), EscrowError> {
        let p = self.payments.get(&id).ok_or(EscrowError::Unknown)?;
        if caller != p.info.payer {
            return Err(EscrowError::NotPayer);
        }
        if now < p.info.authorization_expiry {
            return Err(EscrowError::NotExpired);
        }
        self.give_back(id)
    }

    fn give_back(&mut self, id: PaymentId) -> Result<(), EscrowError> {
        let p = self.payments.get_mut(&id).ok_or(EscrowError::Unknown)?;
        if p.held == 0 {
            return Err(EscrowError::NothingHeld);
        }
        let amount = std::mem::take(&mut p.held);
        *self.balances.entry(p.info.payer).or_default() += amount;
        Ok(())
    }
}

fn model_id(i: &PaymentInfo) -> PaymentId {
    let mut h = blake3::Hasher::new_derive_key("checkout model escrow payment v1");
    for a in [&i.operator, &i.payer, &i.receiver, &i.token, &i.fee_receiver] {
        h.update(&a.0);
    }
    for n in [i.max_amount, i.pre_approval_expiry, i.authorization_expiry, i.refund_expiry, i.min_fee_bps as u64, i.max_fee_bps as u64] {
        h.update(&n.to_be_bytes());
    }
    h.update(&i.salt);
    *h.finalize().as_bytes()
}

impl Escrow for ModelEscrow {
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId {
        model_id(info)
    }

    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError> {
        Ok(self.payments.get(&id).cloned())
    }

    fn capture(&mut self, caller: Addr, id: PaymentId, amount: u64, fee: u64, now: u64) -> Result<(), EscrowError> {
        let p = self.payments.get_mut(&id).ok_or(EscrowError::Unknown)?;
        if caller != p.info.operator {
            return Err(EscrowError::NotOperator);
        }
        if amount == 0 {
            return Err(EscrowError::ZeroAmount);
        }
        if fee < fee_of(amount, p.info.min_fee_bps) || fee > fee_of(amount, p.info.max_fee_bps) {
            return Err(EscrowError::FeeTooHigh);
        }
        if now >= p.info.authorization_expiry {
            return Err(EscrowError::Expired);
        }
        if amount > p.held {
            return Err(EscrowError::OverCapturable);
        }
        p.held -= amount;
        p.captured += amount;
        *self.balances.entry(p.info.receiver).or_default() += amount - fee;
        *self.balances.entry(p.info.fee_receiver).or_default() += fee;
        Ok(())
    }

    fn void(&mut self, caller: Addr, id: PaymentId) -> Result<(), EscrowError> {
        if caller != self.payments.get(&id).ok_or(EscrowError::Unknown)?.info.operator {
            return Err(EscrowError::NotOperator);
        }
        self.give_back(id)
    }
}
