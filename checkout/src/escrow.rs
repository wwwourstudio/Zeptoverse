//! The escrow the release service drives, as a trait, and a model of it for tests.
//!
//! The model follows the shape of Coinbase's Commerce Payments Protocol (authorize into escrow,
//! then capture, void or reclaim). It is a model written from the protocol's public description,
//! not the contract: the real one must be checked on a testnet (build plan, stage 1).
//!
//! What the model guarantees, and the tests check:
//! - only the payer puts money in, and the payment's terms (receiver, fee cap, expiry) are fixed
//!   when they pay;
//! - money leaves only to the receiver (less a fee no higher than the cap) or back to the payer;
//! - only the operator captures or voids, and never after the authorization expires;
//! - after expiry the payer can always take back whatever is left.
use crate::Addr;
use std::collections::BTreeMap;

/// The terms the buyer's wallet signs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PaymentInfo {
    pub operator: Addr,
    pub payer: Addr,
    pub receiver: Addr,
    pub max_amount: u64,
    pub authorization_expiry: u64,
    pub max_fee_bps: u16,
    pub fee_receiver: Addr,
    pub salt: u64,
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
}

/// What the release service needs from an escrow. A testnet adapter implements this later.
pub trait Escrow {
    /// The terms and the amount still held for a payment.
    fn payment(&self, id: u64) -> Option<(PaymentInfo, u64)>;
    fn capture(&mut self, caller: Addr, id: u64, amount: u64, fee_bps: u16, now: u64) -> Result<(), EscrowError>;
    fn void(&mut self, caller: Addr, id: u64) -> Result<(), EscrowError>;
}

#[derive(Default)]
pub struct ModelEscrow {
    balances: BTreeMap<Addr, u64>,
    payments: Vec<(PaymentInfo, u64)>,
    seen: BTreeMap<PaymentInfo, u64>,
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
        self.payments.iter().map(|p| p.1).sum()
    }

    /// The buyer's wallet signs the terms and moves the money into escrow.
    pub fn pay(&mut self, caller: Addr, info: &PaymentInfo, amount: u64) -> Result<u64, EscrowError> {
        if caller != info.payer {
            return Err(EscrowError::NotPayer);
        }
        if self.seen.contains_key(info) {
            return Err(EscrowError::AlreadyExists);
        }
        if amount == 0 {
            return Err(EscrowError::ZeroAmount);
        }
        if amount > info.max_amount {
            return Err(EscrowError::OverMax);
        }
        let bal = self.balances.entry(caller).or_default();
        if *bal < amount {
            return Err(EscrowError::Insufficient);
        }
        *bal -= amount;
        let id = self.payments.len() as u64;
        self.payments.push((info.clone(), amount));
        self.seen.insert(info.clone(), id);
        Ok(id)
    }

    /// After expiry, the payer takes back whatever is still held.
    pub fn reclaim(&mut self, caller: Addr, id: u64, now: u64) -> Result<(), EscrowError> {
        let (info, left) = self.payments.get_mut(id as usize).ok_or(EscrowError::Unknown)?;
        if caller != info.payer {
            return Err(EscrowError::NotPayer);
        }
        if now < info.authorization_expiry {
            return Err(EscrowError::NotExpired);
        }
        let amount = std::mem::take(left);
        let payer = info.payer;
        *self.balances.entry(payer).or_default() += amount;
        Ok(())
    }
}

impl Escrow for ModelEscrow {
    fn payment(&self, id: u64) -> Option<(PaymentInfo, u64)> {
        self.payments.get(id as usize).cloned()
    }

    fn capture(&mut self, caller: Addr, id: u64, amount: u64, fee_bps: u16, now: u64) -> Result<(), EscrowError> {
        let (info, left) = self.payments.get_mut(id as usize).ok_or(EscrowError::Unknown)?;
        if caller != info.operator {
            return Err(EscrowError::NotOperator);
        }
        if now >= info.authorization_expiry {
            return Err(EscrowError::Expired);
        }
        if amount == 0 {
            return Err(EscrowError::ZeroAmount);
        }
        if amount > *left {
            return Err(EscrowError::OverCapturable);
        }
        if fee_bps > info.max_fee_bps {
            return Err(EscrowError::FeeTooHigh);
        }
        *left -= amount;
        let fee = (amount as u128 * fee_bps as u128 / 10_000) as u64;
        let (receiver, fee_receiver) = (info.receiver, info.fee_receiver);
        *self.balances.entry(receiver).or_default() += amount - fee;
        *self.balances.entry(fee_receiver).or_default() += fee;
        Ok(())
    }

    fn void(&mut self, caller: Addr, id: u64) -> Result<(), EscrowError> {
        let (info, left) = self.payments.get_mut(id as usize).ok_or(EscrowError::Unknown)?;
        if caller != info.operator {
            return Err(EscrowError::NotOperator);
        }
        let amount = std::mem::take(left);
        let payer = info.payer;
        *self.balances.entry(payer).or_default() += amount;
        Ok(())
    }
}
