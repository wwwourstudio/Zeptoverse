//! payguard: hold the first payment to a changed or never-paid supplier bank account until a named
//! approver confirms that exact payment with a passkey, or with an ML-DSA-65 (post-quantum) key.
//! Wherever these docs say an approver's passkey, either will do.
//!
//! The rules, all enforced here and pinned by `tests/`:
//!   - A payment is released at once only if its account is the supplier's confirmed account, it is
//!     not flagged, not shared with another supplier, and the supplier's name doesn't resemble
//!     another supplier's. Otherwise it is held with a deadline.
//!   - A held payment is released only by a registered approver's passkey over that payment's
//!     exact message (id, supplier, amount, account, deadline), at or before the deadline.
//!   - No answer by the deadline cancels it. Time never releases money.
//!   - Refusing cancels it and flags the account for every supplier.
//!   - A supplier can change its own account with a signature from its registered key; that change
//!     is trusted without a hold. Signatures carry a counter, so they can't be replayed.
//!   - Approvers are added or removed, an account is marked "paid before", and a supplier's signing
//!     key is registered only with an approver's passkey over a message naming exactly that change.
//!   - Every decision is written to a hash-chained receipt log.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeptoverse::approver::{ApproverKey, AsApproval, AsApprover, KeySpec};
use zeptoverse::crypto::msg_bytes;
use zeptoverse::engine::N;

pub mod store;

// Message tags: each kind of signed message starts with its own constant, so a signature over one
// kind can never be used as another.
const TAG_APPROVE: N = 0x7061_7967_7561_7264_0001; // "payguard" ‖ 1
const TAG_REFUSE: N = 0x7061_7967_7561_7264_0002;
const TAG_CHANGE: N = 0x7061_7967_7561_7264_0003;
const TAG_ADD_APPROVER: N = 0x7061_7967_7561_7264_0004;
const TAG_REMOVE_APPROVER: N = 0x7061_7967_7561_7264_0005;
const TAG_KNOWN_GOOD: N = 0x7061_7967_7561_7264_0006;
const TAG_SUPPLIER_KEY: N = 0x7061_7967_7561_7264_0007;

/// A bank account, as the accounting system lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccount {
    pub routing: String,
    pub number: String,
}

impl BankAccount {
    /// A stable 128-bit fingerprint of the account (routing and number, digits only).
    pub fn fingerprint(&self) -> N {
        let digits = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
        let h = blake3::derive_key("payguard bank account v1", format!("{}|{}", digits(&self.routing), digits(&self.number)).as_bytes());
        N::from_be_bytes(h[..16].try_into().unwrap())
    }
}

/// One supplier row from the accounting system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplierRecord {
    pub id: u64,
    pub name: String,
    pub account: BankAccount,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Supplier {
    name: String,
    account: BankAccount,
    confirmed: Option<N>,
    looks_like: Option<u64>,
    #[serde(with = "opt_key")]
    key: Option<VerifyingKey>,
    change_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelReason {
    NoAnswer,
    Refused,
    FlaggedAccount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Released,
    Held { deadline: u64 },
    Cancelled(CancelReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HoldReason {
    /// The account isn't the supplier's confirmed account: new supplier or changed details.
    AccountNotConfirmed,
    /// The supplier's name resembles this other supplier's.
    LooksLike(u64),
    /// Another supplier currently lists the same account.
    SharedAccount(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payment {
    pub id: u64,
    pub supplier: u64,
    pub amount: u64,
    /// The account fingerprint the payment was submitted for. It never changes afterwards.
    pub account: N,
    pub deadline: u64,
    pub status: Status,
    pub reasons: Vec<HoldReason>,
}

impl Payment {
    /// What an approver's passkey signs to release this payment.
    pub fn approval_message(&self) -> Vec<N> {
        vec![TAG_APPROVE, self.id as N, self.supplier as N, self.amount as N, self.account, self.deadline as N]
    }
    /// What an approver's passkey signs to refuse it.
    pub fn refusal_message(&self) -> Vec<N> {
        vec![TAG_REFUSE, self.id as N, self.supplier as N, self.amount as N, self.account, self.deadline as N]
    }
}

/// What happened. Each event is also written to the receipt log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event")]
pub enum Event {
    NewSupplier { supplier: u64, account: String },
    BankDetailsChanged { supplier: u64, old: String, new: String },
    LookAlike { supplier: u64, resembles: u64 },
    SharedAccount { supplier: u64, with: u64 },
    MarkedKnownGood { supplier: u64, account: String },
    SupplierKeyRegistered { supplier: u64 },
    SupplierSignedChange { supplier: u64, account: String },
    PaymentReleased { payment: u64, supplier: u64, amount: u64, account: String, approver: Option<usize> },
    PaymentHeld { payment: u64, supplier: u64, amount: u64, account: String, deadline: u64, reasons: Vec<HoldReason> },
    PaymentCancelled { payment: u64, supplier: u64, amount: u64, account: String, reason: CancelReason, approver: Option<usize> },
    AccountFlagged { account: String },
    ApproverAdded { index: usize, by: usize },
    ApproverRemoved { index: usize, by: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnknownSupplier,
    UnknownPayment,
    ZeroAmount,
    NotHeld,
    PastDeadline,
    UnknownApprover,
    /// The approver's signature (a passkey's, or an ML-DSA key's) isn't for exactly this.
    BadPasskey,
    BadSignature,
    NoSupplierKey,
    FlaggedAccount,
    LastApprover,
}

/// One entry in the receipt log: a hash chain, so removing, reordering or editing an entry is found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: u64,
    pub prev: String,
    pub event: String,
    pub hash: String,
}

fn receipt_hash(seq: u64, prev: &str, event: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("payguard receipt v1");
    h.update(&seq.to_be_bytes());
    h.update(prev.as_bytes());
    h.update(&(event.len() as u64).to_be_bytes());
    h.update(event.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Checks a receipt log. `Err(i)` names the first entry that doesn't fit.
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

/// An Ed25519 key in a snapshot: hex, or null.
mod opt_key {
    use ed25519_dalek::VerifyingKey;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(k: &Option<VerifyingKey>, s: S) -> Result<S::Ok, S::Error> {
        match k {
            Some(k) => s.serialize_some(&hex::encode(k.to_bytes())),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<VerifyingKey>, D::Error> {
        let h: Option<String> = Option::deserialize(d)?;
        h.map(|h| {
            let b: [u8; 32] = hex::decode(&h).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| serde::de::Error::custom("bad key"))?;
            VerifyingKey::from_bytes(&b).map_err(serde::de::Error::custom)
        }).transpose()
    }
}

/// Everything a guard holds, for a snapshot.
#[derive(Serialize, Deserialize)]
pub(crate) struct GuardState {
    approvers: Vec<KeySpec>,
    admin_seq: u64,
    hold_ticks: u64,
    suppliers: BTreeMap<u64, Supplier>,
    payments: Vec<Payment>,
    flagged: BTreeSet<N>,
    receipts: Vec<Receipt>,
}

impl Guard {
    pub(crate) fn to_state(&self) -> GuardState {
        GuardState {
            approvers: self.approvers.iter().map(KeySpec::from).collect(),
            admin_seq: self.admin_seq,
            hold_ticks: self.hold_ticks,
            suppliers: self.suppliers.clone(),
            payments: self.payments.clone(),
            flagged: self.flagged.clone(),
            receipts: self.receipts.clone(),
        }
    }

    /// A guard from a snapshot, after checking what can be checked without the log: at least one
    /// approver, every key readable, payments numbered in order, and an unbroken receipt chain.
    pub(crate) fn from_state(s: GuardState) -> Result<Guard, String> {
        let approvers = s.approvers.iter().map(|p| p.key()).collect::<Result<Vec<_>, _>>()?;
        if approvers.is_empty() {
            return Err("no approvers".into());
        }
        if s.payments.iter().enumerate().any(|(i, p)| p.id != i as u64 || !s.suppliers.contains_key(&p.supplier)) {
            return Err("payments out of order or for unknown suppliers".into());
        }
        verify_receipts(&s.receipts).map_err(|i| format!("receipt {i} breaks the receipt chain"))?;
        Ok(Guard { approvers, admin_seq: s.admin_seq, hold_ticks: s.hold_ticks, suppliers: s.suppliers, payments: s.payments,
                   flagged: s.flagged, receipts: s.receipts })
    }
}

fn fp_hex(f: N) -> String {
    format!("{f:032x}")
}

/// Supplier names reduced to what a person reads: lower case, common look-alike letters folded
/// (rn→m, 0→o, 1→l, 5→s, vv→w), company suffixes dropped, letters and digits only.
pub fn normalize_name(name: &str) -> String {
    let lower = name.to_lowercase().replace("rn", "m").replace("vv", "w");
    let words: Vec<String> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .filter(|w| !matches!(*w, "ltd" | "limited" | "inc" | "llc" | "co" | "corp" | "corporation" | "plc" | "gmbh" | "the" | "company"))
        .map(|w| w.chars().map(|c| match c { '0' => 'o', '1' => 'l', '5' => 's', c => c }).collect())
        .collect();
    words.concat()
}

fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut diag = row[0];
        row[0] = i;
        for j in 1..=b.len() {
            let up = row[j];
            row[j] = (row[j] + 1).min(row[j - 1] + 1).min(diag + usize::from(a[i - 1] != b[j - 1]));
            diag = up;
        }
    }
    row[b.len()]
}

/// Two supplier names a person could confuse.
pub fn names_look_alike(a: &str, b: &str) -> bool {
    let (x, y) = (normalize_name(a), normalize_name(b));
    if x.is_empty() || y.is_empty() {
        return false;
    }
    x == y || (x.len().min(y.len()) >= 6 && edit_distance(&x, &y) <= 2)
}

fn key_id(k: &ApproverKey) -> N {
    let h = match k {
        ApproverKey::Passkey(p) => blake3::derive_key("payguard approver key v1", p.key.to_sec1_point(false).as_bytes()),
        ApproverKey::MlDsa65 { key, site } => blake3::derive_key("payguard ML-DSA approver key v1", &[&key[..], site.as_bytes()].concat()),
    };
    N::from_be_bytes(h[..16].try_into().unwrap())
}

/// The guard for one company: its suppliers, payments, approvers and receipts.
pub struct Guard {
    approvers: Vec<ApproverKey>,
    admin_seq: u64,
    hold_ticks: u64,
    suppliers: BTreeMap<u64, Supplier>,
    payments: Vec<Payment>,
    flagged: BTreeSet<N>,
    receipts: Vec<Receipt>,
}

impl Guard {
    /// `approvers`: the people who may confirm payments. `hold_ticks`: how long a held payment
    /// waits for an answer before it is cancelled.
    pub fn new(approvers: Vec<impl Into<ApproverKey>>, hold_ticks: u64) -> Guard {
        let approvers: Vec<ApproverKey> = approvers.into_iter().map(Into::into).collect();
        assert!(!approvers.is_empty(), "at least one approver");
        Guard { approvers, admin_seq: 0, hold_ticks, suppliers: BTreeMap::new(), payments: Vec::new(), flagged: BTreeSet::new(), receipts: Vec::new() }
    }

    fn log(&mut self, e: &Event) {
        let event = serde_json::to_string(e).expect("events serialize");
        let seq = self.receipts.len() as u64;
        let prev = self.receipts.last().map_or(GENESIS.to_string(), |r| r.hash.clone());
        let hash = receipt_hash(seq, &prev, &event);
        self.receipts.push(Receipt { seq, prev, event, hash });
    }

    fn emit(&mut self, out: &mut Vec<Event>, e: Event) {
        self.log(&e);
        out.push(e);
    }

    /// Reads the accounting system's supplier list and reports what changed. A changed account is
    /// never confirmed by a sync: the next payment to it is held.
    pub fn sync(&mut self, records: &[SupplierRecord], _now: u64) -> Vec<Event> {
        let mut out = Vec::new();
        for r in records {
            let fp = r.account.fingerprint();
            let (account_is_new, name_is_new) = match self.suppliers.get_mut(&r.id) {
                None => {
                    self.suppliers.insert(r.id, Supplier { name: r.name.clone(), account: r.account.clone(), confirmed: None, looks_like: None, key: None, change_seq: 0 });
                    self.emit(&mut out, Event::NewSupplier { supplier: r.id, account: fp_hex(fp) });
                    (true, true)
                }
                Some(s) => {
                    let old = s.account.fingerprint();
                    let renamed = s.name != r.name;
                    s.name = r.name.clone();
                    s.account = r.account.clone();
                    if old != fp {
                        self.emit(&mut out, Event::BankDetailsChanged { supplier: r.id, old: fp_hex(old), new: fp_hex(fp) });
                    }
                    (old != fp, renamed)
                }
            };
            if name_is_new {
                let resembles = self.suppliers.iter().find(|(id, s)| **id != r.id && names_look_alike(&s.name, &r.name)).map(|(id, _)| *id);
                self.suppliers.get_mut(&r.id).unwrap().looks_like = resembles;
                if let Some(other) = resembles {
                    self.emit(&mut out, Event::LookAlike { supplier: r.id, resembles: other });
                }
            }
            if account_is_new {
                if let Some(other) = self.shared_with(r.id, fp) {
                    self.emit(&mut out, Event::SharedAccount { supplier: r.id, with: other });
                }
            }
        }
        out
    }

    fn shared_with(&self, id: u64, fp: N) -> Option<u64> {
        self.suppliers.iter().find(|(o, s)| **o != id && s.account.fingerprint() == fp).map(|(o, _)| *o)
    }

    /// What an approver signs to mark a supplier's current account as paid before. It names the
    /// account, so it can't be reused after the details change.
    pub fn known_good_message(&self, supplier: u64) -> Result<Vec<N>, Error> {
        let s = self.suppliers.get(&supplier).ok_or(Error::UnknownSupplier)?;
        Ok(vec![TAG_KNOWN_GOOD, supplier as N, s.account.fingerprint(), self.admin_seq as N])
    }

    /// Marks a supplier's current account as already proven (paid before payguard was installed),
    /// confirmed by an approver's passkey.
    pub fn mark_known_good(&mut self, supplier: u64, approver: usize, sig: &impl AsApproval) -> Result<(), Error> {
        let msg = self.known_good_message(supplier)?;
        self.check_approver(approver, &msg, sig)?;
        let s = self.suppliers.get_mut(&supplier).ok_or(Error::UnknownSupplier)?;
        let fp = s.account.fingerprint();
        s.confirmed = Some(fp);
        self.admin_seq += 1;
        self.log(&Event::MarkedKnownGood { supplier, account: fp_hex(fp) });
        Ok(())
    }

    /// Submits a payment to a supplier's current account. Returns its id; read its status with
    /// `payment`.
    pub fn submit(&mut self, supplier: u64, amount: u64, now: u64) -> Result<u64, Error> {
        if amount == 0 {
            return Err(Error::ZeroAmount);
        }
        let s = self.suppliers.get(&supplier).ok_or(Error::UnknownSupplier)?;
        let fp = s.account.fingerprint();
        let id = self.payments.len() as u64;
        let mut reasons = Vec::new();
        if s.confirmed != Some(fp) {
            reasons.push(HoldReason::AccountNotConfirmed);
        }
        if let Some(o) = s.looks_like {
            reasons.push(HoldReason::LooksLike(o));
        }
        if let Some(o) = self.shared_with(supplier, fp) {
            reasons.push(HoldReason::SharedAccount(o));
        }
        let deadline = now.saturating_add(self.hold_ticks);
        let (status, event) = if self.flagged.contains(&fp) {
            let st = Status::Cancelled(CancelReason::FlaggedAccount);
            (st, Event::PaymentCancelled { payment: id, supplier, amount, account: fp_hex(fp), reason: CancelReason::FlaggedAccount, approver: None })
        } else if reasons.is_empty() {
            (Status::Released, Event::PaymentReleased { payment: id, supplier, amount, account: fp_hex(fp), approver: None })
        } else {
            (Status::Held { deadline }, Event::PaymentHeld { payment: id, supplier, amount, account: fp_hex(fp), deadline, reasons: reasons.clone() })
        };
        self.payments.push(Payment { id, supplier, amount, account: fp, deadline, status, reasons });
        self.log(&event);
        Ok(id)
    }

    pub fn payment(&self, id: u64) -> Option<&Payment> {
        self.payments.get(id as usize)
    }

    pub fn payment_count(&self) -> usize {
        self.payments.len()
    }

    fn check_approver(&self, approver: usize, msg: &[N], sig: &impl AsApproval) -> Result<(), Error> {
        let pk = self.approvers.get(approver).ok_or(Error::UnknownApprover)?;
        pk.check(msg, &sig.approval()).map_err(|_| Error::BadPasskey)
    }

    fn held(&self, id: u64, now: u64) -> Result<&Payment, Error> {
        let p = self.payments.get(id as usize).ok_or(Error::UnknownPayment)?;
        match p.status {
            Status::Held { deadline } if now <= deadline => Ok(p),
            Status::Held { .. } => Err(Error::PastDeadline),
            _ => Err(Error::NotHeld),
        }
    }

    /// Releases a held payment: a registered approver's passkey over this payment's exact message,
    /// at or before its deadline. The payment's account becomes the supplier's confirmed account.
    pub fn approve(&mut self, id: u64, approver: usize, sig: &impl AsApproval, now: u64) -> Result<(), Error> {
        let p = self.held(id, now)?;
        if self.flagged.contains(&p.account) {
            return Err(Error::FlaggedAccount);
        }
        self.check_approver(approver, &p.approval_message(), sig)?;
        let p = &mut self.payments[id as usize];
        p.status = Status::Released;
        let (supplier, amount, account) = (p.supplier, p.amount, p.account);
        if let Some(s) = self.suppliers.get_mut(&supplier) {
            s.confirmed = Some(account);
        }
        self.log(&Event::PaymentReleased { payment: id, supplier, amount, account: fp_hex(account), approver: Some(approver) });
        Ok(())
    }

    /// Cancels a held payment and flags its account: no supplier can be paid there afterwards.
    pub fn refuse(&mut self, id: u64, approver: usize, sig: &impl AsApproval, now: u64) -> Result<(), Error> {
        let p = self.held(id, now)?;
        self.check_approver(approver, &p.refusal_message(), sig)?;
        let p = &mut self.payments[id as usize];
        p.status = Status::Cancelled(CancelReason::Refused);
        let (supplier, amount, account) = (p.supplier, p.amount, p.account);
        self.flagged.insert(account);
        self.log(&Event::PaymentCancelled { payment: id, supplier, amount, account: fp_hex(account), reason: CancelReason::Refused, approver: Some(approver) });
        self.log(&Event::AccountFlagged { account: fp_hex(account) });
        Ok(())
    }

    /// Cancels every held payment whose deadline has passed. Never releases anything.
    pub fn tick(&mut self, now: u64) -> Vec<Event> {
        let mut out = Vec::new();
        for i in 0..self.payments.len() {
            let p = &mut self.payments[i];
            if let Status::Held { deadline } = p.status {
                if now > deadline {
                    p.status = Status::Cancelled(CancelReason::NoAnswer);
                    let e = Event::PaymentCancelled { payment: p.id, supplier: p.supplier, amount: p.amount, account: fp_hex(p.account), reason: CancelReason::NoAnswer, approver: None };
                    self.emit(&mut out, e);
                }
            }
        }
        out
    }

    pub fn is_flagged(&self, account: &BankAccount) -> bool {
        self.flagged.contains(&account.fingerprint())
    }

    /// What an approver signs to register `key` as the supplier's signing key.
    pub fn supplier_key_message(&self, supplier: u64, key: &VerifyingKey) -> Result<Vec<N>, Error> {
        if !self.suppliers.contains_key(&supplier) {
            return Err(Error::UnknownSupplier);
        }
        let h = blake3::derive_key("payguard supplier key v1", key.as_bytes());
        Ok(vec![TAG_SUPPLIER_KEY, supplier as N, N::from_be_bytes(h[..16].try_into().unwrap()), self.admin_seq as N])
    }

    /// Registers the key a supplier signs its own bank-detail changes with, confirmed by an
    /// approver's passkey. A key registered by anyone else could move the supplier's money.
    pub fn register_supplier_key(&mut self, supplier: u64, key: VerifyingKey, approver: usize, sig: &impl AsApproval) -> Result<(), Error> {
        let msg = self.supplier_key_message(supplier, &key)?;
        self.check_approver(approver, &msg, sig)?;
        let s = self.suppliers.get_mut(&supplier).ok_or(Error::UnknownSupplier)?;
        s.key = Some(key);
        self.admin_seq += 1;
        self.log(&Event::SupplierKeyRegistered { supplier });
        Ok(())
    }

    /// What the supplier signs (as `zeptoverse::crypto::msg_bytes`) to move to `account`.
    pub fn supplier_change_message(&self, supplier: u64, account: &BankAccount) -> Result<Vec<N>, Error> {
        let s = self.suppliers.get(&supplier).ok_or(Error::UnknownSupplier)?;
        Ok(vec![TAG_CHANGE, supplier as N, account.fingerprint(), s.change_seq as N])
    }

    /// A supplier-signed bank-detail change: trusted without a hold.
    pub fn supplier_change(&mut self, supplier: u64, account: BankAccount, sig: &Signature, _now: u64) -> Result<Event, Error> {
        let msg = msg_bytes(&self.supplier_change_message(supplier, &account)?);
        let s = self.suppliers.get_mut(&supplier).ok_or(Error::UnknownSupplier)?;
        let key = s.key.ok_or(Error::NoSupplierKey)?;
        key.verify_strict(&msg, sig).map_err(|_| Error::BadSignature)?;
        let fp = account.fingerprint();
        s.account = account;
        s.confirmed = Some(fp);
        s.change_seq += 1;
        let e = Event::SupplierSignedChange { supplier, account: fp_hex(fp) };
        self.log(&e);
        Ok(e)
    }

    pub fn add_approver_message(&self, new: &impl AsApprover) -> Vec<N> {
        vec![TAG_ADD_APPROVER, key_id(&new.approver()), self.admin_seq as N]
    }

    pub fn remove_approver_message(&self, index: usize) -> Vec<N> {
        vec![TAG_REMOVE_APPROVER, index as N, self.admin_seq as N]
    }

    /// Adds an approver, confirmed by an existing approver's passkey.
    pub fn add_approver(&mut self, new: impl Into<ApproverKey>, by: usize, sig: &impl AsApproval) -> Result<usize, Error> {
        let new = new.into();
        self.check_approver(by, &self.add_approver_message(&new), sig)?;
        self.approvers.push(new);
        self.admin_seq += 1;
        let index = self.approvers.len() - 1;
        self.log(&Event::ApproverAdded { index, by });
        Ok(index)
    }

    /// Removes an approver, confirmed by an existing approver's passkey. The last one stays.
    pub fn remove_approver(&mut self, index: usize, by: usize, sig: &impl AsApproval) -> Result<(), Error> {
        if index >= self.approvers.len() {
            return Err(Error::UnknownApprover);
        }
        if self.approvers.len() == 1 {
            return Err(Error::LastApprover);
        }
        self.check_approver(by, &self.remove_approver_message(index), sig)?;
        self.approvers.remove(index);
        self.admin_seq += 1;
        self.log(&Event::ApproverRemoved { index, by });
        Ok(())
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }
}
