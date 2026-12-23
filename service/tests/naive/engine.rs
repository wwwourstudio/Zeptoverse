//! The engine before indexing: every check a plain scan, line for line like Zeptoverse.lean.
//! Kept only as a reference for tests/differential.rs. Not used by the service.
#![allow(dead_code)]
//! The Zeptoverse state machine, mirroring `Zeptoverse.lean` definition for definition.
//!
//! Every function here has the same name (in snake_case) and the same logic as its Lean
//! counterpart, so the proofs there describe the behaviour here. The conformance test
//! (`tests/conformance.rs`) replays Lean-generated traces and requires identical states after
//! every step.
//!
//! Lean's `Nat` is `u128` here. Where a sum could exceed `u128`, the comparison is done exactly
//! (an overflowing sum is larger than any `u128`), so results match Lean's unbounded arithmetic.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

pub type N = u128;

/// The one question Zeptoverse asks a signature scheme.
pub trait Auth {
    type Sig: Clone + PartialEq + std::fmt::Debug;
    fn verify(&self, pk: N, msg: &[N], sig: &Self::Sig) -> bool;
    /// Was this signature made with a post-quantum key? Asked only where `Config.pq_only` is on.
    fn pq(&self, sig: &Self::Sig) -> bool;
}

/* ---------- Velocity holds ---------- */

pub fn hold_for(w: N) -> N {
    let tiers = (0..17u32).filter(|k| 1_000_000u128 << k <= w).count() as N;
    6 * tiers
}

/* ---------- Configuration ---------- */

pub fn valid_approvers(l: &[N]) -> bool {
    l.iter().any(|a| l.iter().any(|b| a != b))
}

pub fn two_approve(approvers: &[N], approvals: &[N]) -> bool {
    approvers.iter().any(|a| {
        approvers.iter().any(|b| a != b && approvals.contains(a) && approvals.contains(b))
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Config {
    pub salt: N,
    pub accounts: Vec<N>,
    pub approvers: Vec<N>,
    pub clock_key: N,
    pub max_queued: N,
    pub window_len: N,
    pub freeze_len: N,
    /// The risk advisor's key: it can only hold a queued transfer, by at most `max_advice` (0 = none).
    pub advisor_key: N,
    pub max_advice: N,
    pub max_accounts: N,
    /// Lean's `groups`: (account, group), first match wins; unlisted keys are group 0.
    pub groups: Vec<(N, N)>,
    pub pq_only: bool,
    /// `configHash`: computed once at genesis by the deployment's hasher.
    pub fingerprint: N,
}

#[derive(Debug, PartialEq)]
pub enum ConfigError {
    DuplicateAccounts,
    FewerThanTwoApprovers,
}

impl Config {
    /// The fields Lean's `configHash` hashes, in the same order.
    pub fn hash_input(&self) -> Vec<N> {
        let mut v = vec![self.salt, self.accounts.len() as N];
        v.extend(&self.accounts);
        v.push(self.approvers.len() as N);
        v.extend(&self.approvers);
        v.extend([self.clock_key, self.max_queued, self.window_len, self.freeze_len]);
        if self.max_advice != 0 {
            v.extend([self.advisor_key, self.max_advice]);
        }
        if self.max_accounts != 0 {
            v.push(self.max_accounts);
        }
        if !self.groups.is_empty() {
            v.push(self.groups.len() as N);
            for g in &self.groups {
                v.extend([g.0, g.1]);
            }
        }
        v
    }

    /// Lean's `groupOf`: the first group listed for `k`, else 0.
    pub fn group_of(&self, k: N) -> N {
        self.groups.iter().find(|g| g.0 == k).map_or(0, |g| g.1)
    }

    /// Lean's `Config` can't be built without `accounts_nodup` and `approvers_ok`; neither can this.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut a = self.accounts.clone();
        a.sort_unstable();
        a.dedup();
        if a.len() != self.accounts.len() {
            return Err(ConfigError::DuplicateAccounts);
        }
        if !valid_approvers(&self.approvers) {
            return Err(ConfigError::FewerThanTwoApprovers);
        }
        Ok(())
    }
}

/// The toy 64-bit mixer from the Lean file (`mix` / `hashList`). Used only to reproduce Lean's
/// demo fingerprint in the conformance test; deployments use BLAKE3.
pub fn toy_hash(xs: &[N]) -> N {
    fn mix(a: u64, b: N) -> u64 {
        a.wrapping_mul(6364136223846793005)
            .wrapping_add((b as u64).wrapping_mul(1442695040888963407))
            .wrapping_add(1)
    }
    let mut h = mix(0, xs.len() as N);
    for &x in xs {
        h = mix(h, x);
    }
    h as N
}

/* ---------- State and events ---------- */

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry<S> {
    pub id: N,
    pub payer: N,
    pub payee: N,
    pub amount: N,
    pub nonce: N,
    pub sig: S,
    pub submitted_at: N,
    pub hold: N,
}

/// A total function `Nat → Nat` defaulting to 0 (Lean's `bal`, `lastNonce`, `captures`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NatMap(pub BTreeMap<N, N>);

impl NatMap {
    pub fn get(&self, k: N) -> N {
        *self.0.get(&k).unwrap_or(&0)
    }
    /// `upd f a v`
    pub fn set(&mut self, k: N, v: N) {
        if v == 0 {
            self.0.remove(&k);
        } else {
            self.0.insert(k, v);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct State<S> {
    pub cfg: Config,
    pub now: N,
    pub bal: NatMap,
    pub supply: N,
    pub next_id: N,
    pub last_nonce: NatMap,
    pub queue: Vec<Entry<S>>,
    /// Newest first, like Lean's list; a deque so each settle is O(1), not O(history).
    pub settled: VecDeque<(Entry<S>, N)>,
    pub recent: Vec<(N, N, N)>,
    pub cancelled: VecDeque<N>,
    pub frozen: Vec<N>,
    pub temp_frozen: Vec<(N, N)>,
    pub temp_used: Vec<N>,
    pub captures: NatMap,
    /// Advice: queued transfer `id` may not settle before `advice[id]`. An id is advised at most
    /// once; Lean keeps the record forever, this keeps it only while the transfer is queued (a
    /// transfer that left the queue can never be advised or settled again, so nothing observable
    /// differs).
    pub advice: BTreeMap<N, N>,
    /// Lean's `s.accounts`: genesis accounts, then opened ones appended.
    pub accounts: Vec<N>,
}

/// Events. The JSON wire format lives in `wire.rs`.
#[derive(Clone, Debug, PartialEq)]
pub enum Event<S> {
    Submit { payer: N, payee: N, amount: N, nonce: N, sig: S },
    Cancel { id: N, sig: S },
    Settle { id: N },
    Freeze { key: N, approvals: Vec<(N, S)> },
    Release { key: N, approvals: Vec<(N, S)> },
    Tick { time: N, sig: S },
    Advise { id: N, extra: N, sig: S },
    Open { id: N, key: Vec<u8>, sig: S, approver: N, approval: S },
}

/* ---------- Signed messages ---------- */

pub fn pay_msg(c: &Config, payer: N, payee: N, amount: N, nonce: N) -> Vec<N> {
    vec![1, c.fingerprint, payer, payee, amount, nonce]
}
pub fn cancel_msg(c: &Config, id: N) -> Vec<N> {
    vec![2, c.fingerprint, id]
}
pub fn freeze_msg(c: &Config, k: N, n: N) -> Vec<N> {
    vec![3, c.fingerprint, k, n]
}
pub fn rel_msg(c: &Config, k: N, n: N) -> Vec<N> {
    vec![4, c.fingerprint, k, n]
}
pub fn tick_msg(c: &Config, t: N) -> Vec<N> {
    vec![5, c.fingerprint, t]
}
pub fn advise_msg(c: &Config, id: N, d: N) -> Vec<N> {
    vec![6, c.fingerprint, id, d]
}
pub fn open_msg(c: &Config, k: N) -> Vec<N> {
    vec![7, c.fingerprint, k]
}

/* ---------- Exact arithmetic helpers ---------- */

/// `a < b + c` over unbounded naturals.
fn lt_sum(a: N, b: N, c: N) -> bool {
    b.checked_add(c).is_none_or(|s| a < s)
}
/// `a + b ≤ c` over unbounded naturals.
fn sum_le(a: N, b: N, c: N) -> bool {
    a.checked_add(b).is_some_and(|s| s <= c)
}
fn sum<I: Iterator<Item = N>>(it: I) -> N {
    // Only fed to `hold_for`, which is constant above 2^16·10^6, so saturating is exact there.
    it.fold(0, |a, b| a.saturating_add(b))
}

/* ---------- Helpers ---------- */

pub fn total(accounts: &[N], bal: &NatMap) -> Option<N> {
    accounts.iter().try_fold(0u128, |a, &k| a.checked_add(bal.get(k)))
}

impl<S: Clone + PartialEq + std::fmt::Debug> State<S> {
    pub fn genesis(cfg: Config, bal: NatMap) -> Option<Self> {
        let supply = total(&cfg.accounts, &bal)?;
        Some(State {
            now: 0,
            bal,
            supply,
            next_id: 0,
            last_nonce: NatMap::default(),
            queue: vec![],
            settled: VecDeque::new(),
            recent: vec![],
            cancelled: VecDeque::new(),
            frozen: vec![],
            temp_frozen: vec![],
            temp_used: vec![],
            captures: NatMap::default(),
            advice: BTreeMap::new(),
            accounts: cfg.accounts.clone(),
            cfg,
        })
    }

    /// `adviceHold id`: when an advised transfer may settle (0 if never advised).
    pub fn advice_hold(&self, id: N) -> N {
        *self.advice.get(&id).unwrap_or(&0)
    }

    /// `qsum s.queue p` (exact; `None` if it exceeds u128).
    fn queued_by_exact(&self, p: N) -> Option<N> {
        self.queue.iter().filter(|e| e.payer == p).try_fold(0u128, |a, e| a.checked_add(e.amount))
    }
    pub fn queued_by(&self, p: N) -> N {
        sum(self.queue.iter().filter(|e| e.payer == p).map(|e| e.amount))
    }
    pub fn queued_all(&self) -> N {
        sum(self.queue.iter().map(|e| e.amount))
    }
    pub fn recent_out(&self, p: N) -> N {
        sum(self
            .recent
            .iter()
            .filter(|r| r.0 == p && lt_sum(self.now, r.2, self.cfg.window_len))
            .map(|r| r.1))
    }
    pub fn recent_all(&self) -> N {
        sum(self.recent.iter().filter(|r| lt_sum(self.now, r.2, self.cfg.window_len)).map(|r| r.1))
    }
    pub fn recent_group(&self, g: N) -> N {
        sum(self
            .recent
            .iter()
            .filter(|r| self.cfg.group_of(r.0) == g && lt_sum(self.now, r.2, self.cfg.window_len))
            .map(|r| r.1))
    }
    pub fn queued_group(&self, g: N) -> N {
        sum(self.queue.iter().filter(|e| self.cfg.group_of(e.payer) == g).map(|e| e.amount))
    }
    pub fn hold_of(&self, p: N, amt: N) -> N {
        let mine = self.recent_out(p).saturating_add(self.queued_by(p)).saturating_add(amt);
        let g = self.cfg.group_of(p);
        let grp = self.recent_group(g).saturating_add(self.queued_group(g)).saturating_add(amt);
        hold_for(mine).max(hold_for(grp))
    }
    pub fn is_frozen(&self, k: N) -> bool {
        self.frozen.contains(&k) || self.temp_frozen.iter().any(|t| t.0 == k && self.now < t.1)
    }
    pub fn is_oldest(&self, e: &Entry<S>) -> bool {
        self.queue.iter().all(|x| x.payer != e.payer || e.id <= x.id)
    }

    pub fn submit_ok<A: Auth<Sig = S>>(&self, a: &A, payer: N, payee: N, amount: N, nonce: N, sig: &S) -> bool {
        self.submit_check(a, payer, payee, amount, nonce, sig).is_ok()
    }

    /// `submitOK`, with the first failing check named (for error messages only).
    pub fn submit_check<A: Auth<Sig = S>>(
        &self, a: &A, payer: N, payee: N, amount: N, nonce: N, sig: &S,
    ) -> Result<(), &'static str> {
        let c = &self.cfg;
        if !a.verify(payer, &pay_msg(c, payer, payee, amount, nonce), sig) {
            return Err("signature does not verify for the payer and this exact transfer");
        }
        if !(self.last_nonce.get(payer) < nonce) {
            return Err("nonce must be higher than the payer's last nonce");
        }
        if payer == payee {
            return Err("payer and payee are the same");
        }
        if !self.accounts.contains(&payer) || !self.accounts.contains(&payee) {
            return Err("unknown account");
        }
        if amount == 0 {
            return Err("amount must be positive");
        }
        if self.is_frozen(payer) {
            return Err("payer is frozen");
        }
        if !((self.queue.iter().filter(|e| e.payer == payer).count() as N) < c.max_queued) {
            return Err("payer's queue is full");
        }
        let funded = self.queued_by_exact(payer).is_some_and(|q| sum_le(q, amount, self.bal.get(payer)));
        if !funded {
            return Err("not funded: queued + amount exceeds the balance");
        }
        Ok(())
    }

    pub fn settle_ok(&self, e: &Entry<S>) -> bool {
        self.settle_check(e).is_ok()
    }

    pub fn settle_check(&self, e: &Entry<S>) -> Result<(), &'static str> {
        if !sum_le(e.submitted_at, e.hold, self.now) {
            return Err("hold has not passed");
        }
        if self.is_frozen(e.payer) {
            return Err("payer is frozen");
        }
        if !(e.amount <= self.bal.get(e.payer)) {
            return Err("balance does not cover it");
        }
        if !self.is_oldest(e) {
            return Err("not the payer's oldest queued transfer");
        }
        if self.advice_hold(e.id) > self.now {
            return Err("held by the risk advisor until a later time");
        }
        Ok(())
    }

    /// `step`, in place. Returns `true` iff the event was accepted (Lean's `step` returned a
    /// different state); a rejected event leaves the state exactly as it was.
    pub fn apply<A: Auth<Sig = S>>(&mut self, a: &A, ev: &Event<S>) -> bool {
        if self.cfg.pq_only {
            let classical = |s: &S| !a.pq(s);
            let refused = match ev {
                Event::Submit { sig, .. } | Event::Cancel { sig, .. } | Event::Tick { sig, .. } | Event::Advise { sig, .. } => classical(sig),
                Event::Freeze { approvals, .. } | Event::Release { approvals, .. } => approvals.iter().any(|x| classical(&x.1)),
                Event::Open { sig, approval, .. } => classical(sig) || classical(approval),
                Event::Settle { .. } => false,
            };
            if refused {
                return false;
            }
        }
        match ev {
            Event::Submit { payer, payee, amount, nonce, sig } => {
                let (payer, payee, amount, nonce) = (*payer, *payee, *amount, *nonce);
                if !self.submit_ok(a, payer, payee, amount, nonce, sig) {
                    return false;
                }
                let entry = Entry {
                    id: self.next_id,
                    payer,
                    payee,
                    amount,
                    nonce,
                    sig: sig.clone(),
                    submitted_at: self.now,
                    hold: self.hold_of(payer, amount),
                };
                self.next_id += 1;
                self.last_nonce.set(payer, nonce);
                self.queue.insert(0, entry);
                true
            }
            Event::Cancel { id, sig } => {
                let Some(e) = self.queue.iter().find(|e| e.id == *id) else { return false };
                if !a.verify(e.payer, &cancel_msg(&self.cfg, *id), sig) {
                    return false;
                }
                self.queue.retain(|e| e.id != *id);
                self.advice.remove(id);
                self.cancelled.push_front(*id);
                true
            }
            Event::Settle { id } => {
                let Some(e) = self.queue.iter().find(|e| e.id == *id).cloned() else { return false };
                if !self.settle_ok(&e) {
                    return false;
                }
                let pb = self.bal.get(e.payer);
                self.bal.set(e.payer, pb - e.amount);
                let qb = self.bal.get(e.payee);
                self.bal.set(e.payee, qb + e.amount);
                self.queue.retain(|x| x.id != *id);
                self.advice.remove(id);
                self.recent.insert(0, (e.payer, e.amount, self.now));
                self.settled.push_front((e, self.now));
                true
            }
            Event::Freeze { key, approvals } => {
                let k = *key;
                let msg = freeze_msg(&self.cfg, k, self.captures.get(k));
                let v: Vec<N> = verified_by(a, &msg, approvals)
                    .into_iter()
                    .filter(|x| self.cfg.approvers.contains(x))
                    .collect();
                if !self.accounts.contains(&k) {
                    false
                } else if two_approve(&self.cfg.approvers, &v) {
                    self.frozen.insert(0, k);
                    self.captures.set(k, self.captures.get(k) + 1);
                    true
                } else if !v.is_empty() && !self.temp_used.contains(&k) {
                    self.temp_frozen.insert(0, (k, self.now.saturating_add(self.cfg.freeze_len)));
                    self.temp_used.insert(0, k);
                    self.captures.set(k, self.captures.get(k) + 1);
                    true
                } else {
                    false
                }
            }
            Event::Release { key, approvals } => {
                let k = *key;
                let msg = rel_msg(&self.cfg, k, self.captures.get(k));
                if !two_approve(&self.cfg.approvers, &verified_by(a, &msg, approvals)) {
                    return false;
                }
                self.frozen.retain(|x| *x != k);
                self.temp_frozen.retain(|x| x.0 != k);
                self.temp_used.retain(|x| *x != k);
                self.captures.set(k, self.captures.get(k) + 1);
                true
            }
            Event::Advise { id, extra, sig } => {
                let (i, d) = (*id, *extra);
                let c = &self.cfg;
                if !(self.queue.iter().any(|e| e.id == i) && 0 < d && d <= c.max_advice
                    && !self.advice.contains_key(&i)
                    && a.verify(c.advisor_key, &advise_msg(c, i, d), sig))
                {
                    return false;
                }
                self.advice.insert(i, self.now.saturating_add(d));
                true
            }
            Event::Open { id, sig, approver, approval, .. } => {
                let (k, c) = (*id, &self.cfg);
                let msg = open_msg(c, k);
                let ok = !self.accounts.contains(&k)
                    && !c.approvers.contains(&k) && k != c.clock_key && (c.max_advice == 0 || k != c.advisor_key)
                    && (self.accounts.len() as N) < c.max_accounts
                    && a.verify(k, &msg, sig)
                    && c.approvers.contains(approver) && a.verify(*approver, &msg, approval);
                if !ok {
                    return false;
                }
                self.accounts = [self.accounts.clone(), vec![k]].concat();
                self.bal.set(k, 0);
                true
            }
            Event::Tick { time, sig } => {
                let t = *time;
                if !(self.now < t && a.verify(self.cfg.clock_key, &tick_msg(&self.cfg, t), sig)) {
                    return false;
                }
                self.now = t;
                let w = self.cfg.window_len;
                self.recent.retain(|r| lt_sum(t, r.2, w));
                self.temp_frozen.retain(|x| t < x.1);
                true
            }
        }
    }

    /// Why an event would be rejected (diagnostics only; `apply` is the authority).
    pub fn explain<A: Auth<Sig = S>>(&self, a: &A, ev: &Event<S>) -> &'static str {
        match ev {
            Event::Submit { payer, payee, amount, nonce, sig } => self
                .submit_check(a, *payer, *payee, *amount, *nonce, sig)
                .err()
                .unwrap_or("accepted"),
            Event::Cancel { id, .. } => {
                if self.queue.iter().any(|e| e.id == *id) {
                    "cancel must be signed by the transfer's payer"
                } else {
                    "no queued transfer with that id"
                }
            }
            Event::Settle { id } => match self.queue.iter().find(|e| e.id == *id) {
                None => "no queued transfer with that id",
                Some(e) => self.settle_check(e).err().unwrap_or("accepted"),
            },
            Event::Freeze { key, .. } => {
                if !self.accounts.contains(key) {
                    "unknown account"
                } else {
                    "needs two configured approvers (or one, once, for a temporary freeze) signing the current epoch"
                }
            }
            Event::Release { .. } => "needs two configured approvers signing the current epoch",
            Event::Advise { id, extra, .. } => {
                if !self.queue.iter().any(|e| e.id == *id) {
                    "no such queued transfer"
                } else if *extra == 0 || *extra > self.cfg.max_advice {
                    "advice must be between 1 and the configured maximum"
                } else if self.advice.contains_key(id) {
                    "this transfer was already advised (advice holds each transfer once)"
                } else {
                    "advice must be signed by the advisor key over this transfer"
                }
            }
            Event::Open { .. } => "open refused",
            Event::Tick { time, .. } => {
                if *time <= self.now {
                    "time only moves forward"
                } else {
                    "tick must be signed by the clock key"
                }
            }
        }
    }
}

pub fn verified_by<A: Auth>(a: &A, msg: &[N], approvals: &[(N, A::Sig)]) -> Vec<N> {
    approvals.iter().filter(|x| a.verify(x.0, msg, &x.1)).map(|x| x.0).collect()
}

/* ---------- The demo scheme from the Lean tests (insecure: secret = public) ---------- */

pub struct DemoAuth;
pub type DemoSig = (N, Vec<N>);
impl Auth for DemoAuth {
    type Sig = DemoSig;
    fn verify(&self, pk: N, msg: &[N], sig: &DemoSig) -> bool {
        sig.0 == pk && sig.1 == msg
    }
    /// The Lean demo's classical keys: Mallory, approver 3 and key 444.
    fn pq(&self, sig: &DemoSig) -> bool {
        ![666, 3, 444].contains(&sig.0)
    }
}
