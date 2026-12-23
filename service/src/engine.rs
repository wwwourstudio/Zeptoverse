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
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    /// Most accounts the ledger may hold (genesis ones included); 0 = opening accounts is off.
    #[serde(default)]
    pub max_accounts: N,
    /// Velocity groups: (account, group), sorted by account, each account once. Velocity is
    /// counted per group; every key not listed (accounts opened later included) is group 0.
    /// Empty: one group for everyone, the hold and fingerprint from before groups existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<(N, N)>,
    /// On: an event carrying any signature that isn't post-quantum changes nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pq_only: bool,
    /// `configHash`: computed once at genesis by the deployment's hasher.
    pub fingerprint: N,
}

#[derive(Debug, PartialEq)]
pub enum ConfigError {
    DuplicateAccounts,
    FewerThanTwoApprovers,
    /// `groups` must be sorted by account with each account once (Lean takes the first match,
    /// which for such a list is the only one).
    GroupsNotSortedOrRepeated,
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
        // Everything else that can come last is at least 1 (`max_advice`, `max_accounts`, a
        // deployment's groups), so a 0 at the end is this and nothing else.
        if self.pq_only {
            v.push(0);
        }
        v
    }

    /// Lean's `kindsOK`: with `pq_only` on, one signature that isn't post-quantum, even an extra
    /// approval that wouldn't have counted, refuses the whole event.
    pub fn kinds_ok<A: Auth>(&self, a: &A, ev: &Event<A::Sig>) -> bool {
        !self.pq_only || ev.signatures().iter().all(|s| a.pq(s))
    }

    /// Lean's `groupOf`: the group listed for `k`, else 0. O(log n): `groups` is sorted.
    pub fn group_of(&self, k: N) -> N {
        self.groups.binary_search_by_key(&k, |g| g.0).map_or(0, |i| self.groups[i].1)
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
        if !self.groups.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(ConfigError::GroupsNotSortedOrRepeated);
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

/* ---------- Indexed collections (same contents and order as Lean's lists) ---------- */

/// A 256-bit running sum, so totals that pass u128 stay exact (Lean's sums are unbounded).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Wide {
    hi: u128,
    lo: u128,
}

impl Wide {
    fn add(&mut self, x: N) {
        let (l, c) = self.lo.overflowing_add(x);
        self.lo = l;
        self.hi += c as u128;
    }
    fn sub(&mut self, x: N) {
        let (l, b) = self.lo.overflowing_sub(x);
        self.lo = l;
        self.hi -= b as u128;
    }
    fn is_zero(&self) -> bool {
        self.hi == 0 && self.lo == 0
    }
    /// `self - o`, for `o ≤ self` (a part of a sum taken from the sum).
    fn minus(mut self, o: Wide) -> Wide {
        let (l, b) = self.lo.overflowing_sub(o.lo);
        self.lo = l;
        self.hi = self.hi - o.hi - b as u128;
        self
    }
    /// The sum, or `None` past u128.
    pub fn exact(self) -> Option<N> {
        (self.hi == 0).then_some(self.lo)
    }
    /// The sum, capped at u128::MAX (what a saturating sum gives).
    pub fn sat(self) -> N {
        if self.hi == 0 { self.lo } else { N::MAX }
    }
}

fn wide_add(m: &mut BTreeMap<N, Wide>, k: N, x: N) {
    m.entry(k).or_default().add(x);
}
fn wide_sub(m: &mut BTreeMap<N, Wide>, k: N, x: N) {
    if let Some(w) = m.get_mut(&k) {
        w.sub(x);
        if w.is_zero() {
            m.remove(&k);
        }
    }
}

/// Lean's `queue`: newest first. Ids only grow and entries are added at the front, so the list
/// is always in descending id order; here it's a map by id, with per-payer indexes and sums, so
/// every check is O(log n) instead of a scan of the whole queue.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Queue<S> {
    by_id: BTreeMap<N, Entry<S>>,
    by_payer: BTreeMap<N, BTreeSet<N>>,
    payer_sum: BTreeMap<N, Wide>,
    total: Wide,
    /// Sums per listed group (never group 0: that's `total` minus these, so a state from before
    /// groups existed reads correctly).
    #[serde(default)]
    group_sum: BTreeMap<N, Wide>,
    #[serde(default)]
    grouped: Wide,
}

impl<S> Default for Queue<S> {
    fn default() -> Self {
        Queue { by_id: BTreeMap::new(), by_payer: BTreeMap::new(), payer_sum: BTreeMap::new(), total: Wide::default(),
                group_sum: BTreeMap::new(), grouped: Wide::default() }
    }
}

impl<S> Queue<S> {
    /// Newest first, exactly Lean's order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Entry<S>> {
        self.by_id.values().rev()
    }
    /// Newest first, starting below transfer id `before` (for paging).
    pub fn iter_before(&self, before: N) -> impl DoubleEndedIterator<Item = &Entry<S>> {
        self.by_id.range(..before).map(|(_, e)| e).rev()
    }
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
    pub fn get(&self, id: N) -> Option<&Entry<S>> {
        self.by_id.get(&id)
    }
    pub fn contains(&self, id: N) -> bool {
        self.by_id.contains_key(&id)
    }
    /// One payer's queued transfers, oldest first.
    pub fn of_payer(&self, p: N) -> impl DoubleEndedIterator<Item = &Entry<S>> {
        self.by_payer.get(&p).into_iter().flatten().filter_map(|id| self.by_id.get(id))
    }
    pub fn count_of(&self, p: N) -> usize {
        self.by_payer.get(&p).map_or(0, |s| s.len())
    }
    pub fn sum_of(&self, p: N) -> Wide {
        self.payer_sum.get(&p).copied().unwrap_or_default()
    }
    pub fn total(&self) -> Wide {
        self.total
    }
    /// What group `g`'s keys have queued.
    pub fn group_total(&self, g: N) -> Wide {
        if g == 0 { self.total.minus(self.grouped) } else { self.group_sum.get(&g).copied().unwrap_or_default() }
    }
    pub fn oldest_of(&self, p: N) -> Option<N> {
        self.by_payer.get(&p).and_then(|s| s.first().copied())
    }
    /// Queues `e`, whose payer is in group `g`.
    pub fn insert(&mut self, e: Entry<S>, g: N) {
        if g != 0 {
            wide_add(&mut self.group_sum, g, e.amount);
            self.grouped.add(e.amount);
        }
        self.by_payer.entry(e.payer).or_default().insert(e.id);
        wide_add(&mut self.payer_sum, e.payer, e.amount);
        self.total.add(e.amount);
        self.by_id.insert(e.id, e);
    }
    /// Removes transfer `id`; `group` gives a payer's group.
    pub fn remove(&mut self, id: N, group: impl Fn(N) -> N) -> Option<Entry<S>> {
        let e = self.by_id.remove(&id)?;
        let g = group(e.payer);
        if g != 0 {
            wide_sub(&mut self.group_sum, g, e.amount);
            self.grouped.sub(e.amount);
        }
        if let Some(s) = self.by_payer.get_mut(&e.payer) {
            s.remove(&id);
            if s.is_empty() {
                self.by_payer.remove(&e.payer);
            }
        }
        wide_sub(&mut self.payer_sum, e.payer, e.amount);
        self.total.sub(e.amount);
        Some(e)
    }
}

/// Lean's `recent` (payer, amount, settled at), newest first, with running sums. Entries are
/// added at the current time, which only grows, so the ones a tick prunes are always at the back.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    items: VecDeque<(N, N, N)>,
    by_payer: BTreeMap<N, Wide>,
    total: Wide,
    /// Sums per listed group, as in `Queue`.
    #[serde(default)]
    group_sum: BTreeMap<N, Wide>,
    #[serde(default)]
    grouped: Wide,
}

impl Recent {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &(N, N, N)> {
        self.items.iter()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    fn group_total(&self, g: N) -> Wide {
        if g == 0 { self.total.minus(self.grouped) } else { self.group_sum.get(&g).copied().unwrap_or_default() }
    }
    fn push(&mut self, r: (N, N, N), g: N) {
        if g != 0 {
            wide_add(&mut self.group_sum, g, r.1);
            self.grouped.add(r.1);
        }
        wide_add(&mut self.by_payer, r.0, r.1);
        self.total.add(r.1);
        self.items.push_front(r);
    }
    /// Keeps entries with `t < settledAt + w` (Lean's filter); they form a prefix.
    fn prune(&mut self, t: N, w: N, group: impl Fn(N) -> N) {
        while let Some(&r) = self.items.back() {
            if lt_sum(t, r.2, w) {
                break;
            }
            self.items.pop_back();
            let g = group(r.0);
            if g != 0 {
                wide_sub(&mut self.group_sum, g, r.1);
                self.grouped.sub(r.1);
            }
            wide_sub(&mut self.by_payer, r.0, r.1);
            self.total.sub(r.1);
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
    pub queue: Queue<S>,
    /// Newest first, like Lean's list; a deque so each settle is O(1), not O(history).
    pub settled: VecDeque<(Entry<S>, N)>,
    pub recent: Recent,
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
    /// Lean's `s.accounts`: the genesis accounts in order, then every opened one appended.
    pub accounts: Vec<N>,
    /// `accounts` as a set, for O(log n) membership (always the same members).
    pub account_set: BTreeSet<N>,
    /// Service-only, not part of Lean's state: keep at most this many settled transfers in
    /// memory (the log holds them all; nothing at run time reads old ones). `None` keeps all,
    /// as the conformance tests do.
    pub settled_cap: Option<usize>,
    /// Settled transfers ever, including those dropped from memory.
    pub settled_total: u64,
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
    /// Open account `id`: `sig` by the new key over `open_msg`, co-signed by `approver`.
    /// `key` is opaque to the step function (Lean has no such field): the service's type-tagged
    /// public key, so the log carries the key that opened the account. Empty in Lean traces.
    Open { id: N, key: Vec<u8>, sig: S, approver: N, approval: S },
}

impl<S> Event<S> {
    /// Lean's `signatures`: every signature the event carries, whoever made it. Settling has none.
    pub fn signatures(&self) -> Vec<&S> {
        match self {
            Event::Submit { sig, .. } | Event::Cancel { sig, .. } | Event::Tick { sig, .. } | Event::Advise { sig, .. } => vec![sig],
            Event::Settle { .. } => vec![],
            Event::Freeze { approvals, .. } | Event::Release { approvals, .. } => approvals.iter().map(|a| &a.1).collect(),
            Event::Open { sig, approval, .. } => vec![sig, approval],
        }
    }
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

/* ---------- Helpers ---------- */

pub fn total(accounts: &[N], bal: &NatMap) -> Option<N> {
    accounts.iter().try_fold(0u128, |a, &k| a.checked_add(bal.get(k)))
}

impl<S: Clone + PartialEq + std::fmt::Debug> State<S> {
    pub fn genesis(cfg: Config, bal: NatMap) -> Option<Self> {
        let supply = total(&cfg.accounts, &bal)?;
        let account_set = cfg.accounts.iter().copied().collect();
        let accounts = cfg.accounts.clone();
        Some(State {
            cfg,
            now: 0,
            bal,
            supply,
            next_id: 0,
            last_nonce: NatMap::default(),
            queue: Queue::default(),
            settled: VecDeque::new(),
            recent: Recent::default(),
            cancelled: VecDeque::new(),
            frozen: vec![],
            temp_frozen: vec![],
            temp_used: vec![],
            captures: NatMap::default(),
            advice: BTreeMap::new(),
            accounts,
            account_set,
            settled_cap: None,
            settled_total: 0,
        })
    }

    /// `adviceHold id`: when an advised transfer may settle (0 if never advised).
    pub fn advice_hold(&self, id: N) -> N {
        *self.advice.get(&id).unwrap_or(&0)
    }

    /// `qsum s.queue p` (exact; `None` if it exceeds u128).
    fn queued_by_exact(&self, p: N) -> Option<N> {
        self.queue.sum_of(p).exact()
    }
    pub fn queued_by(&self, p: N) -> N {
        self.queue.sum_of(p).sat()
    }
    pub fn queued_all(&self) -> N {
        self.queue.total().sat()
    }
    // Every entry in `recent` is inside the window (time only moves on a tick, and a tick prunes),
    // except when the window is 0: then nothing is, as in Lean's filter.
    pub fn recent_out(&self, p: N) -> N {
        if self.cfg.window_len == 0 { 0 } else { self.recent.by_payer.get(&p).copied().unwrap_or_default().sat() }
    }
    pub fn recent_all(&self) -> N {
        if self.cfg.window_len == 0 { 0 } else { self.recent.total.sat() }
    }
    pub fn is_account(&self, k: N) -> bool {
        self.account_set.contains(&k)
    }
    /// Lean's `recentGroup`: what group `g`'s keys moved out within the window.
    pub fn recent_group(&self, g: N) -> N {
        if self.cfg.window_len == 0 { 0 } else { self.recent.group_total(g).sat() }
    }
    /// Lean's `queuedGroup`.
    pub fn queued_group(&self, g: N) -> N {
        self.queue.group_total(g).sat()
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
        self.queue.oldest_of(e.payer).is_none_or(|o| e.id <= o)
    }

    /// The open conditions 1–5, with the first failing one named.
    pub fn open_check<A: Auth<Sig = S>>(&self, a: &A, k: N, sig: &S, ap: N, approval: &S) -> Result<(), &'static str> {
        let c = &self.cfg;
        if self.is_account(k) {
            return Err("account already exists");
        }
        if c.approvers.contains(&k) || k == c.clock_key || (c.max_advice != 0 && k == c.advisor_key) {
            return Err("id belongs to an approver, the clock or the advisor");
        }
        if !((self.accounts.len() as N) < c.max_accounts) {
            return Err(if c.max_accounts == 0 { "this deployment does not open accounts" } else { "the deployment's account limit is reached" });
        }
        let msg = open_msg(c, k);
        if !a.verify(k, &msg, sig) {
            return Err("open must be signed by the new account's own key");
        }
        if !(c.approvers.contains(&ap) && a.verify(ap, &msg, approval)) {
            return Err("open must be co-signed by a configured approver");
        }
        Ok(())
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
        if !self.is_account(payer) || !self.is_account(payee) {
            return Err("unknown account");
        }
        if amount == 0 {
            return Err("amount must be positive");
        }
        if self.is_frozen(payer) {
            return Err("payer is frozen");
        }
        if !((self.queue.count_of(payer) as N) < c.max_queued) {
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
        self.cfg.kinds_ok(a, ev) && self.apply_event(a, ev)
    }

    /// Lean's `applyEvent`: what the event does once its signatures are of an accepted kind.
    fn apply_event<A: Auth<Sig = S>>(&mut self, a: &A, ev: &Event<S>) -> bool {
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
                let g = self.cfg.group_of(payer);
                self.queue.insert(entry, g);
                true
            }
            Event::Cancel { id, sig } => {
                let Some(e) = self.queue.get(*id) else { return false };
                if !a.verify(e.payer, &cancel_msg(&self.cfg, *id), sig) {
                    return false;
                }
                self.queue.remove(*id, |k| self.cfg.group_of(k));
                self.advice.remove(id);
                self.cancelled.push_front(*id);
                true
            }
            Event::Settle { id } => {
                let Some(e) = self.queue.get(*id).cloned() else { return false };
                if !self.settle_ok(&e) {
                    return false;
                }
                let pb = self.bal.get(e.payer);
                self.bal.set(e.payer, pb - e.amount);
                let qb = self.bal.get(e.payee);
                self.bal.set(e.payee, qb + e.amount);
                let cfg = &self.cfg;
                self.queue.remove(*id, |k| cfg.group_of(k));
                self.advice.remove(id);
                self.recent.push((e.payer, e.amount, self.now), cfg.group_of(e.payer));
                self.settled.push_front((e, self.now));
                self.settled_total += 1;
                if let Some(cap) = self.settled_cap {
                    self.settled.truncate(cap);
                }
                true
            }
            Event::Freeze { key, approvals } => {
                let k = *key;
                let msg = freeze_msg(&self.cfg, k, self.captures.get(k));
                let v: Vec<N> = verified_by(a, &msg, approvals)
                    .into_iter()
                    .filter(|x| self.cfg.approvers.contains(x))
                    .collect();
                if !self.is_account(k) {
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
                if !(self.queue.contains(i) && 0 < d && d <= c.max_advice
                    && !self.advice.contains_key(&i)
                    && a.verify(c.advisor_key, &advise_msg(c, i, d), sig))
                {
                    return false;
                }
                self.advice.insert(i, self.now.saturating_add(d));
                true
            }
            Event::Open { id, sig, approver, approval, .. } => {
                let k = *id;
                if self.open_check(a, k, sig, *approver, approval).is_err() {
                    return false;
                }
                self.accounts.push(k);
                self.account_set.insert(k);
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
                let cfg = &self.cfg;
                self.recent.prune(t, w, |k| cfg.group_of(k));
                self.temp_frozen.retain(|x| t < x.1);
                true
            }
        }
    }

    /// Why an event would be rejected (diagnostics only; `apply` is the authority).
    pub fn explain<A: Auth<Sig = S>>(&self, a: &A, ev: &Event<S>) -> &'static str {
        if !self.cfg.kinds_ok(a, ev) {
            return "this deployment takes only post-quantum (ML-DSA) signatures";
        }
        match ev {
            Event::Submit { payer, payee, amount, nonce, sig } => self
                .submit_check(a, *payer, *payee, *amount, *nonce, sig)
                .err()
                .unwrap_or("accepted"),
            Event::Cancel { id, .. } => {
                if self.queue.contains(*id) {
                    "cancel must be signed by the transfer's payer"
                } else {
                    "no queued transfer with that id"
                }
            }
            Event::Settle { id } => match self.queue.get(*id) {
                None => "no queued transfer with that id",
                Some(e) => self.settle_check(e).err().unwrap_or("accepted"),
            },
            Event::Freeze { key, .. } => {
                if !self.is_account(*key) {
                    "unknown account"
                } else {
                    "needs two configured approvers (or one, once, for a temporary freeze) signing the current epoch"
                }
            }
            Event::Release { .. } => "needs two configured approvers signing the current epoch",
            Event::Advise { id, extra, .. } => {
                if !self.queue.contains(*id) {
                    "no such queued transfer"
                } else if *extra == 0 || *extra > self.cfg.max_advice {
                    "advice must be between 1 and the configured maximum"
                } else if self.advice.contains_key(id) {
                    "this transfer was already advised (advice holds each transfer once)"
                } else {
                    "advice must be signed by the advisor key over this transfer"
                }
            }
            Event::Open { id, sig, approver, approval, .. } => {
                self.open_check(a, *id, sig, *approver, approval).err().unwrap_or("accepted")
            }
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
