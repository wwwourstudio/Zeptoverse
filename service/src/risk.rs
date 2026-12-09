//! The risk advisor's model: a tiny neural net (8 → 16 → 8 → 1) that scores one queued transfer.
//!
//! It only ADVISES. Zeptoverse lets it hold a queued transfer for at most `maxAdvice` ticks, once
//! per transfer (guarantees 11–14 in Zeptoverse.lean). It can never move, freeze or block money,
//! so a wrong score costs at most a short delay, and a stolen advisor key can do no more.
//!
//! Weights come from `advisor/train.py` (synthetic data; see that file). Features here must match
//! the Python exactly; `tests/risk.rs` replays its vectors. CPU only, about a microsecond a call.

use crate::engine::{State, N};
use std::collections::BTreeMap;

#[allow(clippy::all)]
mod weights {
    include!("risk_weights.rs");
}
pub use weights::THRESHOLD;

pub const NF: usize = 10;
pub const FEATURES: [&str; NF] = ["unfamiliar_payee", "lookalike", "amount_vs_usual", "drain", "burst", "dormant",
                                  "thin_history", "payee_unfunded", "fresh_outflow", "payee_jump"];
/// Ticks counted as a burst.
pub const BURST_WINDOW: N = 20;
const DORMANT_SCALE: f64 = 2000.0;
/// A payee is familiar after this many payments, the first at least `TRUST_AGE` ticks ago: one
/// warm-up payment to a thief's address earns it almost nothing.
const TRUST_PAYMENTS: f64 = 3.0;
const TRUST_AGE: f64 = 500.0;
/// Ticks looked back for money leaving to unfamiliar payees (catches slow drips).
const FLOW_WINDOW: f64 = 500.0;

/// What the model sees about one transfer.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// The payer's settled outgoing transfers, newest first: (payee address, amount, settled at).
    pub history: Vec<(String, N, N)>,
    pub now: N,
    pub balance: N,
    pub amount: N,
    pub payee: String,
    /// The payer's other transfers inside the burst window (queued or settled).
    pub recent: N,
    pub payee_balance: N,
}

fn norm(a: &str) -> String {
    let a = a.trim().to_ascii_lowercase();
    a.strip_prefix("0x").map(str::to_string).unwrap_or(a)
}

/// Characters shared at the start (≤ 8) plus at the end (≤ 8), out of 16: how much a new
/// address looks like one the payer already uses (address poisoning copies both ends).
pub fn affix(a: &str, b: &str) -> f64 {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let p = a.iter().zip(b).take(8).take_while(|(x, y)| x == y).count();
    let s = a.iter().rev().zip(b.iter().rev()).take(8).take_while(|(x, y)| x == y).count();
    (p + s) as f64 / 16.0
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

pub fn features(c: &Context) -> [f64; NF] {
    let now = c.now as f64;
    let payee = norm(&c.payee);
    // address -> (payments, first paid at)
    let mut seen: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    let mut most: BTreeMap<String, f64> = BTreeMap::new();
    for h in &c.history {
        let a = norm(&h.0);
        let e = seen.entry(a.clone()).or_insert((0.0, h.2 as f64));
        e.0 += 1.0;
        e.1 = e.1.min(h.2 as f64);
        let m = most.entry(a).or_insert(0.0);
        *m = m.max(h.1 as f64);
    }
    let familiar = |a: &str| match seen.get(a) {
        None => 0.0,
        Some(&(n, first)) => (n / TRUST_PAYMENTS).min(1.0) * ((now - first).max(0.0) / TRUST_AGE).min(1.0),
    };
    let fam = familiar(&payee);
    let look = if fam < 0.5 {
        seen.keys().filter(|k| **k != payee).map(|k| affix(&payee, k)).fold(0.0, f64::max)
    } else {
        0.0
    };
    let amt = c.amount as f64;
    let (ratio, dormant) = if c.history.is_empty() {
        (0.0, 0.0)
    } else {
        let med = median(c.history.iter().map(|h| h.1 as f64).collect());
        let ratio = ((amt + 1.0) / (med + 1.0)).log10().clamp(-3.0, 3.0) / 3.0;
        let last = c.history.iter().map(|h| h.2).max().unwrap_or(0) as f64;
        let gap = (now - last).max(0.0);
        (ratio, (gap.ln_1p() / DORMANT_SCALE.ln_1p()).min(1.0))
    };
    let drain = (amt / (c.balance as f64).max(1.0)).min(1.0);
    let burst = (c.recent as f64 / 5.0).min(1.0);
    let thin = 1.0 / (1.0 + c.history.len() as f64);
    let unfunded = if c.payee_balance == 0 { 1.0 } else { 0.0 };
    let inside = |h: &&(String, N, N)| (h.2 as f64) > now - FLOW_WINDOW;
    let out_all: f64 = c.history.iter().filter(inside).map(|h| h.1 as f64).sum();
    let mut out_new: f64 = c.history.iter().filter(inside).filter(|h| familiar(&norm(&h.0)) < 0.5).map(|h| h.1 as f64).sum();
    if fam < 0.5 {
        out_new += amt;
    }
    let fresh = (out_new / ((c.balance as f64) + out_all).max(1.0)).min(1.0);
    // How far past the most this payer ever sent this payee (a patient thief warms an address up
    // with small payments, then drains); 0 for a payee never paid, which the first feature covers.
    let jump = most.get(&payee).map_or(0.0, |&m| ((amt + 1.0) / (m + 1.0)).log10().clamp(0.0, 3.0) / 3.0);
    [1.0 - fam, look, ratio, drain, burst, dormant, thin, unfunded, fresh, jump]
}

fn layer<const I: usize, const O: usize>(x: &[f64; I], w: &[[f64; O]; I], b: &[f64; O], relu: bool) -> [f64; O] {
    let mut y = *b;
    for (xi, row) in x.iter().zip(w) {
        for (yj, wij) in y.iter_mut().zip(row) {
            *yj += xi * wij;
        }
    }
    if relu {
        for v in &mut y {
            *v = v.max(0.0);
        }
    }
    y
}

/// The model's probability that this transfer is an attack (0..1).
pub fn score(f: &[f64; NF]) -> f64 {
    use weights::*;
    let h0 = layer(f, &W0, &B0, true);
    let h1 = layer(&h0, &W1, &B1, true);
    let z = layer(&h1, &W2, &B2, false)[0];
    1.0 / (1.0 + (-z).exp())
}

/// Advise when the net says so, or when the payee copies both ends of a known address (6+ of
/// 16 end characters): a random new address does that about once in 16^6 contacts, so this
/// rule costs almost no false alarms and doesn't depend on the net.
pub fn should_advise(f: &[f64; NF], threshold: f64) -> bool {
    score(f) >= threshold || f[1] >= 0.375
}

/// Whether the payer has ever paid this payee's address.
pub fn paid_before(c: &Context) -> bool {
    let p = norm(&c.payee);
    c.history.iter().any(|h| norm(&h.0) == p)
}

/// Plain words for the owner's alert: which signals were up.
pub fn reasons(c: &Context, f: &[f64; NF]) -> Vec<&'static str> {
    let mut r = vec![];
    if f[1] >= 0.375 {
        r.push("the payee's address looks like one you've paid before, but isn't the same (address poisoning?)");
    } else if !paid_before(c) && f[6] < 0.5 {
        r.push("you've never paid this address before");
    } else if f[0] >= 0.5 && f[6] < 0.5 {
        r.push("you've only just started paying this address");
    }
    if f[3] >= 0.8 {
        r.push("it would empty most of the balance");
    }
    if f[2] >= 0.5 {
        r.push("it's much larger than usual");
    }
    if f[4] >= 0.4 {
        r.push("several transfers in a short burst");
    }
    if f[5] >= 0.9 {
        r.push("the account had been quiet for a long time");
    }
    if f[7] == 1.0 {
        r.push("the payee account has never held any money");
    }
    if f[9] >= 0.5 {
        r.push("it's far more than you've ever sent this payee");
    }
    if f[8] >= 0.4 && f[3] < 0.8 {
        r.push("a large share of the money has recently gone to new payees");
    }
    r
}

/// How many of a payer's newest settled transfers the advisor keeps and looks at.
pub const MAX_HISTORY: usize = 256;

/// A payer's newest settled outgoing transfers, newest first: (payee id, amount, settled at).
pub type Past = std::collections::VecDeque<(N, N, N)>;

/// Per-payer history for the advisor, kept beside the engine (the engine's own `settled` list
/// is the whole ledger's; scanning it per transfer would slow with the ledger and miss quiet
/// payers on a busy one).
#[derive(Default)]
pub struct History(pub BTreeMap<N, Past>);

impl History {
    /// Builds the index from a replayed state (newest first).
    pub fn from_state<S>(st: &State<S>) -> Self {
        let mut h = History::default();
        for (e, t) in &st.settled {
            let v = h.0.entry(e.payer).or_default();
            if v.len() < MAX_HISTORY {
                v.push_back((e.payee, e.amount, *t));
            }
        }
        h
    }
    /// Records a settle as it happens.
    pub fn record(&mut self, payer: N, payee: N, amount: N, t: N) {
        let v = self.0.entry(payer).or_default();
        v.push_front((payee, amount, t));
        v.truncate(MAX_HISTORY);
    }
    pub fn of(&self, payer: N) -> Past {
        self.0.get(&payer).cloned().unwrap_or_default()
    }
}

/// Builds the context for queued transfer `id` from the engine's state and the payer's past.
/// `addr` maps account ids to the address people see (public key, wallet address).
pub fn context<S>(st: &State<S>, addr: &BTreeMap<N, String>, id: N, past: &Past) -> Option<Context> {
    let e = st.queue.get(id)?;
    let a = |k: N| addr.get(&k).cloned().unwrap_or_else(|| k.to_string());
    let history: Vec<(String, N, N)> = past.iter().map(|&(p, amt, t)| (a(p), amt, t)).collect();
    let in_window = |t: N| t.saturating_add(BURST_WINDOW) > st.now;
    let recent = st.queue.of_payer(e.payer).filter(|x| x.id != id && in_window(x.submitted_at)).count()
        + history.iter().filter(|h| in_window(h.2)).count();
    Some(Context {
        history,
        now: st.now,
        balance: st.bal.get(e.payer),
        amount: e.amount,
        payee: a(e.payee),
        recent: recent as N,
        payee_balance: st.bal.get(e.payee),
    })
}
