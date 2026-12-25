//! The indexed engine against the plain-scan reference (tests/naive/engine.rs), on random events
//! with extreme settings the Lean traces don't reach: a zero or one-tick window, balances and
//! sums past u128, huge time jumps. Both must reach the same state after every event.
#[path = "naive/engine.rs"]
mod naive;
use serde_json::{json, Value};
use zeptoverse::engine as fast;

type N = u128;
type Sig = (N, Vec<N>);

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize]
    }
}

fn entry<E: std::fmt::Debug>(e: &E) -> Value {
    Value::String(format!("{e:?}"))
}

macro_rules! export {
    ($s:expr) => {{
        let s = &$s;
        json!({
            "now": s.now.to_string(), "next": s.next_id.to_string(), "bal": format!("{:?}", s.bal.0),
            "nonce": format!("{:?}", s.last_nonce.0), "caps": format!("{:?}", s.captures.0),
            "queue": s.queue.iter().map(entry).collect::<Vec<_>>(),
            "settled": s.settled.iter().map(|x| json!([entry(&x.0), x.1.to_string()])).collect::<Vec<_>>(),
            "recent": s.recent.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>(),
            "cancelled": format!("{:?}", s.cancelled), "frozen": format!("{:?}", s.frozen),
            "temp": format!("{:?}", s.temp_frozen), "used": format!("{:?}", s.temp_used),
            "advice": format!("{:?}", s.advice), "accounts": format!("{:?}", s.accounts),
        })
    }};
}

#[test]
fn indexed_engine_equals_reference() {
    let mut steps = 0u64;
    let mut accepted = 0u64;
    let (mut opened, mut opened_paid) = (0u64, 0u64);
    for seed in 1..=60u64 {
        let mut r = Rng(seed * 0x9E3779B97F4A7C15);
        let window = r.pick(&[0u128, 1, 7, 500, N::MAX]);
        let big = N::MAX / 4;
        let bal: Vec<(N, N)> = (1..=4).map(|k| (k, if seed % 3 == 0 { big } else { r.pick(&[0, 1000, 5_000_000, 3_000_000_000]) })).collect();
        macro_rules! cfg {
            ($m:ident) => {
                $m::Config { salt: seed as N, accounts: vec![1, 2, 3, 4], approvers: vec![10, 11, 12], clock_key: 9, max_queued: 3,
                             window_len: window, freeze_len: r.pick(&[0u128, 5, 300]), advisor_key: 8, max_advice: 50, max_accounts: 0, groups: vec![], pq_only: false, fingerprint: 77 }
            };
        }
        let cap = r.pick(&[0u128, 4, 6, 9]);
        let fl = r.pick(&[0u128, 5, 300]);
        let mut cf = cfg!(fast);
        cf.freeze_len = fl;
        cf.max_accounts = cap;
        let mut cn = cfg!(naive);
        cn.freeze_len = fl;
        cn.max_accounts = cap;
        // Velocity groups (sorted, each account once), some naming ids opened later (20, 21).
        let groups = [vec![], vec![(2, 5), (3, 5)], vec![(1, 1), (3, 2), (20, 2)], vec![(2, 7), (4, 7), (21, 9)], vec![(4, 3)]][(seed % 5) as usize].clone();
        cf.groups = groups.clone();
        cn.groups = groups;
        // Every fourth deployment takes only post-quantum signatures; account 3 has a classical key
        // (`DemoAuth::pq`), so what it signs, however validly, must be refused.
        cf.pq_only = seed % 4 == 1;
        cn.pq_only = cf.pq_only;
        let mut a: fast::State<Sig> = fast::State::genesis(cf.clone(), fast::NatMap(bal.iter().copied().collect())).unwrap();
        let mut b: naive::State<Sig> = naive::State::genesis(cn.clone(), naive::NatMap(bal.iter().copied().collect())).unwrap();
        for _ in 0..4000 {
            let k = r.next();
            let acct = || 0;
            let _ = acct;
            let p = r.pick(&[1u128, 2, 3, 4, 5, 20, 21, 22]);
            let q = r.pick(&[1u128, 2, 3, 4, 20, 21]);
            let amt = r.pick(&[1u128, 999, 1_000_000, 64_000_000, big / 2, big, N::MAX]);
            let id = if a.next_id == 0 { 0 } else { (r.next() as N) % (a.next_id + 1) };
            let good = !r.next().is_multiple_of(5);
            let (ef, en): (fast::Event<Sig>, naive::Event<Sig>) = match k % 11 {
                9 | 10 => {
                    // fresh ids, reused ones, an approver's, the clock's, the advisor's
                    let id = r.pick(&[20u128, 21, 22, 23, 24, 25, 26, 1, 4, 10, 9, 8]);
                    let msg = fast::open_msg(&cf, id);
                    let own = (if good { id } else { r.pick(&[10u128, 1, 9]) }, msg.clone());
                    let ap = r.pick(&[10u128, 11, 12, 1, 20]);
                    let forged = r.next().is_multiple_of(6);
                    let approval = (if forged { 9 } else { ap }, if r.next().is_multiple_of(9) { fast::open_msg(&cf, id + 1) } else { msg });
                    (fast::Event::Open { id, key: vec![], sig: own.clone(), approver: ap, approval: approval.clone() },
                     naive::Event::Open { id, key: vec![], sig: own, approver: ap, approval })
                }
                0..=2 => {
                    let n = a.last_nonce.get(p) + r.pick(&[0u128, 1, 1, 2]);
                    let sig = (if good { p } else { 9 }, fast::pay_msg(&cf, p, q, amt, n));
                    (fast::Event::Submit { payer: p, payee: q, amount: amt, nonce: n, sig: sig.clone() },
                     naive::Event::Submit { payer: p, payee: q, amount: amt, nonce: n, sig })
                }
                3 | 4 => (fast::Event::Settle { id }, naive::Event::Settle { id }),
                5 => {
                    let payer = a.queue.get(id).map_or(p, |e| e.payer);
                    let sig = (if good { payer } else { 9 }, fast::cancel_msg(&cf, id));
                    (fast::Event::Cancel { id, sig: sig.clone() }, naive::Event::Cancel { id, sig })
                }
                6 => {
                    let t = if r.next().is_multiple_of(50) { N::MAX - (r.next() as N) } else { a.now + (r.next() % 40) as N };
                    let sig = (if good { 9 } else { 1 }, fast::tick_msg(&cf, t));
                    (fast::Event::Tick { time: t, sig: sig.clone() }, naive::Event::Tick { time: t, sig })
                }
                7 => {
                    let d = (r.next() % 60) as N;
                    let sig = (if good { 8 } else { 1 }, fast::advise_msg(&cf, id, d));
                    (fast::Event::Advise { id, extra: d, sig: sig.clone() }, naive::Event::Advise { id, extra: d, sig })
                }
                _ => {
                    let ep = a.captures.get(p);
                    let who: Vec<N> = r.pick(&[&[10u128][..], &[10, 11], &[11, 12], &[1, 2]]).to_vec();
                    let rel = r.next().is_multiple_of(2);
                    let msg = if rel { fast::rel_msg(&cf, p, ep) } else { fast::freeze_msg(&cf, p, ep) };
                    let ap: Vec<(N, Sig)> = who.iter().map(|&w| (w, (w, msg.clone()))).collect();
                    if rel { (fast::Event::Release { key: p, approvals: ap.clone() }, naive::Event::Release { key: p, approvals: ap }) }
                    else { (fast::Event::Freeze { key: p, approvals: ap.clone() }, naive::Event::Freeze { key: p, approvals: ap }) }
                }
            };
            let x = a.apply(&fast::DemoAuth, &ef);
            let y = b.apply(&naive::DemoAuth, &en);
            assert_eq!(x, y, "seed {seed} step {steps}: accepted differs on {ef:?}");
            assert_eq!(export!(a), export!(b), "seed {seed} step {steps}: state differs after {ef:?}");
            assert_eq!((a.queued_all(), a.recent_all()), (b.queued_all(), b.recent_all()));
            for g in [0, 1, 2, 3, 5, 7, 9] {
                assert_eq!((a.queued_group(g), a.recent_group(g)), (b.queued_group(g), b.recent_group(g)), "group {g}");
            }
            steps += 1;
            accepted += x as u64;
            if x {
                match &ef {
                    fast::Event::Open { .. } => opened += 1,
                    fast::Event::Settle { .. } if a.settled.front().is_some_and(|e| e.0.payer >= 20 || e.0.payee >= 20) => opened_paid += 1,
                    _ => {}
                }
            }
        }
    }
    assert!(opened > 20 && opened_paid > 20, "opens exercised: {opened} opened, {opened_paid} settles touching opened accounts");
    println!("{steps} steps, {accepted} accepted ({opened} opens, {opened_paid} settles with opened accounts): indexed engine == reference");
}

/// Money cycling inside one window pushes the recent total past u128: the running sum must stay
/// exact (saturate, not wrap) so holds match the reference.
#[test]
fn recent_total_past_u128() {
    let big = N::MAX / 4;
    let c = fast::Config { salt: 1, accounts: vec![1, 2], approvers: vec![10, 11], clock_key: 9, max_queued: 3,
                           window_len: N::MAX, freeze_len: 5, advisor_key: 0, max_advice: 0, max_accounts: 0, groups: vec![], pq_only: false, fingerprint: 5 };
    let n = naive::Config { salt: 1, accounts: vec![1, 2], approvers: vec![10, 11], clock_key: 9, max_queued: 3,
                            window_len: N::MAX, freeze_len: 5, advisor_key: 0, max_advice: 0, max_accounts: 0, groups: vec![], pq_only: false, fingerprint: 5 };
    let bal = [(1u128, big), (2, big)];
    let mut a: fast::State<Sig> = fast::State::genesis(c.clone(), fast::NatMap(bal.into_iter().collect())).unwrap();
    let mut b: naive::State<Sig> = naive::State::genesis(n, naive::NatMap(bal.into_iter().collect())).unwrap();
    let mut t = 0;
    for round in 0..12u128 {
        let (p, q) = if round % 2 == 0 { (1, 2) } else { (2, 1) };
        let nonce = round + 1;
        let sig = (p, fast::pay_msg(&c, p, q, big, nonce));
        assert!(a.apply(&fast::DemoAuth, &fast::Event::Submit { payer: p, payee: q, amount: big, nonce, sig: sig.clone() }));
        assert!(b.apply(&naive::DemoAuth, &naive::Event::Submit { payer: p, payee: q, amount: big, nonce, sig }));
        t += 200;
        let ts = (9, fast::tick_msg(&c, t));
        assert!(a.apply(&fast::DemoAuth, &fast::Event::Tick { time: t, sig: ts.clone() }));
        assert!(b.apply(&naive::DemoAuth, &naive::Event::Tick { time: t, sig: ts }));
        assert!(a.apply(&fast::DemoAuth, &fast::Event::Settle { id: round }));
        assert!(b.apply(&naive::DemoAuth, &naive::Event::Settle { id: round }));
        assert_eq!(a.recent_all(), b.recent_all(), "round {round}");
        assert_eq!(a.hold_of(1, 1), b.hold_of(1, 1), "round {round}");
    }
    assert_eq!(a.recent_all(), N::MAX, "12 × u128::MAX/4 saturates");
}
