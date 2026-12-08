//! Timings, not checks: `cargo test --release --test perf -- --ignored --nocapture`.
use std::time::Instant;
use zeptoverse::engine::*;
use zeptoverse::risk;

fn cfg() -> Config {
    Config { salt: 1, accounts: vec![1, 2, 3], approvers: vec![10, 11], clock_key: 99, max_queued: 3,
             window_len: 500, freeze_len: 300, advisor_key: 0, max_advice: 0, fingerprint: 0 }
}

#[test]
#[ignore]
fn timings() {
    let mut st: State<DemoSig> = State::genesis(cfg(), NatMap(Default::default())).unwrap();
    let e = |id: N, payer: N| Entry { id, payer, payee: 2, amount: 1000, nonce: id, sig: (0, vec![]), submitted_at: id, hold: 0 };
    // a big history: 1,000,000 settled transfers, newest first
    let t = Instant::now();
    for i in 0..1_000_000u128 { st.settled.push_back((e(i, if i % 1000 == 0 { 1 } else { 3 }), 1_000_000 - i)); }
    println!("building 1M settled by push: {:?}", t.elapsed());
    st.now = 1_000_001;
    st.queue.push(e(2_000_000, 1));
    let addr = Default::default();
    let t = Instant::now();
    let n = 1000;
    let mut s = 0.0;
    let past: std::collections::VecDeque<(N, N, N)> = (0..256u128).map(|i| (2, 1000, 1_000_000 - i * 1000)).collect();
    for _ in 0..n { let c = risk::context(&st, &addr, 2_000_000, &past).unwrap(); s += risk::score(&risk::features(&c)); }
    println!("context+features+score, 256 past transfers: {:?} per call ({s:.1})", t.elapsed() / n);
    let c = risk::context(&st, &addr, 2_000_000, &past).unwrap();
    let f = risk::features(&c);
    let t = Instant::now();
    for _ in 0..100_000 { s += std::hint::black_box(risk::score(std::hint::black_box(&f))); }
    println!("score alone: {:?} per call; history seen {} ({s:.1})", t.elapsed() / 100_000, c.history.len());
    // what one settle costs at this size (engine inserts at the front)
    let t = Instant::now();
    for i in 0..100u128 { st.settled.push_front((e(3_000_000 + i, 3), 0)); }
    println!("settle's history insert at 1M entries: {:?} per settle", t.elapsed() / 100);
}
