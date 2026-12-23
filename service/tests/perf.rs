//! Timings, not checks: `cargo test --release --test perf -- --ignored --nocapture`.
use std::time::Instant;
use zeptoverse::engine::*;
use zeptoverse::risk;

fn cfg() -> Config {
    Config { salt: 1, accounts: vec![1, 2, 3], approvers: vec![10, 11], clock_key: 99, max_queued: 3,
             window_len: 500, freeze_len: 300, advisor_key: 0, max_advice: 0, max_accounts: 0, groups: vec![], pq_only: false, fingerprint: 0 }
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
    st.queue.insert(e(2_000_000, 1), 0);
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

/// Per-event engine cost as accounts, queued transfers and recent settles grow.
#[test]
#[ignore]
fn engine_scale() {
    for &n in &[1_000u128, 10_000, 100_000] {
        let accounts: Vec<N> = (0..n).collect();
        let cfg = Config { salt: 1, accounts: accounts.clone(), approvers: vec![n + 1, n + 2], clock_key: n + 9, max_queued: 3,
                           window_len: 500, freeze_len: 300, advisor_key: 0, max_advice: 0, max_accounts: 0, groups: vec![], pq_only: false, fingerprint: 7 };
        let bal = NatMap(accounts.iter().map(|&k| (k, 1_000_000_000_000)).collect());
        let mut st: State<DemoSig> = State::genesis(cfg.clone(), bal).unwrap();
        let a = DemoAuth;
        let pay = |p: N, q: N, nonce: N| Event::Submit { payer: p, payee: q, amount: 1, nonce, sig: (p, pay_msg(&cfg, p, q, 1, nonce)) };
        // fill: two queued transfers per account, and n settled (recent) ones
        for p in 0..n { assert!(st.apply(&a, &pay(p, (p + 1) % n, 1))); }
        for id in 0..n { assert!(st.apply(&a, &Event::Settle { id })); }
        for p in 0..n { assert!(st.apply(&a, &pay(p, (p + 1) % n, 2))); assert!(st.apply(&a, &pay(p, (p + 1) % n, 3))); }
        let t = Instant::now();
        let k = 200u128;
        for i in 0..k { let p = i % n; assert!(st.apply(&a, &pay(p, (p + 2) % n, 4 + i / n))); }
        let sub = t.elapsed() / k as u32;
        let first = n; // oldest queued ids start at n
        let t = Instant::now();
        for i in 0..k { assert!(st.apply(&a, &Event::Settle { id: first + 2 * i })); }
        let set = t.elapsed() / k as u32;
        println!("accounts {n:>7}, queued {:>7}, recent {:>7}: submit {sub:?}, settle {set:?}", st.queue.len(), st.recent.len());
    }
}

/// ML-DSA-65 beside Ed25519: signing, checking, a log line's size, and replaying a log of 20,000
/// events (10,000 signed transfers, each then settled) from genesis on one core.
#[test]
#[ignore]
fn signature_kinds() {
    use zeptoverse::{crypto::*, journal::Journal, mldsa, wire::event_to_json};
    for pq in [false, true] {
        let key = |i: u8| if pq { SecretKey::MlDsa65(mldsa::SecretKey::from_seed(&[i; 32])) } else { SecretKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[i; 32]).into()) };
        let k = |i: u8| key(i).public().to_json()["key"].clone();
        let d: Deployment = serde_json::from_value(serde_json::json!({
            "salt": "1", "accounts": [{ "id": 111, "key": k(3), "balance": "1000000" }, { "id": 222, "key": k(4), "balance": 0 }],
            "approvers": [{ "id": 1, "key": k(1) }, { "id": 2, "key": k(2) }], "clock": { "id": 9, "key": k(9) },
            "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })).unwrap();
        let (c, auth, sk, pk) = (d.config().unwrap(), d.auth().unwrap(), key(3), key(3).public());
        let n = 10_000u128;
        let msgs: Vec<_> = (1..=n).map(|i| pay_msg(&c, 111, 222, 1, i)).collect();
        let t = Instant::now();
        let sigs: Vec<_> = msgs.iter().map(|m| sk.sign(m)).collect();
        let sign = t.elapsed() / n as u32;
        let t = Instant::now();
        assert!(msgs.iter().zip(&sigs).all(|(m, s)| verify_key(&pk, m, s)));
        let check = t.elapsed() / n as u32;
        let dir = std::env::temp_dir().join(format!("zv-perf-{}-{pq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("z.log").to_str().unwrap().to_string();
        let mut s = d.genesis().unwrap();
        let mut j = Journal::open(&path, &mut s, &auth).unwrap();
        for (i, sig) in sigs.into_iter().enumerate() {
            let pay = Event::Submit { payer: 111, payee: 222, amount: 1, nonce: i as N + 1, sig };
            if i == 0 { println!("a transfer's JSON: {} bytes", event_to_json(&pay).to_string().len()); }
            for ev in [pay, Event::Settle { id: i as N }] {
                assert!(s.apply(&auth, &ev), "{}", s.explain(&auth, &ev));
                j.append(&ev).unwrap();
            }
        }
        drop(j);
        let size = std::fs::metadata(&path).unwrap().len();
        let mut s2 = d.genesis().unwrap();
        let t = Instant::now();
        let j = Journal::open(&path, &mut s2, &auth).unwrap();
        let replay = t.elapsed();
        assert_eq!((j.seq, s2.bal.get(222)), (2 * n as u64, n));
        println!("{}: sign {sign:?}, check {check:?}; log {size} bytes ({} per paid-and-settled transfer); replay of {} events {replay:?}",
                 if pq { "ML-DSA-65" } else { "Ed25519" }, size / n as u64, 2 * n);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
