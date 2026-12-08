//! The advisor's net in Rust must reproduce advisor/train.py: same features, same score.
use serde_json::Value;
use zeptoverse::risk::{affix, features, score, should_advise, Context, THRESHOLD};

fn n(v: &Value) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}

#[test]
fn rust_matches_python() {
    let v: Vec<Value> = serde_json::from_str(include_str!("risk-vectors.json")).unwrap();
    assert!(v.len() >= 30);
    for (i, x) in v.iter().enumerate() {
        let c = &x["ctx"];
        let ctx = Context {
            history: c["history"].as_array().unwrap().iter()
                .map(|h| (h[0].as_str().unwrap().to_string(), n(&h[1]), n(&h[2]))).collect(),
            now: n(&c["now"]), balance: n(&c["balance"]), amount: n(&c["amount"]),
            payee: c["payee"].as_str().unwrap().to_string(), recent: n(&c["recent"]),
            payee_balance: n(&c["payee_balance"]),
        };
        let f = features(&ctx);
        for (j, (a, b)) in f.iter().zip(x["features"].as_array().unwrap()).enumerate() {
            assert!((a - b.as_f64().unwrap()).abs() < 1e-9, "vector {i} feature {j}: {a} vs {b}");
        }
        let s = score(&f);
        assert!((s - x["score"].as_f64().unwrap()).abs() < 1e-9, "vector {i} score {s} vs {}", x["score"]);
    }
}

#[test]
fn obvious_cases() {
    let contact = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678".to_string();
    let hist: Vec<(String, u128, u128)> = (0..50).map(|i| (contact.clone(), 1000, 5000 - i * 10)).collect();
    let normal = Context { history: hist.clone(), now: 5010, balance: 1_000_000, amount: 1100,
                           payee: contact.clone(), recent: 0, payee_balance: 7 };
    assert!(!should_advise(&features(&normal), THRESHOLD), "paying a usual contact a usual amount");
    // same first 6 and last 6 characters, different middle
    let poisoned = Context { payee: "a1b2c3ffffffffffffffffffffffffffff345678".into(), payee_balance: 0, ..normal.clone() };
    assert_eq!(affix("a1b2c3ffffffffffffffffffffffffffff345678", &contact), 12.0 / 16.0);
    assert!(should_advise(&features(&poisoned), THRESHOLD), "look-alike address");
    let drain = Context { payee: "ffff".repeat(10), amount: 990_000, payee_balance: 0, ..normal.clone() };
    assert!(should_advise(&features(&drain), THRESHOLD), "emptying the account to a new address");
}
