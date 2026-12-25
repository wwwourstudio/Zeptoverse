//! Load generator: signed transfers against a running server, over keep-alive HTTP.
//!
//!   cargo run --release --example loadgen -- setup DIR ACCOUNTS [ml-dsa]   # deployment + advisor key
//!   cargo run --release --example loadgen -- run URL DIR THREADS SECS [PRESIGN]
//!
//! Each thread owns a slice of accounts and loops: pay (signed) → settle. Prints events/s and
//! latency percentiles. With PRESIGN, that many transfers are signed before the clock starts, so
//! the client's signing doesn't take the server's processor time (ML-DSA signs about 20× slower than
//! Ed25519). Nothing here is part of the service.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use zeptoverse::crypto::{Deployment, KeyText, PublicKey, SecretKey};
use zeptoverse::engine::{pay_msg, Event, N};
use zeptoverse::wire::event_to_json;

fn seed(i: u64) -> [u8; 32] {
    *blake3::hash(format!("loadgen {i}").as_bytes()).as_bytes()
}
fn key(i: u64, pq: bool) -> SecretKey {
    if pq { SecretKey::MlDsa65(zeptoverse::mldsa::SecretKey::from_seed(&seed(i))) }
    else { SecretKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed(i)).into()) }
}

fn setup(dir: &str, n: u64, pq: bool) {
    std::fs::create_dir_all(dir).unwrap();
    let pk = |i: u64| PublicKey::to_json(&key(i, pq).public())["key"].clone();
    let accounts: Vec<_> = (0..n).map(|i| serde_json::json!({"id": 1000 + i, "key": pk(i), "balance": "1000000000"})).collect();
    let d = serde_json::json!({
        "salt": "7", "accounts": accounts,
        "approvers": [{"id": 1, "key": pk(1_000_001)}, {"id": 2, "key": pk(1_000_002)}],
        "clock": {"id": 9, "key": pk(1_000_009)}, "advisor": {"id": 8, "key": pk(1_000_008)}, "maxAdvice": 50,
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 });
    std::fs::write(format!("{dir}/deployment.json"), d.to_string()).unwrap();
    std::fs::write(format!("{dir}/advisor.key"), format!("{}{}", if pq { "mlDsa65:" } else { "" }, hex::encode(seed(1_000_008)))).unwrap();
}

struct Http {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Http {
    fn new(addr: &str) -> Http {
        let s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        Http { r: BufReader::new(s.try_clone().unwrap()), w: s }
    }
    /// The response, or Null if the server went away (crash tests).
    fn post(&mut self, body: &str) -> serde_json::Value {
        let req = format!("POST /v1/events HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        if self.w.write_all(req.as_bytes()).is_err() { return serde_json::Value::Null; }
        let mut len = 0usize;
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l).unwrap_or(0) == 0 { return serde_json::Value::Null; }
            if l == "\r\n" { break; }
            if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") { len = v.trim().parse().unwrap_or(0); }
        }
        let mut b = vec![0; len];
        if self.r.read_exact(&mut b).is_err() { return serde_json::Value::Null; }
        serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null)
    }
}

fn run(url: &str, dir: &str, threads: u64, secs: u64, presign: u64) {
    let addr = url.trim_start_matches("http://").to_string();
    let d: Deployment = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/deployment.json")).unwrap()).unwrap();
    let cfg = d.config().unwrap();
    let n = d.accounts.len() as u64;
    let pq = matches!(d.accounts[0].key, Some(KeyText::Named(_)));
    let ready = std::sync::Arc::new(std::sync::Barrier::new(threads as usize + 1));
    let hs: Vec<_> = (0..threads).map(|t| {
        let (addr, cfg, ready) = (addr.clone(), cfg.clone(), ready.clone());
        std::thread::spawn(move || {
            let mut h = Http::new(&addr);
            let mine: Vec<u64> = (0..n).filter(|i| i % threads == t).collect();
            let keys: Vec<SecretKey> = mine.iter().map(|&i| key(i, pq)).collect();
            // Transfer number k of this thread: accounts take turns, each with rising nonces.
            let transfer = |k: usize| {
                let (i, nonce) = (k % mine.len(), (k / mine.len() + 1) as N);
                let (payer, payee) = (1000 + mine[i] as N, 1000 + ((mine[i] + 1) % n) as N);
                let sig = keys[i].sign(&pay_msg(&cfg, payer, payee, 1, nonce));
                event_to_json(&Event::Submit { payer, payee, amount: 1, nonce, sig }).to_string()
            };
            let signed: Vec<String> = (0..(presign / threads) as usize).map(transfer).collect();
            ready.wait();
            let stop = Instant::now() + Duration::from_secs(secs);
            let (mut lat, mut events, mut held, mut acked) = (Vec::new(), 0u64, 0u64, 0u64);
            let mut k = 0;
            while Instant::now() < stop {
                if presign > 0 && k >= signed.len() { break; }
                let ev = signed.get(k).cloned().unwrap_or_else(|| transfer(k));
                let t0 = Instant::now();
                let r = h.post(&ev);
                if r.is_null() { break; }
                lat.push(t0.elapsed());
                if r["applied"] == true { events += 1; acked = acked.max(r["seq"].as_u64().unwrap_or(0)); }
                if r["held"] == true { held += 1; }
                if let Some(id) = r["id"].as_str() {
                    let t0 = Instant::now();
                    let r = h.post(&format!("{{\"t\":\"settle\",\"id\":\"{id}\"}}"));
                    if r.is_null() { break; }
                    lat.push(t0.elapsed());
                    if r["applied"] == true { events += 1; acked = acked.max(r["seq"].as_u64().unwrap_or(0)); }
                }
                k += 1;
            }
            (lat, events, held, acked)
        })
    }).collect();
    ready.wait();
    let t0 = Instant::now();
    let (mut lat, mut events, mut held, mut acked) = (Vec::new(), 0, 0, 0);
    for h in hs {
        let (l, e, hd, a) = h.join().unwrap();
        lat.extend(l);
        events += e;
        held += hd;
        acked = acked.max(a);
    }
    if lat.is_empty() { lat.push(Duration::ZERO); }
    let took = t0.elapsed().as_secs_f64();
    println!("max acknowledged seq {acked}");
    lat.sort();
    let p = |q: f64| lat[((lat.len() as f64 - 1.0) * q) as usize];
    println!("{threads} threads, {secs}s: {events} accepted events, {:.0} accepted/s; latency p50 {:?} p99 {:?}; held {held}",
             events as f64 / took, p(0.5), p(0.99));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("setup") => setup(&a[2], a[3].parse().unwrap(), a.get(4).is_some_and(|k| k == "ml-dsa")),
        Some("run") => run(&a[2], &a[3], a[4].parse().unwrap(), a[5].parse().unwrap(), a.get(6).map_or(0, |n| n.parse().unwrap())),
        _ => eprintln!("usage: loadgen setup DIR ACCOUNTS [ml-dsa] | run URL DIR THREADS SECS [PRESIGN]"),
    }
}
