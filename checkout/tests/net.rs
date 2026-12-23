//! Over the network, post-quantum HTTPS only: a standby copies the release service's log,
//! re-checking every step and signature, refuses a forged one, and promotes into a working
//! service; alerts for held orders reach a post-quantum receiver and never a classical-only one.
#![cfg(feature = "net")]
#[path = "nethelp.rs"]
mod nethelp;
use checkout::escrow::ModelEscrow;
use checkout::store::standby;
use checkout::*;
use nethelp::*;
use std::sync::Arc;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const OPERATOR: Addr = Addr::test(1);
const FEES: Addr = Addr::test(2);
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const DAY: u64 = 86_400;
const START: u64 = 1_000_000;
const TOKEN: &str = "0123456789abcdef0123456789abcdef-test-token";

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *key(seed).verifying_key(), rp_id: "pay.example".into(), origins: vec!["https://pay.example".into()] }
}
fn sign(seed: u8, msg: &[u128]) -> Assertion {
    sign_for_test(&key(seed), "pay.example", "https://pay.example", 5, msg)
}
fn cfg() -> Config {
    Config::default_for(OPERATOR, FEES, Addr::test(3), 100, [7; 32])
}
fn tmp(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("checkout-net-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("orders.log").to_string_lossy().into_owned()
}

/// A buyer and a shop; a first order (held) and its cancel by the buyer.
fn setup(svc: &mut Service, esc: &mut ModelEscrow) {
    svc.add_buyer(BUYER, passkey(1), None).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    esc.mint(BUYER, 1_000_000);
    let terms = svc.quote(BUYER, SHOP, 40_000, START).unwrap();
    let paid = esc.pay(BUYER, &terms, 40_000).unwrap();
    let id = svc.open(esc, paid, START).unwrap();
    let m = svc.order(id).unwrap().cancel_message();
    svc.cancel(esc, id, Canceller::Buyer, &sign(1, &m), START + 60).unwrap();
}

fn catch_up(sb: &mut zeptoverse::logship::Standby<checkout::store::Replay>, lines: usize) {
    for _ in 0..50 {
        if sb.lines() as usize >= lines {
            return;
        }
        sb.step(1).unwrap();
    }
    panic!("standby stuck at {} of {lines} lines", sb.lines());
}

fn lines(path: &str) -> usize {
    std::fs::read_to_string(path).unwrap().lines().count()
}

#[test]
fn a_standby_copies_verifies_and_promotes() {
    let pki = Pki::new("standby");
    let leader = tmp("leader");
    let mut esc = ModelEscrow::new();
    let mut svc = Service::create(&leader, cfg()).unwrap();
    setup(&mut svc, &mut esc);
    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");

    let copy = tmp("standby");
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    catch_up(&mut sb, lines(&leader));
    assert_eq!(sb.verifier().service().unwrap().orders(), svc.orders());
    assert_eq!(sb.verifier().head(), svc.log_head().unwrap());

    // The leader goes on: a second order (held: the cancelled one didn't make the shop familiar).
    let terms = svc.quote(BUYER, SHOP, 3_000, START + DAY).unwrap();
    let paid = esc.pay(BUYER, &terms, 3_000).unwrap();
    let b = svc.open(&mut esc, paid, START + DAY).unwrap();
    catch_up(&mut sb, lines(&leader));
    assert_eq!(sb.verifier().service().unwrap().orders(), svc.orders());

    // A restarted standby re-checks its copy and carries on.
    drop(sb);
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    assert_eq!(sb.lines() as usize, lines(&leader));
    assert_eq!(sb.step(1).unwrap(), 0);

    // Promote: the copy becomes the working service, with every order, and goes on working.
    let (orders, receipts) = (svc.orders().to_vec(), svc.receipts().to_vec());
    drop(svc); // the old leader is fenced (stopped) first
    let mut p = Service::reopen(&sb.promote(), &mut esc).unwrap();
    assert_eq!(p.orders(), &orders[..]);
    assert_eq!(p.receipts(), &receipts[..]);
    assert!(matches!(p.order(b).unwrap().status, Status::Held { .. }));
    let terms = p.quote(BUYER, SHOP, 2_000, START + 2 * DAY).unwrap();
    let paid = esc.pay(BUYER, &terms, 2_000).unwrap();
    p.open(&mut esc, paid, START + 2 * DAY).unwrap();
    assert!(p.storage_error().is_none());
}

#[test]
fn a_standby_refuses_a_forged_step_and_a_wrong_token() {
    let pki = Pki::new("forged");
    let leader = tmp("forged");
    let mut esc = ModelEscrow::new();
    let mut svc = Service::create(&leader, cfg()).unwrap();
    setup(&mut svc, &mut esc);
    drop(svc);
    // Rewrite the buyer's cancel with another key's signature over the same message, and redo the
    // hash chain so only the signature is wrong.
    let text = std::fs::read_to_string(&leader).unwrap();
    let mut bodies: Vec<String> = text.lines().map(|l| l.split_once(' ').unwrap().1.to_string()).collect();
    let i = bodies.iter().position(|b| b.contains("\"ev\":\"Cancel\"")).expect("a cancel step");
    let mut v: serde_json::Value = serde_json::from_str(&bodies[i]).unwrap();
    let real = Service::reopen(&leader, &mut esc).unwrap();
    let m = real.order(0).unwrap().cancel_message();
    drop(real);
    v["sig"] = serde_json::json!(hex::encode(sign(9, &m).encode()));
    bodies[i] = v.to_string();
    std::fs::write(&leader, checkout::store::chained(&bodies)).unwrap();

    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");
    let copy = tmp("forged-copy");
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    let e = sb.step(1).expect_err("a forged step must stop the standby");
    assert!(e.contains("doesn't verify") && e.contains("refused"), "{e}");
    assert_eq!(sb.lines() as usize, i, "every line before the forged one is kept, the forged one never written");
    assert!(sb.step(1).is_err(), "it stays stopped");

    let mut wrong = standby(&tmp("wrong"), &url, "x".repeat(40), true, Some(&pki.cert())).unwrap();
    assert!(wrong.step(1).unwrap_err().contains("401"));
}

#[test]
fn held_orders_raise_urgent_alerts_post_quantum_only() {
    let pki = Pki::new("alerts");
    let (pq_port, pq_got) = receiver(&pki, true);
    let (old_port, old_got) = receiver(&pki, false);
    let alerts = zeptoverse::alerts::Alerts::start("checkout", &zeptoverse::alerts::AlertConfig {
        urls: vec![format!("https://localhost:{pq_port}/hook"), format!("https://localhost:{old_port}/hook")],
        ntfy: Some(format!("https://localhost:{pq_port}/buyer-topic")),
        ca: Some(pki.cert()),
        pq_only: true,
        ..Default::default()
    }).unwrap();
    let mut esc = ModelEscrow::new();
    let mut svc = Service::new(cfg());
    svc.set_alerts(Arc::new(alerts));
    svc.add_buyer(BUYER, passkey(1), None).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    esc.mint(BUYER, 1_000_000);
    // A first order from a new shop: held (alert). The buyer confirms it arrived.
    let terms = svc.quote(BUYER, SHOP, 40_000, START).unwrap();
    let paid = esc.pay(BUYER, &terms, 40_000).unwrap();
    let a = svc.open(&mut esc, paid, START).unwrap();
    let m = svc.order(a).unwrap().release_message();
    svc.release_early(&mut esc, a, &sign(1, &m), START + 60).unwrap();
    // The shop is familiar now, so the next order is paid at once: no alert.
    let terms = svc.quote(BUYER, SHOP, 3_000, START + DAY).unwrap();
    let paid = esc.pay(BUYER, &terms, 3_000).unwrap();
    let b = svc.open(&mut esc, paid, START + DAY).unwrap();
    assert_eq!(svc.order(b).unwrap().status, Status::Released);

    assert!(eventually(|| pq_got.lock().unwrap().len() >= 2), "got {:?}", pq_got.lock().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(300));
    let got = pq_got.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "one hold, to the webhook and to ntfy; nothing for the instant order: {got:?}");
    let hook: serde_json::Value = serde_json::from_str(&got.iter().find(|g| g.0 == "/hook").unwrap().3).unwrap();
    assert_eq!((hook["type"].as_str(), hook["detail"]["amount"].as_u64()), (Some("hold"), Some(40_000)));
    let ntfy = got.iter().find(|g| g.0 == "/buyer-topic").unwrap();
    assert_eq!(ntfy.2, "urgent");
    assert!(ntfy.1.contains("DON'T TRUST") && ntfy.3.contains("cancel"), "{ntfy:?}");
    assert!(got.iter().all(|g| !g.3.to_lowercase().contains("score")));
    assert!(old_got.lock().unwrap().is_empty(), "nothing may reach a classical-only receiver under pq_only");
}

/// Not a test on its own: the standby process killed by `a_standby_killed_mid_copy_recovers`.
#[test]
#[ignore]
fn standby_child() {
    let (Ok(copy), Ok(url), Ok(ca)) = (std::env::var("CO_COPY"), std::env::var("CO_URL"), std::env::var("CO_CA")) else { return };
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&ca)).unwrap();
    loop {
        sb.step(1).unwrap();
        println!("COPIED {}", sb.lines());
    }
}

#[test]
fn a_standby_killed_mid_copy_recovers() {
    let pki = Pki::new("kill");
    let leader = tmp("big");
    let mut esc = ModelEscrow::new();
    let mut svc = Service::create(&leader, cfg()).unwrap();
    setup(&mut svc, &mut esc);
    for i in 0..20_000u64 {
        svc.quote(BUYER, SHOP, 100 + i, START + 120 + i).unwrap();
    }
    let total = lines(&leader) as u64;
    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");
    let copy = tmp("killed");
    for round in 0..3u64 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "standby_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env("CO_COPY", &copy).env("CO_URL", &url).env("CO_CA", pki.cert())
            .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
            .spawn().unwrap();
        // Kill it as soon as it has copied part of the log, never all of it.
        let out = std::io::BufReader::new(child.stdout.take().unwrap());
        for l in std::io::BufRead::lines(out).map_while(Result::ok) {
            if l.strip_prefix("COPIED ").and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n > 0) {
                break;
            }
        }
        child.kill().unwrap(); // SIGKILL, mid-copy
        child.wait().unwrap();
        // A crash in the middle of a write leaves half a line: a later start must drop it.
        if round == 1 {
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).open(&copy).unwrap().write_all(b"{\"seq\":99,\"half a line").unwrap();
        }
        let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
        assert!(sb.lines() <= total);
        eprintln!("round {round}: copy had {} of {total} lines when killed", sb.lines());
        assert!(round == 2 || (sb.lines() > 0 && sb.lines() < total), "round {round}: the kill must land mid-copy");
        if round == 2 {
            for _ in 0..20 {
                if sb.lines() == total {
                    break;
                }
                sb.step(1).unwrap();
            }
            assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&leader).unwrap(), "the copy is the leader's log, byte for byte");
        }
    }
    let p = Service::reopen(&copy, &mut esc).unwrap();
    assert_eq!(p.orders(), svc.orders());
}
