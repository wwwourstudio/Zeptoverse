//! Over the network, post-quantum HTTPS only: a standby copies the leader's log, re-checking every
//! line, refuses a forged one, and promotes into a working store; alerts reach a post-quantum
//! receiver and never a classical-only one.
#![cfg(feature = "net")]
mod common;
use common::*;
use payguard::store::{standby, Command, Store};
use payguard::*;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";
const TOKEN: &str = "0123456789abcdef0123456789abcdef-test-token";

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: BankAccount { routing: "021000021".into(), number: n.into() } }
}
fn tmp(name: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("payguard-net-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_string_lossy().into_owned()
}

/// Acme known good, then its bank details change and a payment to it is held.
fn setup(s: &mut Store) {
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222")], now: 0 }).unwrap();
    let m = s.guard().known_good_message(1).unwrap();
    s.apply(&Command::MarkKnownGood { supplier: 1, approver: 0, sig: sign_for_test(&p256(1), RP, ORIGIN, 5, &m).into() }).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "99998888")], now: 5 }).unwrap();
    s.apply(&Command::Submit { supplier: 1, amount: 48_200, now: 10 }).unwrap();
}

fn catch_up(sb: &mut zeptoverse::logship::Standby<payguard::store::Replay>, lines: u64) {
    for _ in 0..50 {
        if sb.lines() >= lines {
            return;
        }
        sb.step(1).unwrap();
    }
    panic!("standby stuck at {} of {lines} lines", sb.lines());
}

#[test]
fn a_standby_copies_verifies_and_promotes() {
    let pki = Pki::new("standby");
    let leader = tmp("leader.log");
    let mut s = Store::create(&leader, vec![passkey(1)], 48).unwrap();
    setup(&mut s);
    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");

    let copy = tmp("standby.log");
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    catch_up(&mut sb, s.seq() + 1);
    // The standby's own replay of what it copied matches the leader.
    assert_eq!(sb.verifier().guard().unwrap().receipts(), s.guard().receipts());

    // The leader goes on (an approval with its passkey); the standby follows.
    let m = s.guard().payment(0).unwrap().approval_message();
    s.apply(&Command::Approve { payment: 0, approver: 0, sig: sign_for_test(&p256(1), RP, ORIGIN, 5, &m).into(), now: 20 }).unwrap();
    catch_up(&mut sb, s.seq() + 1);

    // A restarted standby re-checks its copy and carries on.
    drop(sb);
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    assert_eq!(sb.lines(), s.seq() + 1);
    assert_eq!(sb.step(1).unwrap(), 0);

    // Promote: the copy becomes a working store, identical to the leader's.
    let want = s.guard().receipts().to_vec();
    drop(s); // the old leader is fenced (stopped) before the standby takes over
    let mut p = Store::open(&sb.promote()).unwrap();
    assert_eq!(p.guard().receipts(), &want[..]);
    assert_eq!(p.guard().payment(0).unwrap().status, Status::Released);
    p.apply(&Command::Submit { supplier: 1, amount: 10, now: 30 }).unwrap();
    assert!(payguard::store::verify(&copy).is_ok());
}

#[test]
fn a_standby_refuses_a_forged_leader_log_and_a_wrong_token() {
    let pki = Pki::new("forged");
    // A leader log with a correct hash chain but an approval whose passkey signature doesn't fit.
    let leader = tmp("forged.log");
    let mut s = Store::create(&leader, vec![passkey(1)], 48).unwrap();
    setup(&mut s);
    let good = s.seq() + 1;
    let mut cmds = Vec::new();
    for l in std::fs::read_to_string(&leader).unwrap().lines().skip(1) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        cmds.push(serde_json::from_value::<Command>(v["body"].clone()).unwrap());
    }
    drop(s);
    let m = vec![1u128, 2, 3]; // not the payment's approval message
    cmds.push(Command::Approve { payment: 0, approver: 0, sig: sign_for_test(&p256(1), RP, ORIGIN, 5, &m).into(), now: 20 });
    std::fs::remove_file(&leader).unwrap();
    payguard::store::write_unchecked(&leader, vec![passkey(1)], 48, &cmds).unwrap();

    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");
    let copy = tmp("copy.log");
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&pki.cert())).unwrap();
    let e = sb.step(1).expect_err("a forged line must stop the standby");
    assert!(e.contains("doesn't verify"), "{e}");
    assert_eq!(sb.lines(), good, "every line before the forged one is kept, the forged one never written");
    assert!(sb.step(1).is_err(), "it stays stopped");
    assert_eq!(std::fs::read_to_string(&copy).unwrap().lines().count() as u64, good);

    let mut wrong = standby(&tmp("w.log"), &url, "x".repeat(40), true, Some(&pki.cert())).unwrap();
    assert!(wrong.step(1).err().unwrap().contains("401"));
    // An untrusted certificate is refused too.
    assert!(standby(&tmp("u.log"), &url, TOKEN.into(), true, None).unwrap().step(1).is_err());
}

#[test]
fn alerts_are_urgent_post_quantum_only_and_carry_no_score() {
    let pki = Pki::new("alerts");
    let (pq_port, pq_got) = receiver(&pki, true);
    let (old_port, old_got) = receiver(&pki, false);
    let alerts = zeptoverse::alerts::Alerts::start("payguard", &zeptoverse::alerts::AlertConfig {
        urls: vec![format!("https://localhost:{pq_port}/hook"), format!("https://localhost:{old_port}/hook")],
        ntfy: Some(format!("https://localhost:{pq_port}/secret-topic")),
        ca: Some(pki.cert()),
        pq_only: true,
        ..Default::default()
    }).unwrap();
    let path = tmp("alerts.log");
    let mut s = Store::create(&path, vec![passkey(1)], 48).unwrap();
    s.set_alerts(Arc::new(alerts));
    setup(&mut s); // bank details changed (warning), then a payment held

    assert!(eventually(|| pq_got.lock().unwrap().len() >= 4), "got {:?}", pq_got.lock().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(300));
    let got = pq_got.lock().unwrap().clone();
    let hook: Vec<serde_json::Value> = got.iter().filter(|g| g.0 == "/hook").map(|g| serde_json::from_str(&g.3).unwrap()).collect();
    let ntfy: Vec<_> = got.iter().filter(|g| g.0 == "/secret-topic").collect();
    assert_eq!(hook.iter().map(|v| v["type"].as_str().unwrap()).collect::<Vec<_>>(), ["warning", "hold"]);
    assert_eq!(hook[1]["event"]["event"], "PaymentHeld");
    assert!(ntfy.iter().all(|g| g.2 == "urgent"), "{ntfy:?}");
    assert!(ntfy[1].1.contains("DON'T PAY") && ntfy[1].3.contains("48200"), "{:?}", ntfy[1]);
    assert!(got.iter().all(|g| !g.3.to_lowercase().contains("score")));
    assert!(old_got.lock().unwrap().is_empty(), "nothing may reach a classical-only receiver under pq_only");

    // Replaying the log on a restart raises nothing.
    drop(s);
    let n = pq_got.lock().unwrap().len();
    let _s = Store::open(&path).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(pq_got.lock().unwrap().len(), n);
}

/// Not a test on its own: the standby process killed by `a_standby_killed_mid_copy_recovers`.
#[test]
#[ignore]
fn standby_child() {
    let (Ok(copy), Ok(url), Ok(ca)) = (std::env::var("PG_COPY"), std::env::var("PG_URL"), std::env::var("PG_CA")) else { return };
    let mut sb = standby(&copy, &url, TOKEN.into(), true, Some(&ca)).unwrap();
    loop {
        sb.step(1).unwrap();
        println!("COPIED {}", sb.lines());
    }
}

#[test]
fn a_standby_killed_mid_copy_recovers() {
    let pki = Pki::new("kill");
    let leader = tmp("big.log");
    let mut s = Store::create(&leader, vec![passkey(1)], 48).unwrap();
    setup(&mut s);
    for i in 0..20_000 {
        s.apply(&Command::Submit { supplier: 1, amount: 1 + i, now: 100 + i }).unwrap();
    }
    let total = s.seq() + 1;
    let port = log_server(&pki, &leader, TOKEN);
    let url = format!("https://localhost:{port}");
    let copy = tmp("killed.log");
    for round in 0..3u64 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "standby_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env("PG_COPY", &copy).env("PG_URL", &url).env("PG_CA", pki.cert())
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
    assert_eq!(Store::open(&copy).unwrap().guard().receipts(), s.guard().receipts());
}
