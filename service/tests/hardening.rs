//! Regression tests for the service-level holes found in the audit. Each was reproduced
//! against the earlier code before it was fixed.
use ed25519_dalek::SigningKey;
use zeptoverse::{crypto::*, engine::*, journal::{Checkpoint, Journal}};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment(ap1: &SigningKey, ap2: &SigningKey, clock: &SigningKey, alice: &SigningKey) -> Deployment {
    serde_json::from_value(serde_json::json!({
        "salt": "7",
        "accounts": [{"id": 111, "key": pk(alice), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(ap1)}, {"id": 2, "key": pk(ap2)}],
        "clock": {"id": 9000, "key": pk(clock)},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })).unwrap()
}

#[test]
fn one_key_cannot_hold_two_approver_ids() {
    let one = key(9);
    let e = deployment(&one, &one, &key(8), &key(1)).genesis().unwrap_err();
    assert!(e.contains("same public key"), "{e}");
}

#[test]
fn clock_cannot_be_an_account_key() {
    let alice = key(1);
    assert!(deployment(&key(3), &key(4), &alice, &alice).genesis().is_err());
}

#[test]
fn approver_cannot_reuse_an_account_key_or_id() {
    let alice = key(1);
    assert!(deployment(&alice, &key(4), &key(8), &alice).genesis().is_err());
    let mut d = deployment(&key(3), &key(4), &key(8), &key(1));
    d.approvers[0].id = 111; // same id as an account
    assert!(d.genesis().is_err());
}

fn logged(dir: &std::path::Path) -> (Deployment, String) {
    let (a, c) = (key(1), key(8));
    let d = deployment(&key(3), &key(4), &c, &a);
    let path = dir.join("z.log").to_str().unwrap().to_string();
    let _ = std::fs::remove_file(&path);
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    let mut j = Journal::open(&path, &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    for n in 1..=3u128 {
        let ev = Event::Submit { payer: 111, payee: 222, amount: 10, nonce: n, sig: sign(&a, &pay_msg(&cfg, 111, 222, 10, n)) };
        assert!(s.apply(&auth, &ev));
        j.append(&ev).unwrap();
    }
    (d, path)
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("zvh-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn reopen(d: &Deployment, path: &str, cps: &[Checkpoint]) -> Result<(Journal, State<Sig>), String> {
    let mut s = d.genesis().unwrap();
    Journal::open_checked(path, &mut s, &d.auth().unwrap(), cps).map(|j| (j, s))
}

#[test]
fn a_garbage_complete_last_line_is_tampering() {
    let (d, path) = logged(&tmp("garbage"));
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&path, lines[..lines.len() - 1].join("\n") + "\n{\"garbage\":1}\n").unwrap();
    assert!(reopen(&d, &path, &[]).is_err());
}

#[test]
fn a_torn_write_is_dropped_and_the_rest_replays() {
    let (d, path) = logged(&tmp("torn"));
    let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    use std::io::Write;
    f.write_all(b"{\"seq\":4,\"prev\":\"ab").unwrap();
    drop(f);
    let (j, s) = reopen(&d, &path, &[]).unwrap();
    assert_eq!((j.seq, s.queue.len()), (3, 3));
    assert!(std::fs::read(&path).unwrap().ends_with(b"\n"));
}

#[test]
fn a_log_cut_short_or_rewritten_fails_its_checkpoint() {
    let (d, path) = logged(&tmp("cp"));
    let cp: Checkpoint = { let (j, _) = reopen(&d, &path, &[]).unwrap(); j.checkpoint().parse().unwrap() };
    assert!(reopen(&d, &path, std::slice::from_ref(&cp)).is_ok());
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&path, lines[..lines.len() - 1].join("\n") + "\n").unwrap();
    let e = reopen(&d, &path, std::slice::from_ref(&cp)).err().unwrap();
    assert!(e.contains("cut short"), "{e}");
    let bad = Checkpoint { seq: 2, hash: "00".repeat(32), state: None };
    assert!(reopen(&d, &path, &[bad]).err().unwrap().contains("rewritten"));
}

#[test]
fn only_one_writer_per_log() {
    let (d, path) = logged(&tmp("lock"));
    let first = reopen(&d, &path, &[]).unwrap();
    let e = reopen(&d, &path, &[]).err().unwrap();
    assert!(e.contains("locked"), "{e}");
    drop(first);
    assert!(reopen(&d, &path, &[]).is_ok());
}

#[test]
fn randomly_damaged_logs_never_panic_and_never_replay_a_changed_history() {
    let (d, path) = logged(&tmp("fuzzlog"));
    let good = std::fs::read(&path).unwrap();
    let mut x: u64 = 0xD1B54A32D192ED03;
    for _ in 0..3000 {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        let mut b = good.clone();
        match x % 3 {
            0 => { let i = (x >> 8) as usize % b.len(); b[i] ^= 1 << ((x >> 40) % 8); }  // flip a bit
            1 => { b.truncate((x >> 8) as usize % b.len()); }                           // cut anywhere
            _ => { let i = (x >> 8) as usize % b.len(); b.insert(i, b'\n'); }             // split a line
        }
        std::fs::write(&path, &b).unwrap();
        if let Ok((j, s)) = reopen(&d, &path, &[]) {
            // Anything that still opens must be an untouched prefix of the real history.
            assert!(j.seq <= 3);
            assert_eq!(s.queue.len() as u64, j.seq);
        }
    }
}


#[test]
fn advisor_rules() {
    let base = || serde_json::to_value(deployment(&key(3), &key(4), &key(8), &key(1))).unwrap();
    let with = |advisor: Option<serde_json::Value>, max: u64| {
        let mut v = base();
        if let Some(a) = advisor { v["advisor"] = a; }
        v["maxAdvice"] = serde_json::json!(max);
        serde_json::from_value::<Deployment>(v).unwrap()
    };
    let adv = |seed: u8, id: u64| Some(serde_json::json!({"id": id, "key": pk(&key(seed))}));
    assert!(with(adv(6, 8000), 50).genesis().is_ok());
    assert!(with(adv(6, 8000), 0).genesis().is_err(), "an advisor with no maximum");
    assert!(with(None, 50).genesis().is_err(), "a maximum with no advisor");
    assert!(with(adv(1, 8000), 50).genesis().is_err(), "the advisor reusing an account's key");
    assert!(with(adv(6, 111), 50).genesis().is_err(), "the advisor reusing an account's id");
    // Adding an advisor makes a different deployment; leaving it out keeps the old fingerprint.
    assert_ne!(with(adv(6, 8000), 50).fingerprint().unwrap(), with(None, 0).fingerprint().unwrap());
    assert_eq!(with(None, 0).fingerprint().unwrap(), deployment(&key(3), &key(4), &key(8), &key(1)).fingerprint().unwrap());
}

#[test]
fn localhost_exceptions_are_exact() {
    for ok in ["http://localhost", "http://localhost:8080", "http://127.0.0.1:3000", "http://[::1]:9"] {
        assert!(is_local_http_origin(ok), "{ok}");
    }
    for bad in ["http://localhost.evil.example", "http://127.0.0.1.evil.example", "http://localhost:80.evil.example",
                "http://localhost@evil.example", "http://localhost:", "http://localhost/x", "https://localhost.evil.example:1"] {
        assert!(!is_local_http_origin(bad), "{bad}");
    }
    // A passkey can't list someone else's plain-http site as an allowed origin.
    let pk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = hex::encode(pk.verifying_key().to_sec1_point(false).as_bytes());
    let dep = |origin: &str| -> Result<N, String> {
        let mut d = deployment(&key(3), &key(4), &key(8), &key(1));
        d.accounts.push(serde_json::from_value(serde_json::json!({
            "id": 444, "passkey": {"publicKey": point, "rpId": "localhost", "origins": [origin]}, "balance": 0 })).unwrap());
        d.fingerprint()
    };
    assert!(dep("http://localhost:8080").is_ok());
    assert!(dep("https://gathered.ai.studio").is_ok());
    assert!(dep("http://localhost.evil.example").is_err());
    assert!(dep("http://127.0.0.1.evil.example:8080").is_err());
}
