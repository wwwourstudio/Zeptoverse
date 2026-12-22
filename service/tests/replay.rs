//! `chain::Replay`, the file-free replay the browser SDK runs (sdk/dist/verify.html): it must
//! reach exactly the state and checkpoint the server's own replay reaches, across rotated
//! segments, and refuse what the server refuses. The page itself is tested in sdk/test/e2e.sh.
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use zeptoverse::{chain::Replay, crypto::*, engine::*, journal::{segments, Journal}};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment() -> Deployment {
    serde_json::from_value(serde_json::json!({
        "salt": "12",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })).unwrap()
}

/// Event `seq` of a fixed history: Alice pays Bob, the payment settles, and again.
fn event(cfg: &Config, seq: u64) -> Event<Sig> {
    let i = (seq - 1) / 2;
    if seq % 2 == 1 {
        let nonce = seq as u128;
        Event::Submit { payer: 111, payee: 222, amount: 10, nonce, sig: sign(&key(1), &pay_msg(cfg, 111, 222, 10, nonce)) }
    } else {
        Event::Settle { id: i as u128 }
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zvreplay-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn log(d: &Path) -> String { d.join("z.log").to_str().unwrap().to_string() }

/// Writes events 1..=upto through the engine, rotating after each seq in `rotate_at`.
fn write_log(d: &Path, upto: u64, rotate_at: &[u64]) -> (String, String) {
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(d), &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    while j.seq < upto {
        let ev = event(&cfg, j.seq + 1);
        assert!(s.apply(&auth, &ev), "event {} must apply", j.seq + 1);
        j.append(&ev).unwrap();
        if rotate_at.contains(&j.seq) {
            j.rotate(&s).unwrap();
        }
    }
    (j.checkpoint(), serde_json::to_string(&s).unwrap())
}

fn fresh() -> Replay {
    let dep = deployment();
    Replay::new(dep.genesis().unwrap(), dep.auth().unwrap())
}

/// Feeds one file: header, then every line.
fn feed(r: &mut Replay, path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path).unwrap();
    let mut it = text.lines();
    r.header(it.next().unwrap())?;
    for l in it {
        r.line(l)?;
    }
    Ok(())
}

/// The files of a rotated log, oldest first.
fn files(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = segments(&log(d)).unwrap().into_iter().map(|s| s.2).collect();
    v.push(log(d));
    v
}

#[test]
fn reaches_the_servers_state_and_checkpoint_across_segments() {
    let d = dir("same");
    let (cp, state) = write_log(&d, 57, &[12, 30, 31, 44]); // 31 right after 30: a one-event segment
    assert_eq!(files(&d).len(), 5);
    let mut r = fresh();
    for f in files(&d) {
        feed(&mut r, &f).unwrap();
    }
    r.finish().unwrap();
    assert_eq!(r.checkpoint(), cp);
    assert_eq!(serde_json::to_string(&r.state).unwrap(), state, "the same state, field for field");

    // And the server's own full replay of the same files agrees.
    let dep = deployment();
    let mut s = dep.genesis().unwrap();
    let j = Journal::open(&log(&d), &mut s, &dep.auth().unwrap()).unwrap();
    assert_eq!(j.checkpoint(), cp);
}

#[test]
fn files_must_join_up() {
    let d = dir("join");
    write_log(&d, 30, &[10, 20]);
    let f = files(&d);
    let e = feed(&mut fresh(), &f[2]).unwrap_err();
    assert!(e.contains("add the sealed segments"), "{e}");

    let mut r = fresh();
    feed(&mut r, &f[0]).unwrap();
    let e = feed(&mut r, &f[2]).unwrap_err();
    assert!(e.contains("a segment is missing"), "{e}");

    let mut r = fresh();
    feed(&mut r, &f[0]).unwrap();
    feed(&mut r, &f[1]).unwrap();
    let e = feed(&mut r, &f[1]).unwrap_err();
    assert!(e.contains("overlap or are out of order"), "{e}");

    // Another deployment's log is refused at its header.
    let other: Deployment = serde_json::from_value({
        let mut v = serde_json::to_value(deployment()).unwrap();
        v["salt"] = serde_json::json!("13");
        v
    }).unwrap();
    let mut r = Replay::new(other.genesis().unwrap(), other.auth().unwrap());
    let e = feed(&mut r, &f[0]).unwrap_err();
    assert!(e.contains("belongs to deployment"), "{e}");
}

#[test]
fn checkpoints_must_be_in_the_log() {
    let d = dir("cps");
    let (cp, _) = write_log(&d, 20, &[]);
    let at = |seq: usize| {
        let text = std::fs::read_to_string(log(&d)).unwrap();
        let l: serde_json::Value = serde_json::from_str(text.lines().nth(seq).unwrap()).unwrap();
        l["hash"].as_str().unwrap().to_string()
    };
    let mut r = fresh();
    r.expect(7, &at(7)).unwrap();
    r.expect(20, &cp.split_once(':').unwrap().1.to_uppercase()).unwrap();
    feed(&mut r, &log(&d)).unwrap();
    r.finish().unwrap();
    assert_eq!(r.matched, vec![7, 20]);

    let mut r = fresh();
    r.expect(7, &at(8)).unwrap();
    let e = feed(&mut r, &log(&d)).unwrap_err();
    assert!(e.contains("checkpoint 7:") && e.contains("rewritten"), "{e}");
    assert_eq!(r.seq, 6, "it stops at the event before");

    let mut r = fresh();
    r.expect(25, &at(3)).unwrap();
    feed(&mut r, &log(&d)).unwrap();
    let e = r.finish().unwrap_err();
    assert!(e.contains("cut short"), "{e}");

    assert!(fresh().expect(3, "nothex").is_err());
    assert!(fresh().expect(0, &at(1)).is_err());
}

#[test]
fn a_perfectly_chained_event_the_rules_forbid_is_refused() {
    // Whoever wrote the log can make any hash chain. The replay re-checks each event itself:
    // here a transfer "signed" with Bob's key from Alice's account.
    let d = dir("rogue");
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(&d), &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    let good = event(&cfg, 1);
    assert!(s.apply(&auth, &good));
    j.append(&good).unwrap();
    j.append(&Event::Submit { payer: 111, payee: 222, amount: 5, nonce: 99, sig: sign(&key(2), &pay_msg(&cfg, 111, 222, 5, 99)) }).unwrap();
    drop(j);
    let mut r = fresh();
    let e = feed(&mut r, &log(&d)).unwrap_err();
    assert!(e.contains("event 2 is refused by the proved rules"), "{e}");
    assert_eq!(r.seq, 1, "event 1 still verified");
}
