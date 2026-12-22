//! The standby replica's two halves, without HTTP: what a leader serves (log lines after a given
//! event, across sealed segments and the active log, whole lines only), and what a standby accepts
//! (a line must continue its own chain, and then its event must pass the proved step function with
//! every signature checked). The HTTP side, over post-quantum TLS, is in scripts/e2e.sh.
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use zeptoverse::{crypto::*, engine::*, journal::{check_line, line_hash, lines_after, Journal}};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment() -> Deployment {
    serde_json::from_value(serde_json::json!({
        "salt": "11",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })).unwrap()
}

/// Event `seq` (1-based) of a fixed history: Alice pays Bob, then the payment settles, and again.
fn event(cfg: &Config, seq: u64) -> Event<Sig> {
    let i = (seq - 1) / 2;
    if seq % 2 == 1 {
        let nonce = i as u128 + 1;
        Event::Submit { payer: 111, payee: 222, amount: 10, nonce, sig: sign(&key(1), &pay_msg(cfg, 111, 222, 10, nonce)) }
    } else {
        Event::Settle { id: i as u128 }
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zvrep-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn log(d: &Path) -> String { d.join("z.log").to_str().unwrap().to_string() }

/// A leader's log of events 1..=upto, rotated after each seq in `rotate_at`.
fn leader(d: &Path, upto: u64, rotate_at: &[u64]) -> String {
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(d), &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    while j.seq < upto {
        let ev = event(&cfg, j.seq + 1);
        assert!(s.apply(&auth, &ev));
        j.append(&ev).unwrap();
        if rotate_at.contains(&j.seq) {
            j.rotate(&s).unwrap();
        }
    }
    j.checkpoint()
}

/// A standby: its own log, fed only through `check_line` and the engine, as the server does.
struct Standby {
    s: State<Sig>,
    auth: Ed25519Auth,
    j: Journal,
}

impl Standby {
    fn new(d: &Path) -> Standby {
        let dep = deployment();
        let auth = dep.auth().unwrap();
        let mut s = dep.genesis().unwrap();
        let j = Journal::open(&log(d), &mut s, &auth).unwrap();
        Standby { s, auth, j }
    }
    fn take(&mut self, line: &str) -> Result<(), String> {
        let (ev, hash) = check_line(line, self.j.seq, self.j.head())?;
        if self.auth.precheck(&ev).is_some() || !self.s.apply(&WithOpen::new(&self.auth, &ev), &ev) {
            return Err(format!("event {} refused by the engine", self.j.seq + 1));
        }
        self.auth.record(&ev);
        self.j.append(&ev).unwrap();
        assert_eq!(self.j.head(), hash, "the standby's own chain must match the leader's");
        Ok(())
    }
}

fn seqs(lines: &[String]) -> Vec<u64> {
    lines.iter().map(|l| line_hash(l).unwrap().0).collect()
}

#[test]
fn lines_after_reads_across_segments_and_the_active_log() {
    let d = dir("read");
    leader(&d, 30, &[10, 20]);
    for after in 0..30 {
        let got = lines_after(&log(&d), after, 30, 1000).unwrap();
        // From after + 1 on, across sealed segments into the active log. A page that stopped at a
        // segment's end left a standby whose newest event closes a segment asking for it forever.
        assert_eq!(seqs(&got), (after + 1..=30).collect::<Vec<_>>(), "after {after}");
    }
    assert_eq!(seqs(&lines_after(&log(&d), 9, 30, 3).unwrap()), vec![10, 11, 12], "a page crosses a segment's end");
    assert_eq!(seqs(&lines_after(&log(&d), 19, 30, 2).unwrap()), vec![20, 21], "…and the last segment's end");
    assert_eq!(seqs(&lines_after(&log(&d), 3, 30, 4).unwrap()), vec![4, 5, 6, 7], "limit");
    assert_eq!(seqs(&lines_after(&log(&d), 21, 25, 1000).unwrap()), vec![22, 23, 24, 25], "never past what's durable");
    assert!(lines_after(&log(&d), 30, 30, 1000).unwrap().is_empty());
    // An archived segment: its events aren't here, and nothing later is offered in their place.
    let (_, _, seg1) = zeptoverse::journal::segments(&log(&d)).unwrap().remove(0);
    std::fs::remove_file(seg1).unwrap();
    assert!(lines_after(&log(&d), 4, 30, 1000).unwrap().is_empty());
    assert_eq!(seqs(&lines_after(&log(&d), 10, 30, 3).unwrap()), vec![11, 12, 13]);
    assert!(lines_after(&log(&d), 40, 30, 1000).unwrap().is_empty());
}

#[test]
fn a_torn_last_line_is_never_served() {
    let d = dir("torn");
    leader(&d, 6, &[]);
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(log(&d)).unwrap().write_all(b"{\"seq\":7,\"prev\":\"ab").unwrap();
    assert_eq!(seqs(&lines_after(&log(&d), 0, 100, 1000).unwrap()), vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn a_standby_rebuilds_the_same_chain_and_state() {
    let (dl, ds) = (dir("lead"), dir("stby"));
    let cp = leader(&dl, 25, &[8, 16]);
    let mut sb = Standby::new(&ds);
    loop {
        let lines = lines_after(&log(&dl), sb.j.seq, 25, 7).unwrap();
        if lines.is_empty() {
            break;
        }
        for l in &lines {
            sb.take(l).unwrap();
        }
    }
    assert_eq!(sb.j.checkpoint(), cp, "same chain, event for event");
    // And the standby's log is a log like any other: it replays from genesis to the same state.
    let dep = deployment();
    let (auth, mut s) = (dep.auth().unwrap(), dep.genesis().unwrap());
    drop(sb.j);
    let j = Journal::open(&log(&ds), &mut s, &auth).unwrap();
    assert_eq!(j.checkpoint(), cp);
    assert_eq!(serde_json::to_string(&s).unwrap(), serde_json::to_string(&sb.s).unwrap());
}

#[test]
fn a_line_that_does_not_continue_the_chain_is_refused() {
    let d = dir("chain");
    leader(&d, 6, &[]);
    let all = lines_after(&log(&d), 0, 6, 100).unwrap();
    let fresh = || Standby::new(&dir("chain-sb"));

    let mut sb = fresh();
    let e = sb.take(&all[1]).unwrap_err();
    assert!(e.contains("expected event 1"), "a skipped event: {e}");

    let mut sb = fresh();
    sb.take(&all[0]).unwrap();
    sb.take(&all[1]).unwrap();
    let e = sb.take(&all[1]).unwrap_err();
    assert!(e.contains("expected event 3"), "a repeated event: {e}");

    // Edited in transit: Alice's 10 becomes 10,000 (hash left alone).
    let mut sb = fresh();
    let e = sb.take(&all[0].replace("\"amount\":\"10\"", "\"amount\":\"10000\"")).unwrap_err();
    assert!(e.contains("hash doesn't match"), "an edited event: {e}");

    // A different history (another leader's fork): its first line follows a different head.
    let other = dir("fork");
    {
        let dep = deployment();
        let auth = dep.auth().unwrap();
        let mut s = dep.genesis().unwrap();
        let mut j = Journal::open(&log(&other), &mut s, &auth).unwrap();
        let cfg = s.cfg.clone();
        let ev = Event::Submit { payer: 111, payee: 222, amount: 77, nonce: 1, sig: sign(&key(1), &pay_msg(&cfg, 111, 222, 77, 1)) };
        assert!(s.apply(&auth, &ev));
        j.append(&ev).unwrap();
        j.append(&event(&cfg, 2)).unwrap();
    }
    let fork = lines_after(&log(&other), 0, 2, 10).unwrap();
    let mut sb = fresh();
    sb.take(&all[0]).unwrap();
    let e = sb.take(&fork[1]).unwrap_err();
    assert!(e.contains("doesn't continue this log"), "a forked event: {e}");
}

#[test]
fn a_perfectly_chained_event_the_rules_forbid_is_refused() {
    // A compromised leader can write any line with a correct hash chain. The standby still re-checks
    // the event itself: here a transfer "signed" by the wrong key, and one that overdraws.
    let d = dir("rogue");
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(&d), &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    // Written straight to the log, never through the engine.
    j.append(&Event::Submit { payer: 111, payee: 222, amount: 5, nonce: 1, sig: sign(&key(2), &pay_msg(&cfg, 111, 222, 5, 1)) }).unwrap();
    let lines = lines_after(&log(&d), 0, 1, 10).unwrap();
    check_line(&lines[0], 0, &format!("{:032x}", cfg.fingerprint)).expect("the chain itself is fine");
    let e = Standby::new(&dir("rogue-sb")).take(&lines[0]).unwrap_err();
    assert!(e.contains("refused by the engine"), "{e}");

    let d = dir("rogue2");
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(&d), &mut s, &auth).unwrap();
    j.append(&Event::Submit { payer: 222, payee: 111, amount: 1, nonce: 1, sig: sign(&key(2), &pay_msg(&cfg, 222, 111, 1, 1)) }).unwrap();
    let lines = lines_after(&log(&d), 0, 1, 10).unwrap();
    let e = Standby::new(&dir("rogue2-sb")).take(&lines[0]).unwrap_err();
    assert!(e.contains("refused by the engine"), "Bob has nothing to send: {e}");
}
