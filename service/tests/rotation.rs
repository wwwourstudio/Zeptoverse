//! Log rotation: sealed, chained segments; restart from the snapshot or over every segment;
//! a crash at each step of a rotation; tampered, missing and reordered segments; checkpoints.
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use zeptoverse::{crypto::*, engine::*, journal::{segments, Checkpoint, Journal, Snapshot}};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment() -> Deployment {
    serde_json::from_value(serde_json::json!({
        "salt": "7",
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
    let d = std::env::temp_dir().join(format!("zvrot-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn log(d: &Path) -> String { d.join("z.log").to_str().unwrap().to_string() }
fn snap(d: &Path) -> String { format!("{}.snap", log(d)) }
fn base_snap(d: &Path) -> String { format!("{}.base.snap", log(d)) }

/// Writes events 1..=upto, rotating after each seq in `rotate_at`. Returns (checkpoint, state).
fn build(d: &Path, upto: u64, rotate_at: &[u64]) -> (String, String) {
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(d), &mut s, &auth).unwrap();
    append(&mut j, &mut s, &auth, upto, rotate_at);
    (j.checkpoint(), serde_json::to_string(&s).unwrap())
}

fn append(j: &mut Journal, s: &mut State<Sig>, auth: &Ed25519Auth, upto: u64, rotate_at: &[u64]) {
    let cfg = s.cfg.clone();
    while j.seq < upto {
        let ev = event(&cfg, j.seq + 1);
        assert!(s.apply(auth, &ev), "event {} must apply", j.seq + 1);
        j.append(&ev).unwrap();
        if rotate_at.contains(&j.seq) {
            j.rotate(s).unwrap();
        }
    }
}

/// Opens the log as the server would: from `snap_path` if given, else from genesis.
fn reopen(d: &Path, snap_path: Option<&str>, cps: &[Checkpoint]) -> Result<(Journal, String), String> {
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let sn = match snap_path {
        Some(p) => Some(Snapshot::read(p, s.cfg.fingerprint)?.ok_or("no snapshot")?),
        None => None,
    };
    let j = Journal::open_from(&log(d), &mut s, &auth, cps, sn)?;
    Ok((j, serde_json::to_string(&s).unwrap()))
}

fn seg_ranges(d: &Path) -> Vec<(u64, u64)> {
    segments(&log(d)).unwrap().into_iter().map(|(a, b, _)| (a, b)).collect()
}

fn copy_dir(from: &Path, to: &Path) {
    for e in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

#[test]
fn rotate_then_restart_from_the_snapshot() {
    let d = dir("restart");
    let (cp, state) = build(&d, 30, &[10, 20]);
    assert_eq!(seg_ranges(&d), vec![(1, 10), (11, 20)]);
    let (j, s) = reopen(&d, Some(&snap(&d)), &[]).unwrap();
    assert_eq!((j.checkpoint(), j.base, &s), (cp.clone(), 20, &state));
    // LOG.base.snap holds the state where the active log begins.
    assert_eq!(Snapshot::read(&base_snap(&d), j_fp()).unwrap().unwrap().seq, 20);
    drop(j);
    // The restarted log keeps going, and rotates again.
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut st = dep.genesis().unwrap();
    let mut j = Journal::open_from(&log(&d), &mut st, &auth, &[], Snapshot::read(&snap(&d), j_fp()).unwrap()).unwrap();
    append(&mut j, &mut st, &auth, 45, &[40]);
    let (cp2, state2) = (j.checkpoint(), serde_json::to_string(&st).unwrap());
    drop(j);
    assert_eq!(seg_ranges(&d), vec![(1, 10), (11, 20), (21, 40)]);
    let (j, s) = reopen(&d, Some(&snap(&d)), &[]).unwrap();
    assert_eq!((j.checkpoint(), s), (cp2, state2));
}

fn j_fp() -> N { deployment().genesis().unwrap().cfg.fingerprint }

#[test]
fn full_replay_over_all_segments() {
    let d = dir("full");
    let (cp, state) = build(&d, 35, &[10, 20, 30]);
    let (j, s) = reopen(&d, None, &[]).unwrap();
    assert_eq!((j.checkpoint(), j.base, s), (cp.clone(), 30, state.clone()));
    drop(j);
    // A snapshot older than the active log replays the segments after it.
    let d2 = dir("full-old-snap");
    build(&d2, 12, &[]);
    let old = format!("{}.old", snap(&d2));
    {
        let dep = deployment();
        let auth = dep.auth().unwrap();
        let mut s = dep.genesis().unwrap();
        let j = Journal::open(&log(&d2), &mut s, &auth).unwrap();
        Snapshot::write(&old, j.seq, j.head(), &s).unwrap();
    }
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(&d2), &mut s, &auth).unwrap();
    append(&mut j, &mut s, &auth, 35, &[20, 30]);
    let want = (j.checkpoint(), serde_json::to_string(&s).unwrap());
    drop(j);
    let (j, s) = reopen(&d2, Some(&old), &[]).unwrap();
    assert_eq!((j.checkpoint(), s), want);
}

#[test]
fn archived_segments_without_a_snapshot_refuse_to_start() {
    let d = dir("archived");
    let (cp, state) = build(&d, 25, &[10, 20]);
    for (_, _, p) in segments(&log(&d)).unwrap() {
        std::fs::remove_file(p).unwrap();
    }
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("restore the archived segments or the snapshot"), "{e}");
    // With LOG.snap or LOG.base.snap backed up, archiving was safe.
    let (j, s) = reopen(&d, Some(&snap(&d)), &[]).unwrap();
    assert_eq!((j.checkpoint(), &s), (cp.clone(), &state));
    drop(j);
    let (j, s) = reopen(&d, Some(&base_snap(&d)), &[]).unwrap();
    assert_eq!((j.checkpoint(), s), (cp, state));
    drop(j);
    // An emptied log with segments still around is not a fresh start either.
    let d = dir("archived-empty");
    build(&d, 15, &[10]);
    std::fs::write(log(&d), b"").unwrap();
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("refusing to start a new chain"), "{e}");
}

/// Every intermediate state of a rotation at event 20 (after one at 10), as a crash leaves it.
#[test]
fn a_crash_at_each_rotation_step_recovers_with_nothing_lost_or_doubled() {
    // `before`: events 1..=20 written, not yet rotated at 20. `after`: the same, rotated.
    let before = dir("crash-before");
    let (cp, state) = build(&before, 20, &[10]);
    let after = dir("crash-after");
    copy_dir(&before, &after);
    {
        let dep = deployment();
        let auth = dep.auth().unwrap();
        let mut s = dep.genesis().unwrap();
        let mut j = Journal::open_from(&log(&after), &mut s, &auth, &[], None).unwrap();
        j.rotate(&s).unwrap();
    }
    let seg20 = format!("{}.seg.{:020}-{:020}", log(&after), 11, 20);
    assert!(Path::new(&seg20).exists());
    let next_body = std::fs::read(log(&after)).unwrap(); // the new log: just its header

    type Step = fn(&Path, &[u8], &Path);
    let steps: [(&str, Step); 5] = [
        ("snapshots written, nothing renamed", |d, _, a| {
            std::fs::copy(snap(a), snap(d)).unwrap();
            std::fs::copy(base_snap(a), base_snap(d)).unwrap();
        }),
        ("LOG + LOG.next", |d, next, a| {
            std::fs::copy(snap(a), snap(d)).unwrap();
            std::fs::copy(base_snap(a), base_snap(d)).unwrap();
            std::fs::write(format!("{}.next", log(d)), next).unwrap();
        }),
        ("LOG.next only (LOG already sealed)", |d, next, a| {
            std::fs::copy(snap(a), snap(d)).unwrap();
            std::fs::copy(base_snap(a), base_snap(d)).unwrap();
            std::fs::write(format!("{}.next", log(d)), next).unwrap();
            std::fs::rename(log(d), format!("{}.seg.{:020}-{:020}", log(d), 11, 20)).unwrap();
        }),
        ("both renamed (rotation complete)", |d, _, a| {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                std::fs::remove_file(e.path()).unwrap();
            }
            copy_dir(a, d);
        }),
        ("a torn LOG.next (crash while writing it)", |d, next, _| {
            std::fs::write(format!("{}.next", log(d)), &next[..next.len() / 2]).unwrap();
        }),
    ];
    for (what, step) in steps {
        for with_snap in [false, true] {
            let d = dir(&format!("crash-{}-{with_snap}", what.split_whitespace().next().unwrap().replace('.', "")));
            copy_dir(&before, &d);
            step(&d, &next_body, &after);
            let sp = snap(&d);
            let (j, s) = reopen(&d, with_snap.then_some(sp.as_str()), &[]).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!((j.checkpoint(), &s), (cp.clone(), &state), "{what}");
            assert!(!Path::new(&format!("{}.next", log(&d))).exists(), "{what}: LOG.next left behind");
            drop(j);
            // Every event exactly once: the segments and the log hold 1..=20, in order, no gaps.
            let mut seqs = Vec::new();
            let files: Vec<String> = segments(&log(&d)).unwrap().into_iter().map(|x| x.2).chain([log(&d)]).collect();
            for f in &files {
                for l in std::fs::read_to_string(f).unwrap().lines().skip(1) {
                    seqs.push(serde_json::from_str::<serde_json::Value>(l).unwrap()["seq"].as_u64().unwrap());
                }
            }
            assert_eq!(seqs, (1..=20).collect::<Vec<_>>(), "{what}");
            // And it carries on: more events, another rotation, a clean restart.
            let dep = deployment();
            let auth = dep.auth().unwrap();
            let mut st = dep.genesis().unwrap();
            let mut j = Journal::open_from(&log(&d), &mut st, &auth, &[], None).unwrap();
            append(&mut j, &mut st, &auth, 27, &[25]);
            let want = (j.checkpoint(), serde_json::to_string(&st).unwrap());
            drop(j);
            let (j, s) = reopen(&d, None, &[]).unwrap();
            assert_eq!((j.checkpoint(), s), want, "{what}: after carrying on");
        }
    }
}

#[test]
fn tampered_missing_or_reordered_segments_are_refused() {
    let d0 = dir("seg-ok");
    build(&d0, 35, &[10, 20, 30]);
    let fresh = |n: &str| {
        let d = dir(n);
        copy_dir(&d0, &d);
        let segs = segments(&log(&d)).unwrap();
        (d, segs)
    };
    assert!(reopen(&d0, None, &[]).is_ok());
    // Tampered: an amount changed inside a sealed segment.
    let (d, s) = fresh("seg-tamper");
    let t = std::fs::read_to_string(&s[1].2).unwrap().replacen("\"amount\":\"10\"", "\"amount\":\"11\"", 1);
    std::fs::write(&s[1].2, t).unwrap();
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("altered"), "{e}");
    // Tampered: a segment cut short (its last line gone).
    let (d, s) = fresh("seg-cut");
    let t = std::fs::read_to_string(&s[0].2).unwrap();
    let lines: Vec<&str> = t.lines().collect();
    std::fs::write(&s[0].2, lines[..lines.len() - 1].join("\n") + "\n").unwrap();
    assert!(reopen(&d, None, &[]).is_err());
    // Tampered: a torn sealed segment is never "a crash mid-write".
    let (d, s) = fresh("seg-torn");
    let t = std::fs::read(&s[2].2).unwrap();
    std::fs::write(&s[2].2, &t[..t.len() - 5]).unwrap();
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("doesn't end cleanly"), "{e}");
    // Missing: the middle segment.
    let (d, s) = fresh("seg-missing");
    std::fs::remove_file(&s[1].2).unwrap();
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("don't join up"), "{e}");
    // Reordered: two segments' contents swapped under each other's names.
    let (d, s) = fresh("seg-swap");
    let (a, b) = (std::fs::read(&s[0].2).unwrap(), std::fs::read(&s[1].2).unwrap());
    std::fs::write(&s[0].2, b).unwrap();
    std::fs::write(&s[1].2, a).unwrap();
    let e = reopen(&d, None, &[]).err().unwrap();
    assert!(e.contains("out of order") || e.contains("altered"), "{e}");
    // Reordered: a segment renamed to claim another range.
    let (d, s) = fresh("seg-rename");
    std::fs::rename(&s[1].2, format!("{}.seg.{:020}-{:020}", log(&d), 11, 19)).unwrap();
    assert!(reopen(&d, None, &[]).is_err());
    // The active log's header must continue the chain exactly where the snapshot says.
    let (d, _) = fresh("seg-header");
    let t = std::fs::read_to_string(log(&d)).unwrap();
    let (h, rest) = t.split_once('\n').unwrap();
    let mut hv: serde_json::Value = serde_json::from_str(h).unwrap();
    hv["from_head"] = serde_json::json!("00".repeat(32));
    std::fs::write(log(&d), format!("{hv}\n{rest}")).unwrap();
    assert!(reopen(&d, Some(&snap(&d)), &[]).is_err());
    assert!(reopen(&d, None, &[]).is_err());
}

#[test]
fn checkpoints_before_and_after_a_rotation() {
    let d = dir("cps");
    let dep = deployment();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(&d), &mut s, &auth).unwrap();
    append(&mut j, &mut s, &auth, 5, &[]);
    let before: Checkpoint = j.checkpoint().parse().unwrap();
    append(&mut j, &mut s, &auth, 20, &[10, 20]);
    let at: Checkpoint = j.checkpoint().parse().unwrap();
    append(&mut j, &mut s, &auth, 25, &[]);
    let after: Checkpoint = j.checkpoint().parse().unwrap();
    drop(j);
    let all = [before.clone(), at.clone(), after.clone()];
    let wrong = |c: &Checkpoint| Checkpoint { seq: c.seq, hash: "ab".repeat(32), state: None };
    // Full replay checks every checkpoint, in any segment.
    assert!(reopen(&d, None, &all).is_ok());
    for c in &all {
        let e = reopen(&d, None, &[wrong(c)]).err().unwrap();
        assert!(e.contains("rewritten"), "{e}");
    }
    // From the snapshot: the one at the rotation point and the ones after are checked; one in an
    // archived segment can't be (it isn't read), which is what archiving means.
    assert!(reopen(&d, Some(&snap(&d)), &all).is_ok());
    assert!(reopen(&d, Some(&base_snap(&d)), &all).is_ok());
    for c in [&at, &after] {
        let e = reopen(&d, Some(&base_snap(&d)), &[wrong(c)]).err().unwrap();
        assert!(e.contains("rewritten"), "{e}");
    }
    assert!(reopen(&d, Some(&base_snap(&d)), &[wrong(&before)]).is_ok());
    // A checkpoint past the end means the log was cut short, rotated or not.
    let future = Checkpoint { seq: 40, hash: after.hash.clone(), state: None };
    for sp in [None, Some(snap(&d))] {
        let e = reopen(&d, sp.as_deref(), std::slice::from_ref(&future)).err().unwrap();
        assert!(e.contains("cut short"), "{e}");
    }
}
