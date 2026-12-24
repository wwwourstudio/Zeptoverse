//! Snapshots: a restart re-checks only what came after the newest one; a snapshot that was edited,
//! or belongs to another log, is not used; a log rewritten or cut short behind one is refused.
//! And kill -9 while writing never loses a command that `apply` returned for.
use payguard::store::{snapshot_path, verify, Command, Options, Store};
use payguard::*;
use std::io::BufRead;
use std::sync::atomic::{AtomicU32, Ordering};
use zeptoverse::webauthn::{sign_for_test, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: BankAccount { routing: "021000021".into(), number: n.into() } }
}
fn tmp() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("payguard-snap-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("payguard.log").to_string_lossy().into_owned()
}
fn opts(every: u64) -> Options {
    Options { snapshot_every: every, full_replay: false }
}

/// Acme known good (payments to it are released at once), Bolt new (payments held).
fn setup(path: &str) {
    let mut s = Store::create(path, vec![passkey(1)], 48).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Bolt Fasteners", "33334444")], now: 0 }).unwrap();
    let m = s.guard().known_good_message(1).unwrap();
    s.apply(&Command::MarkKnownGood { supplier: 1, approver: 0, sig: sign_for_test(&p256(1), RP, ORIGIN, 5, &m).into() }).unwrap();
}

fn pay(path: &str, n: u64, every: u64) {
    let mut s = Store::open_with(path, opts(every)).unwrap();
    for i in 0..n {
        s.apply(&Command::Submit { supplier: 1 + i % 2, amount: 100 + i, now: 10 + i }).unwrap();
    }
}

fn receipts(s: &Store) -> Vec<Receipt> {
    s.guard().receipts().to_vec()
}

#[test]
fn a_restart_starts_from_the_newest_snapshot_and_matches_a_full_replay() {
    let path = tmp();
    setup(&path);
    pay(&path, 25, 10); // lines 3..=27: snapshots at 10 and 20
    let s = Store::open(&path).unwrap();
    assert_eq!(s.started_from_snapshot(), Some(20));
    let full = { drop(s); Store::open_with(&path, Options { full_replay: true, ..opts(10) }).unwrap() };
    assert_eq!(full.started_from_snapshot(), None);
    let snap = { drop(full); Store::open(&path).unwrap() };
    assert_eq!(receipts(&snap), {
        drop(snap);
        receipts(&Store::open_with(&path, Options { full_replay: true, ..opts(0) }).unwrap())
    });
    // It keeps working after starting from a snapshot, and the next restart agrees.
    let mut s = Store::open(&path).unwrap();
    s.apply(&Command::Submit { supplier: 2, amount: 7, now: 99 }).unwrap();
    let r = receipts(&s);
    drop(s);
    assert_eq!(receipts(&Store::open(&path).unwrap()), r);
    assert!(verify(&path).is_ok());
}

#[test]
fn an_edited_snapshot_is_not_used() {
    let path = tmp();
    setup(&path);
    pay(&path, 12, 10);
    let want = receipts(&Store::open_with(&path, Options { full_replay: true, ..opts(0) }).unwrap());
    let sp = snapshot_path(&path);
    let orig = std::fs::read_to_string(&sp).unwrap();
    // A payment's amount changed in the state, without recomputing the content hash.
    let edited = orig.replacen("\"amount\":105", "\"amount\":999105", 1);
    assert_ne!(edited, orig);
    std::fs::write(&sp, &edited).unwrap();
    let s = Store::open(&path).unwrap();
    assert_eq!(s.started_from_snapshot(), None, "an edited snapshot must not be used");
    assert_eq!(receipts(&s), want, "the whole log was re-checked instead");
    drop(s);
    // Truncated, or garbage: also ignored.
    for bad in [&orig[..orig.len() / 2], "not a snapshot"] {
        std::fs::write(&sp, bad).unwrap();
        let s = Store::open(&path).unwrap();
        assert_eq!((s.started_from_snapshot(), receipts(&s)), (None, want.clone()));
    }
}

#[test]
fn a_snapshot_of_another_log_is_not_used() {
    let (a, b) = (tmp(), tmp());
    setup(&a);
    pay(&a, 12, 10);
    // Log b has another approver set, so another first line.
    let mut s = Store::create(&b, vec![passkey(9)], 48).unwrap();
    s.apply(&Command::Sync { records: vec![rec(1, "Acme Supplies Ltd", "11112222")], now: 0 }).unwrap();
    for i in 0..12 {
        s.apply(&Command::Submit { supplier: 1, amount: 50 + i, now: 10 + i }).unwrap();
    }
    let want = receipts(&s);
    drop(s);
    std::fs::copy(snapshot_path(&a), snapshot_path(&b)).unwrap();
    let s = Store::open(&b).unwrap();
    assert_eq!((s.started_from_snapshot(), receipts(&s)), (None, want));
}

#[test]
fn a_log_rewritten_or_cut_short_behind_its_snapshot_is_refused() {
    // Same first line (same approvers and settings), different history: the snapshot from a
    // doesn't sit on b's chain at its line.
    let (a, b) = (tmp(), tmp());
    setup(&a);
    pay(&a, 12, 10);
    setup(&b);
    let mut s = Store::open_with(&b, opts(0)).unwrap();
    for i in 0..12 {
        s.apply(&Command::Submit { supplier: 2, amount: 7_000 + i, now: 10 + i }).unwrap();
    }
    drop(s);
    std::fs::copy(snapshot_path(&a), snapshot_path(&b)).unwrap();
    let e = Store::open(&b).err().expect("rewritten log must be refused");
    assert!(e.contains("rewritten"), "{e}");

    // Cut short: the log ends before the snapshot's line.
    let text = std::fs::read_to_string(&a).unwrap();
    let keep: String = text.lines().take(6).map(|l| format!("{l}\n")).collect();
    std::fs::write(&a, keep).unwrap();
    let e = Store::open(&a).err().expect("cut-short log must be refused");
    assert!(e.contains("cut short"), "{e}");
}

/// Not a test on its own: the child process for `kill_9_while_writing_loses_nothing_acknowledged`.
#[test]
#[ignore]
fn crash_writer() {
    let Ok(path) = std::env::var("PAYGUARD_CRASH_LOG") else { return };
    let mut s = Store::open_with(&path, opts(7)).unwrap();
    for i in 0.. {
        s.apply(&Command::Submit { supplier: 1 + i % 2, amount: 1 + i, now: 1_000 + i }).unwrap();
        println!("ACK {}", s.seq()); // printed only after apply returned: the line is on disk
    }
}

#[test]
fn kill_9_while_writing_loses_nothing_acknowledged() {
    let path = tmp();
    setup(&path);
    let exe = std::env::current_exe().unwrap();
    for round in 0..5u64 {
        let mut child = std::process::Command::new(&exe)
            .args(["--exact", "crash_writer", "--ignored", "--nocapture", "--test-threads=1"])
            .env("PAYGUARD_CRASH_LOG", &path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let acked = std::thread::spawn(move || {
            let mut last = 0u64;
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(n) = l.strip_prefix("ACK ") {
                    last = n.parse().unwrap();
                }
            }
            last
        });
        std::thread::sleep(std::time::Duration::from_millis(150 + 70 * round));
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        let last = acked.join().unwrap();
        assert!(last > 0, "round {round}: the writer acknowledged nothing");
        let s = Store::open(&path).unwrap();
        assert!(s.seq() >= last, "round {round}: acknowledged line {last} lost (log ends at {})", s.seq());
        let full = receipts(&s);
        drop(s);
        assert_eq!(receipts(&Store::open_with(&path, Options { full_replay: true, ..opts(0) }).unwrap()), full,
                   "round {round}: the snapshot start and the full replay disagree");
        assert!(verify(&path).is_ok());
    }
}

/// A child process being started holds a copy of every open file until it runs its program. Closing
/// a log must free it anyway, or a restart that happens then is refused as a second writer.
#[test]
fn a_closed_log_can_be_opened_again_while_other_processes_start() {
    let path = tmp();
    setup(&path);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let busy = std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    std::process::Command::new("true").current_dir("/").status().unwrap();
                }
            });
        }
        let busy = (0..3000).filter(|_| Store::open(&path).is_err()).count();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        busy
    });
    assert_eq!(busy, 0, "of 3000 restarts refused as a second writer");
}
