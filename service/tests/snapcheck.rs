//! A snapshot is trusted like the disk it's on, so a start from one is checked before the server
//! accepts anything: against a `--checkpoint SEQ:HASH:STATEHASH` for exactly that event, or else by
//! replaying the log from genesis (events and balance reads get 503 meanwhile). A snapshot that
//! can't be checked (early segments archived) refuses to start unless `--trust-snapshot`.
//! These tests run the real server binary.
use ed25519_dalek::SigningKey;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeptoverse::{crypto::*, engine::*, journal::{state_hash, Checkpoint, Journal, Snapshot}, wire::event_to_json};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment_json() -> serde_json::Value {
    serde_json::json!({
        "salt": "5",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })
}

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
    let d = std::env::temp_dir().join(format!("zvsnap-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn log(d: &Path) -> String { d.join("z.log").to_str().unwrap().to_string() }

/// A log of `upto` events with a snapshot at `snap_at` (by rotating there if `rotate`). Returns
/// the checkpoint at the end, and SEQ:HASH:STATEHASH at the snapshot.
fn build(d: &Path, upto: u64, snap_at: u64, rotate: bool) -> (String, String) {
    std::fs::write(d.join("deployment.json"), deployment_json().to_string()).unwrap();
    let dep: Deployment = serde_json::from_value(deployment_json()).unwrap();
    let auth = dep.auth().unwrap();
    let mut s = dep.genesis().unwrap();
    let mut j = Journal::open(&log(d), &mut s, &auth).unwrap();
    let cfg = s.cfg.clone();
    let mut at_snap = String::new();
    while j.seq < upto {
        let ev = event(&cfg, j.seq + 1);
        assert!(s.apply(&auth, &ev));
        j.append(&ev).unwrap();
        if j.seq == snap_at {
            if rotate {
                j.rotate(&s).unwrap();
            } else {
                Snapshot::write(&format!("{}.snap", log(d)), j.seq, j.head(), &s).unwrap();
            }
            at_snap = format!("{}:{}", j.checkpoint(), state_hash(&s));
        }
    }
    (j.checkpoint(), at_snap)
}

/// Moves `amount` from 222 to 111 inside the snapshot (the total stays the same) and recomputes
/// its content hash, as someone with write access to the disk could.
fn tamper(d: &Path, amount: u128) {
    let path = d.join("z.log.snap");
    let text = std::fs::read_to_string(&path).unwrap();
    let (meta, body) = text.split_once('\n').unwrap();
    let a = body.find("\"bal\":{").unwrap();
    let end = a + body[a..].find('}').unwrap();
    let mut bal: std::collections::BTreeMap<String, u128> = serde_json::from_str(&body[a + 6..=end]).unwrap();
    *bal.get_mut("111").unwrap() += amount;
    *bal.get_mut("222").unwrap() -= amount;
    let new_bal = format!("{{{}}}", bal.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect::<Vec<_>>().join(","));
    let body = format!("{}{}{}", &body[..a + 6], new_bal, &body[end + 1..]);
    let old_hash = meta.split("\"state_hash\":\"").nth(1).unwrap().split('"').next().unwrap();
    let meta = meta.replace(old_hash, blake3::hash(body.as_bytes()).to_hex().as_str());
    std::fs::write(&path, format!("{meta}\n{body}")).unwrap();
}

struct Server {
    child: std::process::Child,
    url: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(d: &Path, extra: &[&str], env: &[(&str, &str)]) -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let child = Command::new(env!("CARGO_BIN_EXE_zeptoverse"))
        .args(["--deployment", d.join("deployment.json").to_str().unwrap(), "--log", &log(d),
               "--listen", &format!("127.0.0.1:{port}"), "--snapshot-every", "0"])
        .args(extra)
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Server { child, url: format!("http://127.0.0.1:{port}") }
}

/// Waits up to `secs` for the server to exit; returns its exit code and everything it printed.
fn exit_within(s: &mut Server, secs: u64) -> Option<(i32, String)> {
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(st) = s.child.try_wait().unwrap() {
            let mut err = String::new();
            s.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            return Some((st.code().unwrap_or(-1), err));
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// GET or POST; returns (status, body as JSON). None while the server isn't listening yet.
fn call(s: &Server, path: &str, body: Option<String>) -> Option<(u16, serde_json::Value)> {
    let url = format!("{}{path}", s.url);
    let r = match body {
        None => ureq::get(url).config().http_status_as_error(false).build().call(),
        Some(b) => ureq::post(url).config().http_status_as_error(false).build().send(b),
    }
    .ok()?;
    let status = r.status().as_u16();
    Some((status, serde_json::from_str(&r.into_body().read_to_string().ok()?).ok()?))
}

fn wait_up(s: &mut Server) {
    let until = Instant::now() + Duration::from_secs(20);
    while call(s, "/health", None).is_none() {
        assert!(exit_within(s, 0).is_none(), "the server exited: {:?}", exit_within(s, 0));
        assert!(Instant::now() < until, "the server didn't start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pay(nonce: u128) -> String {
    let cfg = serde_json::from_value::<Deployment>(deployment_json()).unwrap().genesis().unwrap().cfg;
    event_to_json(&Event::Submit { payer: 111, payee: 222, amount: 1, nonce, sig: sign(&key(1), &pay_msg(&cfg, 111, 222, 1, nonce)) }).to_string()
}

/// These tests start servers and open logs in one process. A server started at the moment another
/// test holds a log open inherits that file (and its lock) until it execs, so a reopen there could
/// see "locked by another zeptoverse". One test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> { SERIAL.lock().unwrap_or_else(|e| e.into_inner()) }

#[test]
fn an_edited_snapshot_is_refused_by_the_replay_before_any_event() {
    let _g = serial();
    let d = dir("edited");
    let (cp, _) = build(&d, 40, 30, false);
    tamper(&d, 50);
    let mut s = spawn(&d, &["--checkpoint", &cp], &[]);
    let (code, err) = exit_within(&mut s, 30).expect("the server kept running on an edited snapshot");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("the snapshot at event 30 does not match the log"), "{err}");
    assert!(err.contains("No event was accepted"), "{err}");
}

#[test]
fn an_edited_snapshot_is_refused_by_its_state_checkpoint() {
    let _g = serial();
    let d = dir("edited-pinned");
    let (_, at_snap) = build(&d, 40, 30, false);
    tamper(&d, 50);
    let mut s = spawn(&d, &["--checkpoint", &at_snap], &[]);
    let (code, err) = exit_within(&mut s, 30).expect("the server started on an edited snapshot");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("the state at event 30"), "{err}");
}

#[test]
fn an_honest_snapshot_with_its_state_checkpoint_starts_without_replaying() {
    let _g = serial();
    let d = dir("pinned");
    let (_, at_snap) = build(&d, 40, 30, false);
    let mut s = spawn(&d, &["--checkpoint", &at_snap], &[]);
    wait_up(&mut s);
    let (_, h) = call(&s, "/health", None).unwrap();
    assert_eq!(h["snapshotCheck"], "passed: matches the state checkpoint for event 30", "{h}");
    let (st, v) = call(&s, "/v1/events", Some(pay(21))).unwrap();
    assert_eq!(st, 200, "{v}");
}

#[test]
fn nothing_is_accepted_or_read_while_checking() {
    let _g = serial();
    let d = dir("checking");
    let (cp, _) = build(&d, 40, 30, false);
    let mut s = spawn(&d, &["--checkpoint", &cp], &[("ZEPTOVERSE_TEST_SLOW_SNAPSHOT_CHECK_MS", "3000")]);
    wait_up(&mut s);
    let (_, h) = call(&s, "/health", None).unwrap();
    assert_eq!(h["snapshotCheck"], "checking", "{h}");
    assert_eq!(h["ok"], false, "{h}");
    let (st, v) = call(&s, "/v1/events", Some(pay(21))).unwrap();
    assert_eq!(st, 503, "an event was taken while checking: {v}");
    assert!(v["error"].as_str().unwrap().starts_with("checking"), "{v}");
    assert_eq!(call(&s, "/v1/accounts/111", None).unwrap().0, 503);
    assert_eq!(call(&s, "/v1/state", None).unwrap().0, 503);
    // Then the check passes and the same event goes through.
    let until = Instant::now() + Duration::from_secs(30);
    while call(&s, "/health", None).unwrap().1["snapshotCheck"] != "passed" {
        assert!(Instant::now() < until, "the check never finished");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(call(&s, "/health", None).unwrap().1["ok"], true);
    let (st, v) = call(&s, "/v1/events", Some(pay(21))).unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(call(&s, "/v1/accounts/111", None).unwrap().0, 200);
}

#[test]
fn archived_segments_need_a_state_checkpoint_or_trust_snapshot() {
    let _g = serial();
    let d = dir("archived");
    let (_, at_snap) = build(&d, 40, 30, true);
    for e in std::fs::read_dir(&d).unwrap().flatten() {
        if e.file_name().to_string_lossy().contains(".seg.") {
            std::fs::remove_file(e.path()).unwrap(); // archived off the machine
        }
    }
    // Neither: refused, saying what is needed.
    let mut s = spawn(&d, &[], &[]);
    let (code, err) = exit_within(&mut s, 30).expect("started on a snapshot nobody could check");
    assert_ne!(code, 0);
    assert!(err.contains("can't be checked") && err.contains("--trust-snapshot") && err.contains("--checkpoint 30:HASH:STATEHASH"), "{err}");
    drop(s);
    // Its state checkpoint: starts, checked.
    let mut s = spawn(&d, &["--checkpoint", &at_snap], &[]);
    wait_up(&mut s);
    assert_eq!(call(&s, "/health", None).unwrap().1["snapshotCheck"], "passed: matches the state checkpoint for event 30");
    drop(s);
    // --trust-snapshot: starts, and says so in /health.
    let mut s = spawn(&d, &["--trust-snapshot"], &[]);
    wait_up(&mut s);
    let (_, h) = call(&s, "/health", None).unwrap();
    assert_eq!(h["trustSnapshot"], true, "{h}");
    assert!(h["snapshotCheck"].as_str().unwrap().starts_with("trusted, not checked"), "{h}");
}

#[test]
fn health_reports_a_state_checkpoint_that_a_restart_accepts() {
    let _g = serial();
    let d = dir("health");
    let (cp, _) = build(&d, 40, 0, false);
    let mut s = spawn(&d, &[], &[]);
    wait_up(&mut s);
    let h = call(&s, "/health", None).unwrap().1;
    let scp = h["stateCheckpoint"].as_str().unwrap().to_string();
    assert!(scp.starts_with(&cp), "{h}");
    drop(s);
    let mut s = spawn(&d, &["--checkpoint", &scp], &[]);
    wait_up(&mut s);
}

#[test]
fn a_state_checkpoint_is_enforced() {
    let _g = serial();
    let d = dir("statecp");
    let (cp, _) = build(&d, 40, 0, false);
    let dep: Deployment = serde_json::from_value(deployment_json()).unwrap();
    let auth = dep.auth().unwrap();
    let mut st = dep.genesis().unwrap();
    drop(Journal::open(&log(&d), &mut st, &auth).unwrap_or_else(|e| panic!("reopening the log: {e}")));
    let c: Checkpoint = format!("{cp}:{}", state_hash(&st)).parse().unwrap();
    assert_eq!(c.state.as_deref(), Some(state_hash(&st).as_str()));
    let mut s2 = dep.genesis().unwrap();
    Journal::open_checked(&log(&d), &mut s2, &auth, &[c]).unwrap_or_else(|e| panic!("good state checkpoint refused: {e}"));
    let bad: Checkpoint = format!("{cp}:{}", "ab".repeat(32)).parse().unwrap();
    let mut s3 = dep.genesis().unwrap();
    let e = Journal::open_checked(&log(&d), &mut s3, &auth, &[bad]).err().unwrap();
    assert!(e.contains("state at event 40"), "{e}");
    let mut s = spawn(&d, &["--checkpoint", &format!("{cp}:{}", "ab".repeat(32))], &[]);
    let (code, err) = exit_within(&mut s, 30).expect("server started with a wrong state checkpoint");
    assert_ne!(code, 0);
    assert!(err.contains("state at event 40"), "{err}");
}
