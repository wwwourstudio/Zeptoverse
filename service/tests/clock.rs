//! `--tick-unit`: one bad clock value used to be permanent (a tick of 2^128-1 or one in
//! milliseconds froze every hold and blocked every correct tick after it). With the flag, the
//! server refuses a client's tick more than 2 units ahead of the machine's clock. Replaying a log
//! (or copying one as a standby) never applies the check: what is in the log already happened.
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeptoverse::{crypto::*, engine::*, journal::Journal, wire::event_to_json};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn deployment_json() -> serde_json::Value {
    serde_json::json!({
        "salt": "6",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000"}, {"id": 222, "key": pk(&key(2)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 })
}

fn cfg() -> Config {
    let d: Deployment = serde_json::from_value(deployment_json()).unwrap();
    d.genesis().unwrap().cfg
}

fn tick(time: N) -> Event<Sig> { Event::Tick { time, sig: sign(&key(8), &tick_msg(&cfg(), time)) } }

fn now_secs() -> u128 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u128 }

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zvclock-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("deployment.json"), deployment_json().to_string()).unwrap();
    d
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

fn start(d: &Path, extra: &[&str]) -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let child = Command::new(env!("CARGO_BIN_EXE_zeptoverse"))
        .args(["--deployment", d.join("deployment.json").to_str().unwrap(), "--log", d.join("z.log").to_str().unwrap(),
               "--listen", &format!("127.0.0.1:{port}")])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut s = Server { child, url: format!("http://127.0.0.1:{port}") };
    let until = Instant::now() + Duration::from_secs(20);
    while ureq::get(format!("{}/health", s.url)).call().is_err() {
        assert!(s.child.try_wait().unwrap().is_none(), "the server exited on start");
        assert!(Instant::now() < until, "the server didn't start");
        std::thread::sleep(Duration::from_millis(50));
    }
    s
}

/// Posts an event; returns (applied, the whole answer).
fn post(s: &Server, ev: &Event<Sig>) -> (bool, serde_json::Value) {
    let r = ureq::post(format!("{}/v1/events", s.url)).config().http_status_as_error(false).build()
        .send(event_to_json(ev).to_string()).unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.into_body().read_to_string().unwrap()).unwrap();
    (v["applied"] == true, v)
}


/// These tests start servers and open logs in one process. A server started at the moment another
/// test holds a log open inherits that file (and its lock) until it execs, so a reopen there could
/// see "locked by another zeptoverse". One test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> { SERIAL.lock().unwrap_or_else(|e| e.into_inner()) }

#[test]
fn the_maximum_tick_is_refused() {
    let _g = serial();
    let d = dir("max");
    let s = start(&d, &["--tick-unit", "seconds"]);
    let (ok, v) = post(&s, &tick(u128::MAX));
    assert!(!ok, "{v}");
    assert!(v["reason"].as_str().unwrap().contains("ahead of this machine's clock"), "{v}");
    // The clock still works afterwards.
    let (ok, v) = post(&s, &tick(now_secs()));
    assert!(ok, "{v}");
}

#[test]
fn a_tick_in_milliseconds_is_refused_and_seconds_work() {
    let _g = serial();
    let d = dir("ms");
    let s = start(&d, &["--tick-unit", "seconds"]);
    let (ok, v) = post(&s, &tick(now_secs() * 1000));
    assert!(!ok, "{v}");
    let (ok, v) = post(&s, &tick(now_secs() + 2));
    assert!(ok, "2 units ahead is allowed: {v}");
    let (ok, v) = post(&s, &tick(now_secs() + 60));
    assert!(!ok, "a minute ahead is not: {v}");
}

#[test]
fn minutes() {
    let _g = serial();
    let d = dir("min");
    let s = start(&d, &["--tick-unit", "minutes"]);
    let (ok, v) = post(&s, &tick(now_secs()));
    assert!(!ok, "seconds where minutes are expected: {v}");
    let (ok, v) = post(&s, &tick(now_secs() / 60 + 1));
    assert!(ok, "{v}");
}

#[test]
fn an_old_log_with_a_huge_tick_still_replays() {
    let _g = serial();
    let d = dir("replay");
    let dep: Deployment = serde_json::from_value(deployment_json()).unwrap();
    let auth = dep.auth().unwrap();
    let mut st = dep.genesis().unwrap();
    let mut j = Journal::open(d.join("z.log").to_str().unwrap(), &mut st, &auth).unwrap();
    let ev = tick(u128::MAX);
    assert!(st.apply(&auth, &ev));
    j.append(&ev).unwrap();
    drop(j);
    let s = start(&d, &["--tick-unit", "seconds"]);
    let h: serde_json::Value = serde_json::from_str(&ureq::get(format!("{}/health", s.url)).call().unwrap().into_body().read_to_string().unwrap()).unwrap();
    assert_eq!(h["seq"], 1, "{h}");
    assert_eq!(h["ok"], true, "{h}");
}
