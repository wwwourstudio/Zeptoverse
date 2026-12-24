//! A late warning: a first payment to a new payee used to raise a "cancel it now" alert but no
//! hold, so it could settle before the alert reached anyone. Now every alert the advisor raises
//! comes with signed advice holding that transfer, in the same log write, and the alert says how
//! long is left to cancel. Runs the real server binary.
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeptoverse::{crypto::*, engine::*, wire::event_to_json};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn pk(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zvnotice-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Writes deployment.json with an advisor whose key is made by `zv keygen` (advisor.key).
fn deployment(d: &Path) -> Config {
    let out = Command::new(env!("CARGO_BIN_EXE_zv")).arg("keygen").arg("advisor").current_dir(d).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let adv = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let v = serde_json::json!({
        "salt": "8",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000"}, {"id": 222, "key": pk(&key(2)), "balance": 0},
                     {"id": 333, "key": pk(&key(5)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "advisor": {"id": 8000, "key": adv}, "maxAdvice": 50,
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 });
    std::fs::write(d.join("deployment.json"), v.to_string()).unwrap();
    serde_json::from_value::<Deployment>(v).unwrap().genesis().unwrap().cfg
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
    let alerts = d.join("alerts.jsonl");
    let child = Command::new(env!("CARGO_BIN_EXE_zeptoverse"))
        .args(["--deployment", d.join("deployment.json").to_str().unwrap(), "--log", d.join("z.log").to_str().unwrap(),
               "--listen", &format!("127.0.0.1:{port}"), "--advisor-key", d.join("advisor.key").to_str().unwrap(),
               // Never hold by score here, so the only hold is the new-payee one.
               "--advise-at", "1", "--alert-cmd", &format!("cat >> '{}'", alerts.display())])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let s = Server { child, url: format!("http://127.0.0.1:{port}") };
    let until = Instant::now() + Duration::from_secs(20);
    while ureq::get(format!("{}/health", s.url)).call().is_err() {
        assert!(Instant::now() < until, "the server didn't start");
        std::thread::sleep(Duration::from_millis(50));
    }
    s
}

fn post(s: &Server, ev: &Event<Sig>) -> (u16, serde_json::Value) {
    let r = ureq::post(format!("{}/v1/events", s.url)).config().http_status_as_error(false).build()
        .send(event_to_json(ev).to_string()).unwrap();
    let st = r.status().as_u16();
    (st, serde_json::from_str(&r.into_body().read_to_string().unwrap()).unwrap())
}

fn pay(cfg: &Config, payee: N, nonce: N) -> Event<Sig> {
    Event::Submit { payer: 111, payee, amount: 10, nonce, sig: sign(&key(1), &pay_msg(cfg, 111, payee, 10, nonce)) }
}

/// The alerts the command received so far.
fn alerts(d: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(d.join("alerts.jsonl")).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn a_payment_to_a_new_payee_is_held_until_its_warning_can_be_acted_on() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = dir("new-payee");
    let cfg = deployment(&d);
    let s = start(&d, &[]);
    // History: one payment to 222, settled.
    assert_eq!(post(&s, &pay(&cfg, 222, 1)).0, 200);
    let (st, v) = post(&s, &Event::Settle { id: 0 });
    assert_eq!(st, 200, "{v}");
    // A first payment to 333: a new payee.
    let (st, v) = post(&s, &pay(&cfg, 333, 2));
    assert_eq!(st, 200, "{v}");
    let id = 1;
    // Settling it now is refused: it is held, so the warning arrives first.
    let (st, v) = post(&s, &Event::Settle { id });
    assert_eq!(st, 422, "a warned payment settled before its warning could be read: {v}");
    // The alert arrives, says it's a new payee, and how long is left to cancel.
    let until = Instant::now() + Duration::from_secs(10);
    let al = loop {
        if let Some(a) = alerts(&d).into_iter().find(|a| a["id"] == id.to_string()) {
            break a;
        }
        assert!(Instant::now() < until, "no alert arrived");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(al["type"], "notice", "{al}");
    assert_eq!(al["heldUntil"], "50", "{al}");
    assert_eq!(al["ticksLeft"], "50", "{al}");
    let msg = al["message"].as_str().unwrap();
    assert!(msg.contains("50 ticks left to cancel"), "{msg}");
    // It isn't on the list of held payees: anyone could smear an address by paying it once.
    let mut r = ureq::get(format!("{}/v1/alerts?recent=1", s.url)).call().unwrap();
    assert_eq!(r.body_mut().read_to_string().unwrap(), r#"{"holds":[]}"#);
    // And cancelling works.
    let (st, v) = post(&s, &Event::Cancel { id, sig: sign(&key(1), &cancel_msg(&cfg, id)) });
    assert_eq!(st, 200, "{v}");
}

#[test]
fn notice_hold_sets_the_new_payee_hold_and_must_fit_max_advice() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = dir("notice-hold");
    let cfg = deployment(&d);
    let s = start(&d, &["--notice-hold", "7"]);
    assert_eq!(post(&s, &pay(&cfg, 222, 1)).0, 200);
    assert_eq!(post(&s, &Event::Settle { id: 0 }).0, 200);
    assert_eq!(post(&s, &pay(&cfg, 333, 2)).0, 200);
    let until = Instant::now() + Duration::from_secs(10);
    let al = loop {
        if let Some(a) = alerts(&d).into_iter().find(|a| a["id"] == "1") {
            break a;
        }
        assert!(Instant::now() < until, "no alert arrived");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(al["heldUntil"], "7", "{al}");
    drop(s);
    // Past maxAdvice (50): refused at start.
    let out = Command::new(env!("CARGO_BIN_EXE_zeptoverse"))
        .args(["--deployment", d.join("deployment.json").to_str().unwrap(), "--log", d.join("z2.log").to_str().unwrap(),
               "--listen", "127.0.0.1:0", "--advisor-key", d.join("advisor.key").to_str().unwrap(), "--notice-hold", "51"])
        .output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--notice-hold"), "{}", String::from_utf8_lossy(&out.stderr));
}
