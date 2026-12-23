//! Phone and webhook alerts, sent over post-quantum HTTPS. Used by the ledger server, and by
//! checkout and payguard.
//!
//! Each destination (a command, each webhook URL, an ntfy topic, Pushover) has its own thread and
//! a queue of 1,024: a slow or dead destination delays only itself, and a flood of alerts can't
//! start a flood of processes or connections. Past the bound, that destination's alerts are
//! dropped and counted. Each POST gets a 15 s timeout (from `pqtls::client`) and up to 3 tries.
//!
//! URLs must be `https://` (plain `http` only to localhost). With `pq_only`, an alert goes only over
//! X25519MLKEM768: a receiver that can't do it gets nothing, never a classical connection. Logs
//! name the host only, never the path, which may carry a secret (an ntfy topic, a webhook token).
//! Callers decide what goes in an alert; none of them sends a risk score.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

/// Where alerts go. Empty means nowhere.
#[derive(Clone, Debug, Default)]
pub struct AlertConfig {
    /// A shell command that gets each alert's JSON on stdin (30 s limit).
    pub cmd: Option<String>,
    /// HTTPS URLs that get each alert's JSON, POSTed.
    pub urls: Vec<String>,
    /// An ntfy topic URL: each alert becomes a push, priority "urgent" when urgent.
    pub ntfy: Option<String>,
    /// Pushover, as APP_TOKEN:USER_KEY: high priority when urgent.
    pub pushover: Option<String>,
    /// An extra root certificate (PEM) to trust, for a receiver behind a private CA.
    pub ca: Option<String>,
    /// Post-quantum key exchange only.
    pub pq_only: bool,
}

impl AlertConfig {
    pub fn is_empty(&self) -> bool {
        self.cmd.is_none() && self.urls.is_empty() && self.ntfy.is_none() && self.pushover.is_none()
    }
}

/// One alert. `json` goes verbatim to the command and to webhooks; ntfy and Pushover get
/// `title` and `message`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub urgent: bool,
    pub title: String,
    pub message: String,
    pub json: String,
}

enum Sink {
    Cmd(String),
    Json(ureq::Agent, String),
    Ntfy(ureq::Agent, String),
    Pushover(ureq::Agent, String, String),
}

impl Sink {
    fn name(&self) -> &'static str {
        match self { Sink::Cmd(_) => "alert command", Sink::Json(..) => "alert URL", Sink::Ntfy(..) => "ntfy topic", Sink::Pushover(..) => "Pushover" }
    }
}

/// The running alert threads.
pub struct Alerts {
    source: &'static str,
    sinks: Vec<(&'static str, SyncSender<Arc<Alert>>)>,
    dropped: AtomicU64,
}

impl Alerts {
    /// Checks the configuration and starts one thread per destination. `source` prefixes log lines
    /// (e.g. "payguard").
    pub fn start(source: &'static str, cfg: &AlertConfig) -> Result<Alerts, String> {
        for u in cfg.urls.iter().chain(&cfg.ntfy) {
            crate::pqtls::check_url(u)?;
        }
        let pushover = match &cfg.pushover {
            None => None,
            Some(p) => {
                let (t, u) = p.split_once(':').ok_or("Pushover must be APP_TOKEN:USER_KEY")?;
                Some((t.to_string(), u.to_string()))
            }
        };
        let wants_http = !cfg.urls.is_empty() || cfg.ntfy.is_some() || pushover.is_some();
        let http = if wants_http { Some(crate::pqtls::client(cfg.pq_only, cfg.ca.as_deref())?) } else { None };
        let mut sinks: Vec<Sink> = cfg.cmd.iter().map(|c| Sink::Cmd(c.clone())).collect();
        if let Some(agent) = &http {
            sinks.extend(cfg.urls.iter().map(|u| Sink::Json(agent.clone(), u.clone())));
            sinks.extend(cfg.ntfy.iter().map(|u| Sink::Ntfy(agent.clone(), u.clone())));
            sinks.extend(pushover.map(|(t, u)| Sink::Pushover(agent.clone(), t, u)));
        }
        Ok(Alerts { source, sinks: sinks.into_iter().map(|s| spawn(source, s)).collect(), dropped: AtomicU64::new(0) })
    }

    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    /// Queues an alert for every destination; never blocks. Returns how many destinations were
    /// too far behind to take it.
    pub fn raise(&self, a: Alert) -> usize {
        let a = Arc::new(a);
        let mut behind = 0;
        for (name, tx) in &self.sinks {
            if tx.try_send(a.clone()).is_err() {
                behind += 1;
                let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                eprintln!("{}: alerts to the {name} are behind; {n} alert(s) dropped there", self.source);
            }
        }
        behind
    }

    /// Alerts dropped so far because a destination was behind.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

fn spawn(source: &'static str, sink: Sink) -> (&'static str, SyncSender<Arc<Alert>>) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Arc<Alert>>(1024);
    let name = sink.name();
    std::thread::spawn(move || {
        for a in rx {
            match &sink {
                Sink::Cmd(cmd) => run_cmd(source, cmd, &a.json),
                Sink::Json(agent, url) => deliver(source, url, || agent.post(url).header("content-type", "application/json").send(a.json.as_bytes())),
                Sink::Ntfy(agent, url) => deliver(source, url, || agent.post(url)
                    .header("Title", a.title.as_str())
                    .header("Priority", if a.urgent { "urgent" } else { "default" })
                    .header("Tags", if a.urgent { "rotating_light" } else { "information_source" })
                    .send(a.message.as_bytes())),
                Sink::Pushover(agent, token, user) => {
                    let url = "https://api.pushover.net/1/messages.json";
                    deliver(source, url, || agent.post(url).send_form([
                        ("token", token.as_str()), ("user", user.as_str()), ("title", a.title.as_str()),
                        ("message", a.message.as_str()), ("priority", if a.urgent { "1" } else { "0" }),
                    ]))
                }
            }
        }
    });
    (name, tx)
}

/// POSTs with up to 3 tries (1 s, then 2 s apart) on a network error or a 5xx.
fn deliver(source: &str, url: &str, send: impl Fn() -> Result<ureq::http::Response<ureq::Body>, ureq::Error>) {
    let host = url.split('/').take(3).collect::<Vec<_>>().join("/");
    for attempt in 0..3u32 {
        match send() {
            Ok(r) if r.status().is_success() => return,
            Ok(r) if r.status().is_client_error() => {
                eprintln!("{source}: alert to {host}/… refused: HTTP {}", r.status());
                return;
            }
            Ok(r) => eprintln!("{source}: alert to {host}/…: HTTP {} (try {})", r.status(), attempt + 1),
            Err(e) => eprintln!("{source}: alert to {host}/… failed: {e} (try {})", attempt + 1),
        }
        std::thread::sleep(std::time::Duration::from_secs(1 << attempt));
    }
}

fn run_cmd(source: &str, cmd: &str, line: &str) {
    use std::io::Write;
    match std::process::Command::new("sh").arg("-c").arg(cmd).stdin(std::process::Stdio::piped()).spawn() {
        Ok(mut c) => {
            if let Some(mut i) = c.stdin.take() {
                let _ = i.write_all(line.as_bytes()).and_then(|_| i.write_all(b"\n"));
            }
            let start = std::time::Instant::now();
            loop {
                match c.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if start.elapsed() > std::time::Duration::from_secs(30) => {
                        eprintln!("{source}: alert command took over 30 s; stopped it");
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
        }
        Err(e) => eprintln!("{source}: alert command failed: {e}"),
    }
}
