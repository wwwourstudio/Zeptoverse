//! zeptoverse — the HTTP service.
//!
//! One process, one deployment, one log. Events are applied one at a time through the proved
//! step function; an accepted event is fsync'd to the hash-chained log before the reply.

use axum::{
    extract::{DefaultBodyLimit, Path, State as AxState},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use zeptoverse::{
    crypto::{Deployment, Ed25519Auth, Sig},
    engine::{Event, State, N},
    journal::{Checkpoint, Journal},
    wire::event_from_json,
};

/// What one unit of the deployment's clock is, for `--tick-unit`.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum TickUnit {
    Seconds,
    Minutes,
}

impl TickUnit {
    fn seconds(self) -> u64 {
        match self {
            TickUnit::Seconds => 1,
            TickUnit::Minutes => 60,
        }
    }
    fn name(self) -> &'static str {
        match self {
            TickUnit::Seconds => "seconds",
            TickUnit::Minutes => "minutes",
        }
    }
}

#[derive(Parser)]
#[command(version, about = "Zeptoverse: the formally verified money state machine, as a service")]
struct Args {
    /// Deployment file (accounts, keys, approvers, clock key, limits)
    #[arg(long, default_value = "deployment.json")]
    deployment: String,
    /// Event log (created if missing; replayed on start)
    #[arg(long, default_value = "zeptoverse.log")]
    log: String,
    /// Address to listen on
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// What the clock's ticks count (Unix time in seconds, or in minutes). With it, a tick sent to
    /// this server more than 2 units ahead of this machine's clock is refused: one tick of 2^128-1,
    /// or one in milliseconds, would otherwise stop every hold from ever ending and block every
    /// correct tick after it. Replaying a log and copying one as a standby don't apply the check.
    #[arg(long, value_enum)]
    tick_unit: Option<TickUnit>,
    /// SEQ:HASH the log must still contain (repeatable). Keep the latest from /health somewhere
    /// the server can't write; a log cut short or rewritten then refuses to start. SEQ:HASH:STATEHASH
    /// (/health's `stateCheckpoint`) also pins the state there, so an edited snapshot is refused.
    #[arg(long = "checkpoint")]
    checkpoints: Vec<Checkpoint>,
    /// Web origin allowed to call this server from a browser (repeatable), e.g.
    /// https://gathered.ai.studio. Without it, browsers on other sites are refused (no CORS).
    #[arg(long = "cors-origin")]
    cors_origins: Vec<String>,
    /// The risk advisor's secret key (the deployment's `advisor`). With it, the server scores every
    /// new transfer with the advisor's neural net and holds a risky one for `maxAdvice` ticks
    /// before anyone can settle it, then raises an alert. The advisor can only delay (proved).
    #[arg(long)]
    advisor_key: Option<String>,
    /// Score at or above which the advisor holds a transfer (default: the model's own threshold,
    /// set for about 1% false alarms on its training data).
    #[arg(long)]
    advise_at: Option<f64>,
    /// How long (ticks) the advisor holds a payment to a payee its payer has never paid, so its
    /// "new payee" warning arrives before it can settle. Default: the deployment's maxAdvice.
    #[arg(long)]
    notice_hold: Option<u128>,
    /// Shell command run for each alert, with the alert JSON on its stdin (e.g. a script that
    /// pushes it to the owner's phone). Alerts also stream at GET /v1/alerts.
    #[arg(long)]
    alert_cmd: Option<String>,
    /// HTTPS URL that gets each alert as JSON (POST). Repeat for several. Plain http only to localhost.
    #[arg(long = "alert-url")]
    alert_urls: Vec<String>,
    /// An ntfy topic URL (e.g. https://ntfy.sh/your-secret-topic): each alert becomes a phone push,
    /// "urgent" for a held transfer, "default" for a heads-up.
    #[arg(long)]
    alert_ntfy: Option<String>,
    /// Pushover as APP_TOKEN:USER_KEY: each alert becomes a phone push (high priority if held).
    #[arg(long)]
    alert_pushover: Option<String>,
    /// Extra root certificate (PEM) to trust for the alert URLs, e.g. a private CA.
    #[arg(long)]
    alert_ca: Option<String>,
    /// Serve HTTPS with this certificate chain (PEM). Needs --tls-key. Key exchange is post-quantum
    /// hybrid X25519MLKEM768 first.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<String>,
    /// Private key (PEM) for --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<String>,
    /// Post-quantum only: the listener (with --tls-cert) and every outgoing HTTPS call accept
    /// X25519MLKEM768 over TLS 1.3 and nothing else. A peer that can't is refused, never downgraded.
    #[arg(long)]
    pq_only: bool,
    /// Settled transfers kept in memory (the log keeps them all). 0 keeps every one.
    #[arg(long, default_value_t = 1_000_000)]
    keep_settled: usize,
    /// Save a snapshot (LOG.snap) every this many events, so a restart re-checks signatures only
    /// for events after it. 0 turns snapshots off.
    #[arg(long, default_value_t = 100_000)]
    snapshot_every: u64,
    /// Start from a snapshot even when it can't be checked: the log's early segments are archived
    /// and no `--checkpoint SEQ:HASH:STATEHASH` for the snapshot's event was given. Shown in /health.
    #[arg(long)]
    trust_snapshot: bool,
    /// Ignore any snapshot and re-check every event since genesis.
    #[arg(long)]
    full_replay: bool,
    /// Seal the log every this many events: LOG becomes the read-only segment
    /// LOG.seg.<first>-<last>, a snapshot of the state there is saved as LOG.base.snap (and
    /// LOG.snap), and a new LOG continues the hash chain. Sealed segments can then be archived
    /// (see the README). 0 (the default) never rotates.
    #[arg(long, default_value_t = 0)]
    rotate_every: u64,
    /// Serve this server's log to standbys at GET /v1/log, to callers that present this token
    /// (a file holding at least 32 random characters) as `Authorization: Bearer`. Without it,
    /// the log isn't served.
    #[arg(long)]
    replication_token: Option<String>,
    /// Run as a standby of the leader at this URL (https://, or http:// to localhost): copy its log
    /// as it grows, checking the hash chain and re-applying every event through the proved step
    /// function (every signature re-checked), serve reads, refuse writes, until promoted.
    #[arg(long, requires = "follow_token")]
    follow: Option<String>,
    /// File holding the leader's --replication-token.
    #[arg(long, requires = "follow")]
    follow_token: Option<String>,
    /// Extra root certificate (PEM) to trust for the leader, e.g. a private CA.
    #[arg(long, requires = "follow")]
    follow_ca: Option<String>,
    /// Allow POST /v1/promote with this token (a file, as for --replication-token) to turn a
    /// standby into the leader. SIGUSR1 to the process does the same. Fence the old leader first.
    #[arg(long)]
    admin_token: Option<String>,
}

/// The advisor running inside the server: it must see a transfer before anyone can settle it.
struct Advisor {
    key: ed25519_dalek::SigningKey,
    threshold: f64,
    addr: std::collections::BTreeMap<N, String>,
    /// Each payer's newest settled transfers (kept here, so a busy ledger stays fast and quiet
    /// payers keep their history).
    history: zeptoverse::risk::History,
    alerts: tokio::sync::broadcast::Sender<String>,
    /// One bounded queue and one thread per destination (the command, each URL, ntfy, Pushover):
    /// a slow or dead destination delays only itself, and a flood of alerts can't start a flood
    /// of processes or connections. Past the bound, that destination's alerts are dropped and counted.
    sinks: Vec<(&'static str, std::sync::mpsc::SyncSender<String>)>,
    dropped: std::sync::atomic::AtomicU64,
    /// Ticks a new-payee warning holds its transfer (--notice-hold).
    notice_hold: N,
    /// Seconds per tick, if known (--tick-unit), to say "about N minutes" in alerts.
    tick_secs: Option<u64>,
}

/// Largest number of approvals one event may carry (approver sets are small).
const MAX_APPROVALS: usize = 32;
/// Most live alert streams at once.
const MAX_ALERT_STREAMS: usize = 1024;

struct Node {
    state: State<Sig>,
    auth: Arc<Ed25519Auth>,
    journal: Journal,
    advisor: Option<Advisor>,
    /// The leader's URL while this server is a standby. Checked and cleared under the node lock,
    /// so after a promotion no copied event can land, and before it no client event can.
    standby: Option<String>,
}

/// What the advisor decided about one new transfer.
enum Verdict {
    /// Held: the advice event (already applied to the state, not yet journaled) and the alert.
    /// Every alert comes with a hold, so it can be acted on before the transfer settles.
    Hold(Box<Event<Sig>>, Value),
    Fine,
}

/// "N ticks left to cancel", and in minutes or seconds when the tick length is known.
fn time_left(left: N, tick_secs: Option<u64>) -> String {
    let ticks = format!("{left} tick{} left to cancel", if left == 1 { "" } else { "s" });
    match tick_secs {
        Some(t) => {
            let secs = left.saturating_mul(N::from(t));
            if secs >= 120 { format!("{ticks} (about {} minutes)", secs / 60) } else { format!("{ticks} (about {secs} seconds)") }
        }
        None => ticks,
    }
}

/// Runs the advisor on newly queued transfer `id`. The model is advisory: whatever it says, the
/// engine's own rules decide what the advice may do.
fn assess(state: &mut State<Sig>, auth: &Ed25519Auth, adv: &Advisor, id: N) -> Verdict {
    let Some(e) = state.queue.get(id).cloned() else { return Verdict::Fine };
    let Some(ctx) = zeptoverse::risk::context(state, &adv.addr, id, &adv.history.of(e.payer)) else { return Verdict::Fine };
    let f = zeptoverse::risk::features(&ctx);
    let (kind, extra) = if zeptoverse::risk::should_advise(&f, adv.threshold) {
        ("hold", state.cfg.max_advice)
    } else if !ctx.history.is_empty() && !zeptoverse::risk::paid_before(&ctx) {
        // Not risky by score, but money to an address this payer has never paid is worth a
        // warning (a patient thief who warms an address up slowly looks normal to any model, not
        // to the owner), and a warning is only worth something if it can arrive before the
        // money moves: so it is held too, for --notice-hold ticks.
        ("notice", adv.notice_hold)
    } else {
        return Verdict::Fine;
    };
    let ev = Event::Advise { id, extra, sig: zeptoverse::crypto::sign(&adv.key, &zeptoverse::engine::advise_msg(&state.cfg, id, extra)) };
    if !state.apply(auth, &ev) {
        eprintln!("zeptoverse: advisor: advice for transfer {id} refused ({})", state.explain(auth, &ev));
        return Verdict::Fine;
    }
    let held = state.advice_hold(id);
    let settles = e.submitted_at.saturating_add(e.hold);
    let cancel_by = held.max(settles);
    let left = time_left(cancel_by.saturating_sub(state.now), adv.tick_secs);
    let message = if kind == "hold" {
        format!("DON'T TRUST THIS TRANSFER until you've checked it. Transfer {id} of {} is held until time {cancel_by}: {left}. \
                 If you didn't make it, cancel it now.", e.amount)
    } else {
        format!("New payee: transfer {id} of {} goes to an address you've never paid. It is held until time {cancel_by}: {left}. \
                 If you didn't make it, cancel it now.", e.amount)
    };
    // No score in the alert: the stream is public, and scores would teach a thief the boundary.
    let mut alert = json!({
        "type": kind, "id": s(id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
        "heldUntil": s(held), "settlesAt": s(settles), "cancelBy": s(cancel_by),
        "ticksLeft": s(cancel_by.saturating_sub(state.now)), "now": s(state.now), "message": message,
    });
    if kind == "hold" {
        alert["reasons"] = json!(zeptoverse::risk::reasons(&ctx, &f));
    }
    Verdict::Hold(Box::new(ev), alert)
}

/// Sends an alert to the live streams and the alert command. Only after it is on disk.
fn raise(adv: &Advisor, alert: &Value) {
    let line = alert.to_string();
    let _ = adv.alerts.send(line.clone());
    for (name, tx) in &adv.sinks {
        if tx.try_send(line.clone()).is_err() {
            let n = adv.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!("zeptoverse: alerts to the {name} are behind; {n} alert(s) dropped there (still on GET /v1/alerts)");
        }
    }
}

/// One place alerts go besides GET /v1/alerts.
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

/// Starts the thread for one destination. Priority comes from the advisor's verdict: a held
/// transfer is urgent, a heads-up is normal. No score ever leaves the server.
fn spawn_sink(sink: Sink) -> (&'static str, std::sync::mpsc::SyncSender<String>) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1024);
    let name = sink.name();
    std::thread::spawn(move || {
        for line in rx {
            let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            let held = v["type"] == "hold";
            let msg = v["message"].as_str().unwrap_or("Zeptoverse alert");
            let title = if held { "DON'T TRUST: transfer held" } else { "Zeptoverse: new payee" };
            match &sink {
                Sink::Cmd(cmd) => run_alert_cmd(cmd, &line),
                Sink::Json(agent, url) => deliver(url, || agent.post(url).header("content-type", "application/json").send(line.as_bytes())),
                Sink::Ntfy(agent, url) => deliver(url, || agent.post(url)
                    .header("Title", title)
                    .header("Priority", if held { "urgent" } else { "default" })
                    .header("Tags", if held { "rotating_light" } else { "information_source" })
                    .send(msg.as_bytes())),
                Sink::Pushover(agent, token, user) => {
                    let url = "https://api.pushover.net/1/messages.json";
                    deliver(url, || agent.post(url).send_form([
                        ("token", token.as_str()), ("user", user.as_str()), ("title", title),
                        ("message", msg), ("priority", if held { "1" } else { "0" }),
                    ]))
                }
            }
        }
    });
    (name, tx)
}

/// POSTs with up to 3 tries (1 s, then 2 s apart) on a network error or a 5xx. URLs are logged
/// without their path, which may carry a secret (an ntfy topic, a webhook token).
fn deliver(url: &str, send: impl Fn() -> Result<ureq::http::Response<ureq::Body>, ureq::Error>) {
    let host = url.split('/').take(3).collect::<Vec<_>>().join("/");
    for attempt in 0..3u32 {
        match send() {
            Ok(r) if r.status().is_success() => return,
            Ok(r) if r.status().is_client_error() => {
                eprintln!("zeptoverse: alert to {host}/… refused: HTTP {}", r.status());
                return;
            }
            Ok(r) => eprintln!("zeptoverse: alert to {host}/…: HTTP {} (try {})", r.status(), attempt + 1),
            Err(e) => eprintln!("zeptoverse: alert to {host}/… failed: {e} (try {})", attempt + 1),
        }
        std::thread::sleep(std::time::Duration::from_secs(1 << attempt));
    }
}

fn run_alert_cmd(cmd: &str, line: &str) {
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
                        eprintln!("zeptoverse: alert command took over 30 s; stopped it");
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
        }
        Err(e) => eprintln!("zeptoverse: alert command failed: {e}"),
    }
}

/// Group commit: events are applied and chained in order under the node lock, then written with
/// one write and one fsync per batch. A request is answered only after the bytes holding its
/// event are on disk, so an acknowledgement still means durable. There's no writer thread: a
/// waiting request that finds no write in progress writes everything staged so far itself (the
/// leader), so a lone client pays no hand-off, and many clients share each fsync.
struct Commit {
    s: Mutex<CommitState>,
    cv: std::sync::Condvar,
    file: Mutex<std::fs::File>,
    /// The durable sequence number, for standbys waiting on GET /v1/log.
    durable_tx: tokio::sync::watch::Sender<u64>,
}

/// Recent durable log lines kept in memory, so standbys keeping up never read the disk.
const RECENT_LINES: usize = 16384;

struct CommitState {
    buf: String,
    staged: (u64, String),
    /// Newest (seq, head) known to be on disk.
    durable: (u64, String),
    writing: bool,
    /// The newest durable log lines (seq, line without its newline), oldest first.
    recent: std::collections::VecDeque<(u64, String)>,
}

impl Commit {
    fn new(file: std::fs::File, seq: u64, head: String) -> Commit {
        Commit {
            s: Mutex::new(CommitState { buf: String::new(), staged: (seq, head.clone()), durable: (seq, head), writing: false,
                                        recent: Default::default() }),
            cv: Default::default(),
            file: Mutex::new(file),
            durable_tx: tokio::sync::watch::Sender::new(seq),
        }
    }
    fn push(&self, bytes: String, seq: u64, head: String) {
        let mut st = self.s.lock().unwrap_or_else(|_| fatal("commit state"));
        st.buf.push_str(&bytes);
        st.staged = (seq, head);
    }
    /// Returns once event `seq` is on disk, writing it (and everything staged with it) if no one
    /// else is.
    fn wait(&self, seq: u64) {
        use std::io::Write;
        let mut st = self.s.lock().unwrap_or_else(|_| fatal("commit state"));
        loop {
            if st.durable.0 >= seq {
                return;
            }
            if st.writing {
                st = self.cv.wait(st).unwrap_or_else(|_| fatal("commit state"));
                continue;
            }
            st.writing = true;
            let buf = std::mem::take(&mut st.buf);
            let upto = st.staged.clone();
            drop(st);
            let r = {
                let mut f = self.file.lock().unwrap_or_else(|_| fatal("log file"));
                f.write_all(buf.as_bytes()).and_then(|_| f.sync_data())
            };
            if let Err(e) = r {
                // Memory has events the disk may not. Never serve from that state: stop, and let
                // the restart rebuild the state from the log.
                eprintln!("zeptoverse: FATAL: could not persist accepted events ({e}); exiting so the log stays the truth");
                std::process::exit(70);
            }
            st = self.s.lock().unwrap_or_else(|_| fatal("commit state"));
            let n = buf.lines().count() as u64;
            for (i, l) in buf.lines().enumerate() {
                st.recent.push_back((upto.0 + 1 - n + i as u64, l.to_string()));
            }
            while st.recent.len() > RECENT_LINES {
                st.recent.pop_front();
            }
            self.durable_tx.send_replace(upto.0);
            st.durable = upto;
            st.writing = false;
            self.cv.notify_all();
        }
    }
    fn durable(&self) -> (u64, String) {
        self.s.lock().unwrap_or_else(|_| fatal("commit state")).durable.clone()
    }
    /// Durable lines after `after` (at most `limit`) from memory, or None if memory doesn't
    /// reach back that far. Returns the durable sequence number with them.
    fn recent_after(&self, after: u64, limit: usize) -> (u64, Option<Vec<String>>) {
        let st = self.s.lock().unwrap_or_else(|_| fatal("commit state"));
        let d = st.durable.0;
        if after >= d {
            return (d, Some(Vec::new()));
        }
        match st.recent.front() {
            Some((first, _)) if *first <= after + 1 => {
                let skip = (after + 1 - first) as usize;
                (d, Some(st.recent.iter().skip(skip).take(limit).map(|(_, l)| l.clone()).collect()))
            }
            _ => (d, None),
        }
    }
}

fn fatal(what: &str) -> ! {
    eprintln!("zeptoverse: FATAL: {what} poisoned; exiting so the log stays the truth");
    std::process::exit(70)
}

/// Signature checks done before taking the node lock, so the lock is held for bookkeeping, not
/// cryptography. Each result is (key, message, signature, verified); inside the lock the engine's
/// check of exactly that triple reuses it. Keys are fixed per id (genesis, or derived when opened),
/// so a result can't go stale; a message that changed meanwhile (a freeze epoch moved on) misses
/// the cache and is checked again under the lock.
#[derive(Default)]
struct Checked {
    results: Vec<(N, Vec<N>, Sig, bool)>,
    /// A freeze or release message: the engine counts only configured approvers on it, so a
    /// signature by any other id on it is never checked at all.
    approvals_msg: Option<Vec<N>>,
}

/// Checks the signatures of a transfer, tick or advice, and every approval on a freeze or release
/// (at the account's current epoch, read with a brief lock). Approvals by ids that aren't
/// approvers are skipped (the engine ignores them), and a repeated (id, signature) is checked once.
/// A transfer whose signature fails is refused here (its first check, so the reason is the same).
fn preverify(app: &Shared, ev: &Event<Sig>) -> Result<Checked, &'static str> {
    use zeptoverse::engine::{advise_msg, freeze_msg, pay_msg, rel_msg, tick_msg, Auth};
    let (auth, cfg) = (&*app.auth, &*app.cfg);
    let one = |pk: N, msg: Vec<N>, sig: &Sig| {
        let ok = auth.verify(pk, &msg, sig);
        Checked { results: vec![(pk, msg, sig.clone(), ok)], approvals_msg: None }
    };
    Ok(match ev {
        Event::Submit { payer, payee, amount, nonce, sig } => {
            let c = one(*payer, pay_msg(cfg, *payer, *payee, *amount, *nonce), sig);
            if !c.results[0].3 {
                return Err("signature does not verify for the payer and this exact transfer");
            }
            c
        }
        Event::Tick { time, sig } => one(cfg.clock_key, tick_msg(cfg, *time), sig),
        Event::Advise { id, extra, sig } => one(cfg.advisor_key, advise_msg(cfg, *id, *extra), sig),
        Event::Freeze { key, approvals } | Event::Release { key, approvals } => {
            let epoch = lock(app).state.captures.get(*key);
            let msg = if matches!(ev, Event::Freeze { .. }) { freeze_msg(cfg, *key, epoch) } else { rel_msg(cfg, *key, epoch) };
            let mut results: Vec<(N, Vec<N>, Sig, bool)> = Vec::new();
            for (id, sig) in approvals {
                if cfg.approvers.contains(id) && !results.iter().any(|r| r.0 == *id && r.2 == *sig) {
                    results.push((*id, msg.clone(), sig.clone(), auth.verify(*id, &msg, sig)));
                }
            }
            Checked { results, approvals_msg: Some(msg) }
        }
        _ => Checked::default(),
    })
}

/// The deployment's signature checks (with an open's own key), answered from `Checked` first.
struct Pre<'a> {
    inner: zeptoverse::crypto::WithOpen<'a, Ed25519Auth>,
    checked: &'a Checked,
    approvers: &'a [N],
}

impl zeptoverse::engine::Auth for Pre<'_> {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        if self.checked.approvals_msg.as_deref() == Some(msg) && !self.approvers.contains(&pk) {
            return false; // not an approver: the engine discards it whatever the signature
        }
        if let Some(r) = self.checked.results.iter().find(|r| r.0 == pk && r.1 == msg && r.2 == *sig) {
            return r.3;
        }
        self.inner.verify(pk, msg, sig)
    }
}

#[derive(Clone)]
struct Shared {
    snap_path: Arc<String>,
    snap_every: u64,
    snap_busy: Arc<std::sync::atomic::AtomicBool>,
    rotate_every: u64,
    node: Arc<Mutex<Node>>,
    commit: Arc<Commit>,
    auth: Arc<Ed25519Auth>,
    cfg: Arc<zeptoverse::engine::Config>,
    log_path: Arc<String>,
    /// Hashes of the tokens (compared hash to hash: constant time, and the token isn't kept).
    replication_token: Option<blake3::Hash>,
    admin_token: Option<blake3::Hash>,
    /// What the standby last heard from its leader.
    follow: Arc<Mutex<FollowStatus>>,
    /// For the admin console: when this process started, how it was started, and the last
    /// time a standby asked for log lines (after which event).
    started: std::time::Instant,
    settings: Arc<Value>,
    last_copy: Arc<Mutex<Option<(u64, std::time::Instant)>>>,
    /// SEQ:HASH:STATEHASH of the newest state known to be on disk (start, or the last snapshot).
    state_cp: Arc<Mutex<String>>,
    /// The background replay that checks a snapshot the server started from.
    snap_check: Arc<Mutex<Option<String>>>,
    tick_unit: Option<TickUnit>,
    trust_snapshot: bool,
}

#[derive(Default, Clone)]
struct FollowStatus {
    leader_seq: u64,
    following: bool,
    /// Stopped copying for good: something from the leader didn't verify.
    stopped: bool,
    error: Option<String>,
}

fn standby_refusal(leader: &str) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "applied": false, "error": "this server is a standby: send events to the leader",
                                                   "leader": leader }))).into_response()
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "applied": false, "error": msg.into() }))).into_response()
}

async fn post_event(AxState(node): AxState<Shared>, body: String) -> Response {
    if let Some(r) = while_checking(&node) {
        return r;
    }
    let ev: Event<Sig> = match serde_json::from_str::<Value>(&body).map_err(|e| e.to_string()).and_then(|v| event_from_json(&v)) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("malformed event: {e}")),
    };
    if let (Event::Tick { time, .. }, Some(unit)) = (&ev, node.tick_unit) {
        // Only for ticks sent here: what is already in a log replays as it is.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) / unit.seconds();
        if *time > N::from(now) + 2 {
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false,
                "reason": format!("tick {time} is more than 2 {} ahead of this machine's clock ({now}); \
                                   a tick this far ahead would stop holds from ending (is the clock in the wrong unit?)", unit.name()) })))
                .into_response();
        }
    }
    if let Event::Freeze { approvals, .. } | Event::Release { approvals, .. } = &ev {
        if approvals.len() > MAX_APPROVALS {
            return err(StatusCode::BAD_REQUEST, "too many approvals");
        }
    }
    if let Some(leader) = &lock(&node).standby {
        return standby_refusal(leader); // early, before spending on signature checks
    }
    let app = node.clone();
    // Signature checks and waiting for the disk are blocking work: keep them off the async workers.
    tokio::task::spawn_blocking(move || {
        let pre = match preverify(&app, &ev) {
            Ok(p) => p,
            Err(reason) => {
                return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason }))).into_response();
            }
        };
        let (seq, out, alert, snap) = {
            let mut n = lock(&app);
            let Node { state, auth, journal, advisor, standby } = &mut *n;
            if let Some(leader) = standby {
                return standby_refusal(leader);
            }
            // An open whose key already signs for another id is refused before the engine.
            if let Some(reason) = auth.precheck(&ev) {
                return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason }))).into_response();
            }
            let checks = Pre { inner: zeptoverse::crypto::WithOpen::new(auth, &ev), checked: &pre, approvers: &app.cfg.approvers };
            let new_id = state.next_id;
            if !state.apply(&checks, &ev) {
                // A rejected event changed nothing, so explaining it afterwards sees the same state.
                let reason = state.explain(&checks, &ev);
                return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason })))
                    .into_response();
            }
            // An opened account's key signs from now on (registered before the lock is released,
            // so no later event can see the account without its key).
            auth.record(&ev);
            if let (Event::Open { id, .. }, Some(adv), Some((_, k))) = (&ev, advisor.as_mut(), checks.inner.open.as_ref()) {
                adv.addr.insert(*id, addr_of(k));
            }
            // A new transfer is assessed before the lock is released (nobody can settle it
            // first), and its advice goes to the log in the same write as the transfer.
            let mut batch = vec![ev.clone()];
            let mut alert = None;
            if let Some(adv) = advisor.as_mut() {
                match &ev {
                    Event::Submit { .. } => match assess(state, auth, adv, new_id) {
                        Verdict::Hold(a, al) => {
                            batch.push(*a);
                            alert = Some(al);
                        }
                        Verdict::Fine => {}
                    },
                    Event::Settle { .. } => {
                        if let Some((e, t)) = state.settled.front() {
                            adv.history.record(e.payer, e.payee, e.amount, *t);
                        }
                    }
                    _ => {}
                }
            }
            // Staged under the lock, so the log order is the order events were applied.
            let before = journal.seq;
            let (bytes, seq, head) = journal.stage(&batch);
            app.commit.push(bytes, seq, head.clone());
            let snap = after_stage(&app, journal, state, before, seq, &head);
            let mut out = json!({ "applied": true, "seq": seq, "logHead": head });
            if matches!(ev, Event::Submit { .. }) {
                out["id"] = json!(new_id.to_string());
            }
            if let Event::Open { id, .. } = &ev {
                out["account"] = json!(id.to_string());
            }
            if let Some(al) = &alert {
                if al["type"] == "hold" {
                    out["held"] = json!(true);
                    out["heldUntil"] = al["heldUntil"].clone();
                }
            }
            (seq, out, alert, snap)
        };
        // Answer only once it's on disk; alerts likewise.
        app.commit.wait(seq);
        write_snap(&app, snap);
        if let Some(al) = &alert {
            if let Some(adv) = lock(&app).advisor.as_ref() {
                raise(adv, al);
            }
        }
        Json(out).into_response()
    })
    .await
    .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "worker failed"))
}

type Snap = (u64, String, State<Sig>);

/// After staging events `before + 1 ..= seq` (node lock held): seals the log if they crossed a
/// rotation boundary; if they crossed a snapshot boundary, returns a copy of the state (it matches
/// `seq` exactly) to write with `write_snap` once they're on disk, off the lock. One snapshot at a
/// time; a rotation writes its own.
fn after_stage(app: &Shared, journal: &mut Journal, state: &State<Sig>, before: u64, seq: u64, head: &str) -> Option<Snap> {
    let rotate = app.rotate_every > 0 && seq / app.rotate_every > before / app.rotate_every;
    let snap = (!rotate && app.snap_every > 0 && seq / app.snap_every > before / app.snap_every
        && !app.snap_busy.swap(true, std::sync::atomic::Ordering::AcqRel))
        .then(|| (seq, head.to_string(), state.clone()));
    if rotate {
        rotate_log(app, journal, state, seq);
    }
    snap
}

fn write_snap(app: &Shared, snap: Option<Snap>) {
    if let Some((sq, hd, st)) = snap {
        let (path, busy, cp) = (app.snap_path.clone(), app.snap_busy.clone(), app.state_cp.clone());
        std::thread::spawn(move || {
            match zeptoverse::journal::Snapshot::write(&path, sq, &hd, &st) {
                Err(e) => eprintln!("zeptoverse: snapshot at {sq} failed ({e}); the log is unaffected"),
                Ok(()) => *cp.lock().unwrap_or_else(|_| fatal("state checkpoint")) =
                    format!("{sq}:{hd}:{}", zeptoverse::journal::state_hash(&st)),
            }
            busy.store(false, std::sync::atomic::Ordering::Release);
        });
    }
}

/// Seals the log at `seq` (everything up to it staged, the node lock held by the caller) and
/// points the group-commit writer at the new log file.
fn rotate_log(app: &Shared, journal: &mut Journal, state: &State<Sig>, seq: u64) {
    use std::sync::atomic::Ordering;
    // Everything staged must be on disk before the file is sealed.
    app.commit.wait(seq);
    // A background snapshot (from before this one) must not land after the rotation's newer one.
    while app.snap_busy.swap(true, Ordering::AcqRel) {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let r = journal.rotate(state);
    app.snap_busy.store(false, Ordering::Release);
    match r {
        Ok(file) => {
            *app.commit.file.lock().unwrap_or_else(|_| fatal("log file")) = file;
            *app.state_cp.lock().unwrap_or_else(|_| fatal("state checkpoint")) =
                format!("{seq}:{}:{}", journal.head(), zeptoverse::journal::state_hash(state));
            eprintln!("zeptoverse: rotated the log at event {seq}");
        }
        Err(e) => {
            // The files on disk are in one of the states a restart finishes or undoes; the open
            // file handles may not be. Stop, and let the restart sort it out from the disk.
            eprintln!("zeptoverse: FATAL: log rotation at {seq} failed ({e}); exiting so the restart recovers it");
            std::process::exit(70);
        }
    }
}

/// A panic while holding the lock could leave a half-applied event in memory. Never serve from
/// that: exit, and let the restart rebuild the state from the log.
fn lock(app: &Shared) -> std::sync::MutexGuard<'_, Node> {
    app.node.lock().unwrap_or_else(|_| {
        eprintln!("zeptoverse: FATAL: a request panicked mid-event; exiting so the log stays the truth");
        std::process::exit(70)
    })
}

fn s(n: N) -> String {
    n.to_string()
}

/// The address the advisor shows for an opened account (as a deployment would list it).
fn addr_of(k: &zeptoverse::crypto::PublicKey) -> String {
    use zeptoverse::crypto::PublicKey;
    match k {
        PublicKey::Ed25519(v) => hex::encode(v.as_bytes()),
        PublicKey::Eth(a) => format!("0x{}", zeptoverse::eip712::checksum(a)),
        PublicKey::Passkey(p) => hex::encode(p.key.to_sec1_point(false).as_bytes()),
    }
}

fn entry_json(st: &State<Sig>, e: &zeptoverse::engine::Entry<Sig>) -> Value {
    let held = st.advice_hold(e.id);
    json!({ "id": s(e.id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
            "nonce": s(e.nonce), "submittedAt": s(e.submitted_at), "hold": s(e.hold),
            "advised": st.advice.contains_key(&e.id), "heldUntil": s(held), "held": held > st.now,
            "settlesAt": s(e.submitted_at.saturating_add(e.hold).max(held)) })
}

/// Most accounts or queued transfers in one response. The whole state of a large ledger is
/// megabytes; building it under the lock would stall every transfer (measured: 30 readers of a
/// 100k-account ledger stopped all writes), so reads are paged and built outside the lock.
const PAGE_MAX: usize = 1000;

async fn get_state(AxState(node): AxState<Shared>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    if let Some(r) = while_checking(&node) {
        return r;
    }
    let num = |k: &str| q.get(k).map(|v| v.parse::<N>());
    let from = match num("from") { Some(Ok(v)) => v, None => 0, Some(Err(_)) => return err(StatusCode::BAD_REQUEST, "from must be an account id") };
    let before = match num("queueBefore") { Some(Ok(v)) => Some(v), None => None, Some(Err(_)) => return err(StatusCode::BAD_REQUEST, "queueBefore must be a transfer id") };
    let limit = match q.get("limit").map(|v| v.parse::<usize>()) { Some(Ok(v)) => v.clamp(1, PAGE_MAX), None => 100, Some(Err(_)) => return err(StatusCode::BAD_REQUEST, "bad limit") };
    // Copy one page under the lock (bounded work), format it after.
    type Acct = (N, N, N, N, bool, N);
    let (head, accts, next, queue, more_q, frozen, temp, counts) = {
        let n = lock(&node);
        let st = &n.state;
        let mut it = st.account_set.range(from..);
        let accts: Vec<Acct> = it.by_ref().take(limit)
            .map(|&k| (k, st.bal.get(k), st.queued_by(k), st.last_nonce.get(k), st.is_frozen(k), st.captures.get(k))).collect();
        let next = it.next().copied();
        let mut qi = st.queue.iter_before(before.unwrap_or(N::MAX));
        let queue: Vec<Value> = qi.by_ref().take(limit).map(|e| entry_json(st, e)).collect();
        let more_q = qi.next().map(|e| e.id + 1);
        let frozen: Vec<N> = st.frozen.iter().take(PAGE_MAX).copied().collect();
        let temp: Vec<(N, N)> = st.temp_frozen.iter().take(PAGE_MAX).copied().collect();
        ((st.now, st.next_id, st.supply, n.journal.seq, n.journal.head().to_string()), accts, next, queue, more_q, frozen, temp,
         (st.account_set.len(), st.queue.len(), st.settled_total))
    };
    let (now, next_id, supply, seq, log_head) = head;
    let durable = node.commit.durable().0;
    Json(json!({
        "fingerprint": format!("{:032x}", node.cfg.fingerprint),
        "now": s(now), "nextId": s(next_id), "supply": s(supply),
        "seq": seq, "durableSeq": durable, "logHead": log_head,
        "accountCount": counts.0, "queueCount": counts.1, "settledCount": counts.2,
        "accounts": accts.iter().map(|&(k, b, qd, nn, fz, ep)| json!({
            "id": s(k), "balance": s(b), "queued": s(qd), "lastNonce": s(nn), "frozen": fz, "epoch": s(ep) })).collect::<Vec<_>>(),
        "nextAccountsFrom": next.map(s),
        "queue": queue,
        "nextQueueBefore": more_q.map(s),
        "frozen": frozen.iter().map(|&k| s(k)).collect::<Vec<_>>(),
        "tempFrozen": temp.iter().map(|t| json!({"id": s(t.0), "until": s(t.1)})).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn get_account(AxState(node): AxState<Shared>, Path(id): Path<String>) -> Response {
    if let Some(r) = while_checking(&node) {
        return r;
    }
    let Ok(k) = id.parse::<N>() else { return err(StatusCode::BAD_REQUEST, "bad account id") };
    let n = lock(&node);
    let st = &n.state;
    if !st.is_account(k) {
        return err(StatusCode::NOT_FOUND, "unknown account");
    }
    Json(json!({
        "id": s(k), "balance": s(st.bal.get(k)), "queued": s(st.queued_by(k)),
        "available": s(st.bal.get(k).saturating_sub(st.queued_by(k))),
        "lastNonce": s(st.last_nonce.get(k)), "frozen": st.is_frozen(k), "epoch": s(st.captures.get(k)),
        "queue": st.queue.of_payer(k).rev().map(|e| entry_json(st, e)).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// Server-sent events: one JSON alert per held transfer, as it happens. `?account=ID` filters to
/// one payer. Apps and the SDK's alarm subscribe here.
async fn alerts(AxState(node): AxState<Shared>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    use axum::response::sse::{Event as Sse, KeepAlive};
    use tokio_stream::StreamExt;
    let rx = match &lock(&node).advisor {
        Some(a) if a.alerts.receiver_count() >= MAX_ALERT_STREAMS => return err(StatusCode::SERVICE_UNAVAILABLE, "too many alert streams"),
        Some(a) => a.alerts.subscribe(),
        None => return err(StatusCode::NOT_FOUND, "this server runs no advisor"),
    };
    let only = q.get("account").cloned();
    let stream = tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(move |m| {
        // A reader too slow to keep up is told how many alerts it missed, never silently skipped.
        let m = match m {
            Ok(m) => m,
            Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
                return Some(Ok(Sse::default().event("lagged").data(json!({ "missed": n }).to_string())));
            }
        };
        if let Some(acct) = &only {
            let v: Value = serde_json::from_str(&m).ok()?;
            if v["payer"].as_str() != Some(acct) {
                return None;
            }
        }
        Some(Ok::<_, std::convert::Infallible>(Sse::default().event("alert").data(m)))
    });
    axum::response::sse::Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

async fn health(AxState(node): AxState<Shared>) -> Json<Value> {
    // What is on disk, so a checkpoint taken from here always survives a crash.
    let (seq, head) = node.commit.durable();
    let fp = node.cfg.fingerprint;
    let mut v = json!({ "ok": true, "seq": seq, "checkpoint": format!("{seq}:{head}"), "fingerprint": format!("{fp:032x}"), "role": "leader",
                        "stateCheckpoint": node.state_cp.lock().unwrap_or_else(|_| fatal("state checkpoint")).clone() });
    if let Some(c) = node.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")).clone() {
        if c == "checking" {
            v["ok"] = json!(false);
        }
        v["snapshotCheck"] = json!(c);
    }
    if node.trust_snapshot {
        v["trustSnapshot"] = json!(true);
    }
    let standby = lock(&node).standby.clone();
    if let Some(leader) = standby {
        let f = node.follow.lock().unwrap_or_else(|_| fatal("follow status")).clone();
        v["role"] = json!("standby");
        v["leader"] = json!(leader);
        v["following"] = json!(f.following);
        v["leaderSeq"] = json!(f.leader_seq);
        v["lag"] = json!(f.leader_seq.saturating_sub(seq));
        if let Some(e) = f.error {
            v["error"] = json!(e);
        }
        // A standby that stopped copying for good (its leader's log didn't verify) isn't healthy.
        v["ok"] = json!(!f.stopped);
    }
    Json(v)
}

/* ---------- Standby replica ---------- */

/// Most log lines in one GET /v1/log answer.
const LOG_PAGE: usize = 1000;

/// A token file's contents: at least 32 characters, whitespace around them ignored.
fn read_token(path: &str) -> Result<String, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?.trim().to_string();
    if t.len() < 32 {
        return Err(format!("{path}: a token needs at least 32 characters (e.g. openssl rand -hex 32)"));
    }
    Ok(t)
}

fn bearer_ok(h: &axum::http::HeaderMap, want: &blake3::Hash) -> bool {
    h.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| blake3::hash(t.trim().as_bytes()) == *want) // blake3::Hash compares in constant time
}

/// GET /v1/log?after=SEQ&limit=N&wait=SECS: the durable log lines after event SEQ, verbatim, one
/// per line (NDJSON), with the durable sequence number in the `zv-durable` header. With `wait`, an
/// answer that would be empty waits up to that many seconds (at most 30) for new events.
async fn get_log(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap,
                 axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let Some(tok) = &app.replication_token else {
        return err(StatusCode::NOT_FOUND, "this server doesn't serve its log (start it with --replication-token)");
    };
    if !bearer_ok(&headers, tok) {
        return err(StatusCode::UNAUTHORIZED, "the replication token is required");
    }
    let asked = q.get("after").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    *app.last_copy.lock().unwrap_or_else(|_| fatal("copy status")) = Some((asked, std::time::Instant::now()));
    let num = |k: &str, d: u64| q.get(k).map_or(Ok(d), |v| v.parse::<u64>().map_err(|_| format!("{k} must be a number")));
    let (after, limit, wait) = match (num("after", 0), num("limit", LOG_PAGE as u64), num("wait", 0)) {
        (Ok(a), Ok(l), Ok(w)) => (a, (l as usize).clamp(1, LOG_PAGE), w.min(30)),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return err(StatusCode::BAD_REQUEST, e),
    };
    if wait > 0 {
        let mut rx = app.commit.durable_tx.subscribe();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(wait), rx.wait_for(|d| *d > after)).await;
    }
    let read = tokio::task::spawn_blocking(move || {
        let (durable, mem) = app.commit.recent_after(after, limit);
        let lines = match mem {
            Some(l) => l,
            None => zeptoverse::journal::lines_after(&app.log_path, after, durable, limit)?,
        };
        Ok::<_, String>((durable, lines))
    })
    .await;
    match read {
        Ok(Ok((durable, lines))) => {
            let mut body = lines.join("\n");
            if !body.is_empty() {
                body.push('\n');
            }
            use axum::http::{header, HeaderName, HeaderValue};
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson")),
              (HeaderName::from_static("zv-durable"), HeaderValue::from(durable))], body).into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "worker failed"),
    }
}

/// If the newest event is a transfer the advisor never saw (a leader that died between writing a
/// transfer and its advice can't happen, but a log written without an advisor can), assess it now,
/// before anyone can settle it. Returns the advice to persist and the alert to raise after.
fn hold_newest(n: &mut Node) -> Option<(Event<Sig>, Value)> {
    let Node { state, auth, journal, advisor, .. } = n;
    let adv = advisor.as_ref()?;
    if !matches!(journal.last, Some(Event::Submit { .. })) {
        return None;
    }
    let id = state.next_id.saturating_sub(1);
    if !state.queue.contains(id) || state.advice.contains_key(&id) {
        return None;
    }
    match assess(state, auth, adv, id) {
        Verdict::Hold(ev, al) => Some((*ev, al)),
        _ => None,
    }
}

/// Turns this standby into the leader: no copied event lands after this, and client events are
/// accepted from now on. The caller must have fenced the old leader (see the README).
fn promote(app: &Shared) -> Result<Value, String> {
    if app.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")).as_deref() == Some("checking") {
        return Err("checking the snapshot this server started from; promote once /health no longer says checking".into());
    }
    let (seq, leader, alert) = {
        let mut n = lock(app);
        let Some(leader) = n.standby.take() else { return Err("this server is already the leader".into()) };
        let mut alert = None;
        if let Some((ev, al)) = hold_newest(&mut n) {
            let Node { state, journal, .. } = &mut *n;
            let before = journal.seq;
            let (bytes, seq, head) = journal.stage(std::slice::from_ref(&ev));
            app.commit.push(bytes, seq, head.clone());
            let snap = after_stage(app, journal, state, before, seq, &head);
            drop(n);
            app.commit.wait(seq);
            write_snap(app, snap);
            eprintln!("zeptoverse: advisor: held transfer {}, the newest event, on promotion", seq);
            alert = Some(al);
            n = lock(app);
        }
        (n.journal.seq, leader, alert)
    };
    app.commit.wait(seq);
    if let Some(al) = &alert {
        if let Some(adv) = lock(app).advisor.as_ref() {
            raise(adv, al);
        }
    }
    {
        let mut f = app.follow.lock().unwrap_or_else(|_| fatal("follow status"));
        f.following = false;
    }
    let (_, head) = app.commit.durable();
    eprintln!("zeptoverse: PROMOTED: was a standby of {leader}; now the leader at event {seq} (checkpoint {seq}:{head})");
    Ok(json!({ "promoted": true, "seq": seq, "checkpoint": format!("{seq}:{head}"), "was": leader }))
}

/// POST /v1/promote, with the admin token.
async fn post_promote(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap) -> Response {
    if let Some(r) = while_checking(&app) {
        return r;
    }
    let Some(tok) = &app.admin_token else {
        return err(StatusCode::NOT_FOUND, "promotion over HTTP is off (start with --admin-token); SIGUSR1 to the process promotes");
    };
    if !bearer_ok(&headers, tok) {
        return err(StatusCode::UNAUTHORIZED, "the admin token is required");
    }
    match tokio::task::spawn_blocking(move || promote(&app)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err(StatusCode::CONFLICT, e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "worker failed"),
    }
}

/* ---------- Admin console ---------- */

/// The console's files, compiled in. They hold no secrets: the page asks for the admin token and
/// sends it with each request, so without the token it shows nothing.
const ADMIN_PAGE: &str = include_str!("../../admin/index.html");
const ADMIN_JS: &str = include_str!("../../admin/app.js");
const ADMIN_CSS: &str = include_str!("../../admin/app.css");

/// GET /admin (and its script and style). Only when started with --admin-token. The page may run
/// only its own script and talk only to this server, and no other site may frame it.
async fn admin_asset(AxState(app): AxState<Shared>, what: &'static str) -> Response {
    use axum::http::header;
    if app.admin_token.is_none() {
        return err(StatusCode::NOT_FOUND, "the admin console is off (start with --admin-token)");
    }
    let (ty, body) = match what {
        "js" => ("text/javascript; charset=utf-8", ADMIN_JS),
        "css" => ("text/css; charset=utf-8", ADMIN_CSS),
        _ => ("text/html; charset=utf-8", ADMIN_PAGE),
    };
    (
        [
            (header::CONTENT_TYPE, ty),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// The sequence number a snapshot file is at (its first line), without loading the state.
fn snapshot_seq(path: &str) -> Option<u64> {
    use std::io::{BufRead, Read};
    let mut first = String::new();
    std::io::BufReader::new(std::fs::File::open(path).ok()?).take(4096).read_line(&mut first).ok()?;
    serde_json::from_str::<Value>(&first).ok()?.get("seq")?.as_u64()
}

/// Most held transfers and recent events in one status answer.
const ADMIN_LIST: usize = 100;

/// GET /v1/admin/status: everything the console shows, behind the admin token. Work under the
/// node lock is bounded (counts, and at most ADMIN_LIST entries); files are read outside it.
async fn admin_status(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap) -> Response {
    if let Some(r) = while_checking(&app) {
        return r;
    }
    let Some(tok) = &app.admin_token else {
        return err(StatusCode::NOT_FOUND, "the admin console is off (start with --admin-token)");
    };
    if !bearer_ok(&headers, tok) {
        return err(StatusCode::UNAUTHORIZED, "the admin token is required");
    }
    let (seq, head) = app.commit.durable();
    let (ledger, standby, base) = {
        let n = lock(&app);
        let st = &n.state;
        // Held: queued transfers whose advice hold hasn't run out. Newest first, a bounded scan.
        let held: Vec<Value> = st.advice.iter().rev().take(ADMIN_LIST * 50)
            .filter(|(_, &until)| until > st.now)
            .filter_map(|(&id, _)| st.queue.get(id))
            .take(ADMIN_LIST)
            .map(|e| entry_json(st, e))
            .collect();
        (json!({
            "now": s(st.now), "supply": s(st.supply), "accounts": st.account_set.len(), "queued": st.queue.len(),
            "settled": st.settled_total, "nextId": s(st.next_id),
            "frozen": st.frozen.iter().take(ADMIN_LIST).map(|&k| s(k)).collect::<Vec<_>>(), "frozenCount": st.frozen.len(),
            "tempFrozen": st.temp_frozen.iter().take(ADMIN_LIST).map(|t| json!({"id": s(t.0), "until": s(t.1)})).collect::<Vec<_>>(),
            "held": held,
        }), n.standby.clone(), n.journal.base)
    };
    let follow = app.follow.lock().unwrap_or_else(|_| fatal("follow status")).clone();
    let copy = *app.last_copy.lock().unwrap_or_else(|_| fatal("copy status"));
    // The newest events: from memory, or (after a restart, before any new write) from disk.
    let from = seq.saturating_sub(20);
    let lines = match app.commit.recent_after(from, 20).1 {
        Some(l) if l.len() as u64 == seq - from => l,
        _ => {
            let path = app.log_path.clone();
            tokio::task::spawn_blocking(move || {
                let mut out: Vec<String> = Vec::new();
                while (out.len() as u64) < seq - from {
                    match zeptoverse::journal::lines_after(&path, from + out.len() as u64, seq, 20) {
                        Ok(more) if !more.is_empty() => out.extend(more),
                        _ => break, // archived, or moved by a rotation just now: show what there is
                    }
                }
                out
            }).await.unwrap_or_default()
        }
    };
    let recent: Vec<Value> = lines.iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|l| json!({ "seq": l["seq"], "hash": l["hash"], "event": l["event"] }))
        .rev()
        .collect();
    let log_path = app.log_path.clone();
    let files = tokio::task::spawn_blocking(move || {
        let segs = zeptoverse::journal::segments(&log_path).unwrap_or_default();
        let size = |p: &str| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        json!({
            "segments": segs.len(),
            "firstOnDisk": segs.first().map_or(base + 1, |s| s.0),
            "activeFrom": base + 1,
            "bytes": segs.iter().map(|s| size(&s.2)).sum::<u64>() + size(&log_path),
            "snapshot": snapshot_seq(&format!("{log_path}.snap")),
            "baseSnapshot": snapshot_seq(&format!("{log_path}.base.snap")),
        })
    }).await.unwrap_or(Value::Null);
    let mut v = json!({
        "role": if standby.is_some() { "standby" } else { "leader" },
        "ok": !(standby.is_some() && follow.stopped),
        "version": env!("CARGO_PKG_VERSION"),
        "fingerprint": format!("{:032x}", app.cfg.fingerprint),
        "uptimeSecs": app.started.elapsed().as_secs(),
        "seq": seq, "checkpoint": format!("{seq}:{head}"),
        "settings": app.settings.as_ref().clone(),
        "log": files,
        "ledger": ledger,
        "recent": recent,
        "lastCopyRequest": copy.map(|(after, at)| json!({ "after": after, "secondsAgo": at.elapsed().as_secs() })),
    });
    if let Some(leader) = standby {
        v["standby"] = json!({ "leader": leader, "following": follow.following, "leaderSeq": follow.leader_seq,
                               "lag": follow.leader_seq.saturating_sub(seq), "stopped": follow.stopped, "error": follow.error });
    }
    Json(v).into_response()
}

/// Applies one log line copied from the leader: the chain must continue here, and the event must
/// pass the proved step function with every signature checked, exactly as if a client had sent
/// it. Returns its sequence number (and a snapshot to write once it's on disk), or None if this
/// server was promoted meanwhile.
fn apply_copied(app: &Shared, line: &str) -> Result<Option<(u64, Option<Snap>)>, String> {
    let mut n = lock(app);
    let Node { state, auth, journal, advisor, standby } = &mut *n;
    if standby.is_none() {
        return Ok(None);
    }
    let at = journal.seq + 1;
    let (ev, _) = zeptoverse::journal::check_line(line, journal.seq, journal.head())?;
    if let Some(reason) = auth.precheck(&ev) {
        return Err(format!("event {at}: {reason}"));
    }
    let checks = zeptoverse::crypto::WithOpen::new(&**auth, &ev);
    if !state.apply(&checks, &ev) {
        return Err(format!("event {at} is refused by the proved rules here ({}): the leader accepted what it must not",
                           state.explain(&checks, &ev)));
    }
    auth.record(&ev);
    if let Some(adv) = advisor.as_mut() {
        // The advisor's memory follows along, so a promoted standby advises as the leader would.
        match &ev {
            Event::Open { id, .. } => {
                if let Some((_, k)) = checks.open.as_ref() {
                    adv.addr.insert(*id, addr_of(k));
                }
            }
            Event::Settle { .. } => {
                if let Some((e, t)) = state.settled.front() {
                    adv.history.record(e.payer, e.payee, e.amount, *t);
                }
            }
            _ => {}
        }
    }
    let before = journal.seq;
    let (bytes, seq, head) = journal.stage(std::slice::from_ref(&ev));
    app.commit.push(bytes, seq, head.clone());
    journal.last = Some(ev);
    Ok(Some((seq, after_stage(app, journal, state, before, seq, &head))))
}

/// The standby's loop: ask the leader for what follows this log (long-polling), check and apply
/// it, fsync, repeat. A network problem is retried; anything that doesn't verify stops copying
/// for good (this server keeps serving what it verified, and /health says why).
fn follow(app: Shared, leader: String, agent: ureq::Agent, token: String) {
    // Copy nothing onto a snapshot that hasn't been checked yet.
    while app.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")).as_deref() == Some("checking") {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let set = |f: &dyn Fn(&mut FollowStatus)| f(&mut app.follow.lock().unwrap_or_else(|_| fatal("follow status")));
    let still = || lock(&app).standby.is_some();
    let stop = |why: String| {
        eprintln!("zeptoverse: STANDBY STOPPED COPYING: {why}");
        set(&|f| {
            f.following = false;
            f.stopped = true;
            f.error = Some(why.clone());
        });
    };
    let mut pause = 1u64;
    let nap = |pause: &mut u64| {
        std::thread::sleep(std::time::Duration::from_secs(*pause));
        *pause = (*pause * 2).min(30);
    };
    // The leader must run this deployment (its log starts from this fingerprint).
    let fp = format!("{:032x}", app.cfg.fingerprint);
    loop {
        if !still() {
            return;
        }
        let r = agent.get(format!("{leader}/health")).call().map_err(|e| e.to_string())
            .and_then(|mut r| r.body_mut().read_to_string().map_err(|e| e.to_string()))
            .and_then(|b| serde_json::from_str::<Value>(&b).map_err(|e| e.to_string()));
        match r {
            Ok(v) if v["fingerprint"] == fp.as_str() => break,
            Ok(v) => return stop(format!("the leader runs deployment {} but this is {fp}", v["fingerprint"])),
            Err(e) => {
                set(&|f| f.error = Some(format!("leader unreachable: {e}")));
                nap(&mut pause);
            }
        }
    }
    eprintln!("zeptoverse: standby of {leader}: copying its log");
    loop {
        if !still() {
            return;
        }
        let (seq, head) = app.commit.durable();
        // Ask from one event back: the leader's copy of our newest event must match ours.
        let url = format!("{leader}/v1/log?after={}&limit={LOG_PAGE}&wait=10", seq.saturating_sub(1));
        let mut r = match agent.get(&url).header("authorization", format!("Bearer {token}")).call() {
            Ok(r) => r,
            Err(e) => {
                set(&|f| { f.following = false; f.error = Some(format!("leader unreachable: {e}")); });
                nap(&mut pause);
                continue;
            }
        };
        let code = r.status().as_u16();
        if code != 200 {
            let why = match code {
                401 | 404 => format!("the leader refused its log (HTTP {code}): check --replication-token there and --follow-token here"),
                _ => format!("the leader answered HTTP {code}"),
            };
            set(&|f| { f.following = false; f.error = Some(why.clone()); });
            nap(&mut pause);
            continue;
        }
        let Some(leader_seq) = r.headers().get("zv-durable").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) else {
            set(&|f| f.error = Some("the leader's answer has no zv-durable header".into()));
            nap(&mut pause);
            continue;
        };
        let body = match r.body_mut().with_config().limit(256 << 20).read_to_string() {
            Ok(b) => b,
            Err(e) => {
                set(&|f| f.error = Some(format!("reading the leader's log: {e}")));
                nap(&mut pause);
                continue;
            }
        };
        if leader_seq < seq {
            return stop(format!("this server is at event {seq} but the leader's log ends at {leader_seq}: the logs have diverged \
                                 (was the leader restored from an old backup, or is this the old leader?)"));
        }
        let mut lines = body.lines();
        if seq > 0 {
            match lines.next().and_then(zeptoverse::journal::line_hash) {
                Some((s, h)) if s == seq && h == head => {}
                Some((s, h)) if s == seq => {
                    return stop(format!("event {seq} is {head} here but {h} at the leader: the logs have diverged"));
                }
                _ => {
                    set(&|f| f.error = Some(format!("the leader didn't send event {seq} (archived there, or moved by a rotation)")));
                    nap(&mut pause);
                    continue;
                }
            }
        }
        let mut last = None;
        for l in lines {
            match apply_copied(&app, l) {
                Ok(Some((sq, snap))) => {
                    last = Some(sq);
                    if snap.is_some() {
                        app.commit.wait(sq);
                        write_snap(&app, snap);
                    }
                }
                Ok(None) => break, // promoted
                Err(e) => {
                    if let Some(sq) = last {
                        app.commit.wait(sq);
                    }
                    return stop(format!("{e}. Stopped at event {}, everything up to it verified", app.commit.durable().0));
                }
            }
        }
        if let Some(sq) = last {
            app.commit.wait(sq);
        }
        pause = 1;
        set(&|f| { f.leader_seq = leader_seq; f.following = true; f.error = None; });
    }
}

/// Exactly the listed origins, only GET/POST, only the content-type header, no credentials:
/// every event carries its own signature, so the browser never needs cookies here.
fn cors(origins: &[String]) -> tower_http::cors::CorsLayer {
    use axum::http::{header, HeaderValue, Method};
    let list: Vec<HeaderValue> = origins
        .iter()
        .map(|o| {
            let o = o.trim_end_matches('/');
            if o == "*" || !(o.starts_with("https://") || zeptoverse::crypto::is_local_http_origin(o)) {
                eprintln!("zeptoverse: --cors-origin must be an exact https:// origin (or localhost for testing), got {o}");
                std::process::exit(1);
            }
            HeaderValue::from_str(o).unwrap_or_else(|_| {
                eprintln!("zeptoverse: bad --cors-origin {o}");
                std::process::exit(1)
            })
        })
        .collect();
    tower_http::cors::CorsLayer::new()
        .allow_origin(list)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE])
        // The page's Quantum Lock reads which key exchange carried each response.
        .expose_headers([header::HeaderName::from_static(zeptoverse::pqtls::KX_HEADER)])
}

/// How a start from a snapshot was (or will be) checked against the log.
enum SnapFrom {
    /// No snapshot: every event was replayed.
    None,
    /// A `--checkpoint SEQ:HASH:STATEHASH` for exactly the snapshot's event matched it.
    Pinned(u64),
    /// Replay from genesis to this event before accepting anything; the state hash must match.
    Check(u64, String),
    /// `--trust-snapshot`: it couldn't be checked (the reason).
    Trusted(u64, String),
}

/// Replays the log from the newest snapshot that passes its checks: LOG.snap, or LOG.base.snap
/// (the state where the active log begins, kept by rotation) if LOG.snap is missing, fails its
/// checks or is older; with neither, from genesis over every sealed segment. Once chosen, the
/// snapshot must fit the log: a log cut short behind it is refused, never replayed around.
fn open_log(a: &Args, d: &Deployment) -> Result<(State<Sig>, Arc<Ed25519Auth>, Journal, SnapFrom), String> {
    use zeptoverse::journal::Snapshot;
    let mut state = d.genesis()?;
    state.settled_cap = (a.keep_settled > 0).then_some(a.keep_settled);
    let auth = Arc::new(d.auth()?);
    let mut snap: Option<Snapshot> = None;
    if !a.full_replay {
        for path in [format!("{}.snap", a.log), format!("{}.base.snap", a.log)] {
            match Snapshot::read(&path, state.cfg.fingerprint) {
                Ok(Some(s)) if snap.as_ref().is_none_or(|t| s.seq > t.seq) => {
                    if snap.is_some() {
                        eprintln!("zeptoverse: {path} is newer than {}.snap; starting from it", a.log);
                    }
                    snap = Some(s);
                }
                Ok(_) => {}
                Err(e) => eprintln!("zeptoverse: ignoring snapshot ({e}) in {path}"),
            }
        }
    }
    let from = snap.as_ref().map_or(0, |s| s.seq);
    let how = match &snap {
        None => SnapFrom::None,
        Some(_) if from == 0 => SnapFrom::None,
        // open_from compares it with the snapshot's state and refuses to start on a mismatch.
        Some(_) if a.checkpoints.iter().any(|c| c.seq == from && c.state.is_some()) => SnapFrom::Pinned(from),
        Some(sn) => match zeptoverse::journal::genesis_missing(&a.log, state.cfg.fingerprint)? {
            None => SnapFrom::Check(from, zeptoverse::journal::state_hash(&sn.state)),
            Some(why) if a.trust_snapshot => SnapFrom::Trusted(from, why),
            Some(why) => return Err(format!(
                "the snapshot at event {from} can't be checked against the log: {why}. Either give \
                 --checkpoint {from}:HASH:STATEHASH for that event (from /health's stateCheckpoint on a server you trust), \
                 restore the archived segments, or start with --trust-snapshot")),
        },
    };
    let journal = Journal::open_from(&a.log, &mut state, &auth, &a.checkpoints, snap)?;
    if from > 0 {
        eprintln!("zeptoverse: started from the snapshot at {from}; signatures re-checked for the {} events after it", journal.seq - from);
    }
    match &how {
        SnapFrom::Pinned(at) => eprintln!("zeptoverse: the snapshot at event {at} matches the state checkpoint given for it"),
        SnapFrom::Check(at, _) => eprintln!("zeptoverse: checking the snapshot at event {at} by replaying from genesis; \
                                             events and balance reads wait (503) until it's done"),
        SnapFrom::Trusted(at, why) => eprintln!("zeptoverse: WARNING: --trust-snapshot: the snapshot at event {at} is NOT checked ({why})"),
        SnapFrom::None => {}
    }
    Ok((state, auth, journal, how))
}

/// A snapshot skips signature checks for what it covers, so it is trusted like the disk it's on.
/// This replays the log from genesis (read-only, every signature and rule) up to the snapshot's
/// event while the server refuses events and balance reads (503), then opens it, or exits if
/// the state there differs: an edited snapshot never decides anything.
fn check_snapshot(app: Shared, d: Deployment, checkpoints: Vec<zeptoverse::journal::Checkpoint>, at: u64, want: String) {
    use zeptoverse::journal::{replay_to, Replayed};
    let t = std::time::Instant::now();
    let r = d.genesis().and_then(|g| d.auth().map(|a| (g, a))).and_then(|(g, a)| replay_to(&app.log_path, g, a, at, &checkpoints));
    // Test hook: hold the check open so a test can see that nothing is accepted meanwhile.
    if let Some(ms) = std::env::var("ZEPTOVERSE_TEST_SLOW_SNAPSHOT_CHECK_MS").ok().and_then(|v| v.parse().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    let set = |m: &str| *app.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")) = Some(m.to_string());
    match r {
        Ok(Replayed::At(got)) if got == want => {
            eprintln!("zeptoverse: the snapshot at event {at} matches a replay from genesis ({} ms); accepting events", t.elapsed().as_millis());
            set("passed");
        }
        Ok(Replayed::At(got)) => {
            eprintln!("zeptoverse: FATAL: the snapshot at event {at} does not match the log: replaying every event since genesis \
                       gives state hash {got}, the snapshot has {want}. The snapshot (or this machine's disk) was altered. \
                       Move {}.snap aside and restart; the log is the truth. No event was accepted.", app.log_path);
            std::process::exit(78);
        }
        Ok(Replayed::Archived(why)) => {
            eprintln!("zeptoverse: FATAL: the snapshot at event {at} could not be checked: {why}");
            std::process::exit(78);
        }
        Err(e) => {
            eprintln!("zeptoverse: FATAL: the snapshot at event {at} could not be checked against the log: {e}. No event was accepted.");
            std::process::exit(78);
        }
    }
}

/// While the snapshot is being checked, events and balance reads wait.
fn while_checking(app: &Shared) -> Option<Response> {
    let c = app.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check"));
    (c.as_deref() == Some("checking")).then(|| err(StatusCode::SERVICE_UNAVAILABLE,
        "checking: the server started from a snapshot and is replaying the log from genesis to check it; try again shortly"))
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let run = || -> Result<(Node, Deployment, SnapFrom), String> {
        let text = std::fs::read_to_string(&a.deployment).map_err(|e| format!("{}: {e}", a.deployment))?;
        let d: Deployment = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", a.deployment))?;
        let (state, auth, journal, snap_from) = open_log(&a, &d)?;
        let advisor = match &a.advisor_key {
            None => None,
            Some(path) => {
                let key = zeptoverse::crypto::load_signing_key(path)?;
                let id = d.advisor.as_ref().ok_or("--advisor-key given, but the deployment has no advisor")?.id;
                if d.registry()?.get(&id) != Some(&zeptoverse::crypto::PublicKey::Ed25519(key.verifying_key())) {
                    return Err(format!("{path} is not the advisor key the deployment lists"));
                }
                let mut addr: std::collections::BTreeMap<N, String> = d.accounts.iter().map(|x| {
                    let p = x.passkey.as_ref().map(|p| p.public_key.clone());
                    (x.id, x.eth_address.clone().or(x.key.clone()).or(p).unwrap_or_default())
                }).collect();
                addr.extend(auth.opened_keys().iter().map(|(id, k)| (*id, addr_of(k))));
                let threshold = a.advise_at.unwrap_or(zeptoverse::risk::THRESHOLD);
                if !(0.0..=1.0).contains(&threshold) {
                    return Err("--advise-at must be between 0 and 1".into());
                }
                for u in a.alert_urls.iter().chain(&a.alert_ntfy) {
                    zeptoverse::pqtls::check_url(u)?;
                }
                let pushover = match &a.alert_pushover {
                    None => None,
                    Some(p) => {
                        let (t, u) = p.split_once(':').ok_or("--alert-pushover must be APP_TOKEN:USER_KEY")?;
                        Some((t.to_string(), u.to_string()))
                    }
                };
                let wants_http = !a.alert_urls.is_empty() || a.alert_ntfy.is_some() || pushover.is_some();
                let http = if wants_http { Some(zeptoverse::pqtls::client(a.pq_only, a.alert_ca.as_deref())?) } else { None };
                let mut sinks: Vec<Sink> = a.alert_cmd.iter().map(|c| Sink::Cmd(c.clone())).collect();
                if let Some(agent) = &http {
                    sinks.extend(a.alert_urls.iter().map(|u| Sink::Json(agent.clone(), u.clone())));
                    sinks.extend(a.alert_ntfy.iter().map(|u| Sink::Ntfy(agent.clone(), u.clone())));
                    sinks.extend(pushover.map(|(t, u)| Sink::Pushover(agent.clone(), t, u)));
                }
                let sinks: Vec<_> = sinks.into_iter().map(spawn_sink).collect();
                let history = zeptoverse::risk::History::from_state(&state);
                let max = state.cfg.max_advice;
                let notice_hold = a.notice_hold.unwrap_or(max);
                if notice_hold == 0 || notice_hold > max {
                    return Err(format!("--notice-hold must be between 1 and the deployment's maxAdvice ({max})"));
                }
                Some(Advisor { key, threshold, addr, history, alerts: tokio::sync::broadcast::channel(256).0, sinks,
                               dropped: Default::default(), notice_hold, tick_secs: a.tick_unit.map(TickUnit::seconds) })
            }
        };
        let standby = match &a.follow {
            Some(u) => {
                zeptoverse::pqtls::check_url(u)?;
                Some(u.trim_end_matches('/').to_string())
            }
            None => None,
        };
        let mut node = Node { state, auth, journal, advisor, standby };
        // A crash between writing a transfer and writing its advice can't happen (one write), but a
        // log whose newest event is a transfer never assessed (written by a server running without
        // the advisor, or cut at that line) gets assessed now, before anyone can settle it. (A
        // standby leaves that to its leader, and does it if promoted.)
        if node.standby.is_none() {
            if let Some((ev, al)) = hold_newest(&mut node) {
                node.journal.append(&ev).map_err(|e| format!("could not persist advice: {e}"))?;
                eprintln!("zeptoverse: advisor: held transfer {}, the log's newest event, on start", node.state.next_id.saturating_sub(1));
                if let Some(adv) = node.advisor.as_ref() {
                    raise(adv, &al);
                }
            }
        }
        Ok((node, d, snap_from))
    };
    let (node, deployment, snap_from) = match run() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("zeptoverse: {e}");
            std::process::exit(1);
        }
    };
    eprintln!(
        "zeptoverse: deployment {:032x}, {} events replayed, checkpoint {}, listening on {}",
        node.state.cfg.fingerprint, node.journal.seq, node.journal.checkpoint(), a.listen
    );
    let file = node.journal.writer().unwrap_or_else(|e| {
        eprintln!("zeptoverse: cannot open the log for writing: {e}");
        std::process::exit(1)
    });
    let commit = Arc::new(Commit::new(file, node.journal.seq, node.journal.head().to_string()));
    let token = |p: &Option<String>| p.as_deref().map(read_token).transpose().unwrap_or_else(|e| {
        eprintln!("zeptoverse: {e}");
        std::process::exit(1)
    });
    let follow_with = a.follow.as_ref().map(|_| {
        let agent = zeptoverse::pqtls::client(a.pq_only, a.follow_ca.as_deref()).unwrap_or_else(|e| {
            eprintln!("zeptoverse: --follow: {e}");
            std::process::exit(1)
        });
        (agent, token(&a.follow_token).unwrap_or_default())
    });
    let standby = node.standby.clone();
    let shared = Shared { snap_path: Arc::new(format!("{}.snap", a.log)), snap_every: a.snapshot_every,
        snap_busy: Default::default(), rotate_every: a.rotate_every, auth: node.auth.clone(), cfg: Arc::new(node.state.cfg.clone()),
        node: Arc::new(Mutex::new(node)), commit, log_path: Arc::new(a.log.clone()),
        replication_token: token(&a.replication_token).map(|t| blake3::hash(t.as_bytes())),
        admin_token: token(&a.admin_token).map(|t| blake3::hash(t.as_bytes())),
        follow: Default::default(), started: std::time::Instant::now(),
        settings: Arc::new(json!({
            "https": a.tls_cert.is_some(), "pqOnly": a.pq_only, "advisor": a.advisor_key.is_some(),
            "snapshotEvery": a.snapshot_every, "rotateEvery": a.rotate_every, "keepSettled": a.keep_settled,
            "replication": a.replication_token.is_some(), "corsOrigins": a.cors_origins,
            "logFile": std::path::Path::new(&a.log).file_name().map(|f| f.to_string_lossy().to_string()),
        })),
        last_copy: Default::default(),
        state_cp: Arc::new(Mutex::new(String::new())), snap_check: Default::default(), tick_unit: a.tick_unit,
        trust_snapshot: a.trust_snapshot };
    if a.advisor_key.is_none() {
        eprintln!("zeptoverse: no advisor (--advisor-key): no alerts are raised and no transfer is held for review; \
                   a payment, even to a new payee, settles as soon as the rules allow");
    }
    if a.tick_unit.is_none() {
        eprintln!("zeptoverse: WARNING: no --tick-unit: any tick the clock key signs is accepted, so one wrong value (2^128-1, or \
                   milliseconds) stops every hold from ending for good. Start with --tick-unit seconds (or minutes)");
    }
    {
        let n = lock(&shared);
        *shared.state_cp.lock().unwrap_or_else(|_| fatal("state checkpoint")) =
            format!("{}:{}", n.journal.checkpoint(), zeptoverse::journal::state_hash(&n.state));
    }
    match snap_from {
        SnapFrom::Check(at, want) => {
            *shared.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")) = Some("checking".into());
            let (app, cps) = (shared.clone(), a.checkpoints.clone());
            std::thread::spawn(move || check_snapshot(app, deployment, cps, at, want));
        }
        SnapFrom::Pinned(at) => *shared.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")) =
            Some(format!("passed: matches the state checkpoint for event {at}")),
        SnapFrom::Trusted(at, why) => *shared.snap_check.lock().unwrap_or_else(|_| fatal("snapshot check")) =
            Some(format!("trusted, not checked (--trust-snapshot): event {at}; {why}")),
        SnapFrom::None => {}
    }
    if let (Some(leader), Some((agent, tok))) = (standby, follow_with) {
        let app = shared.clone();
        std::thread::spawn(move || follow(app, leader, agent, tok));
    }
    // SIGUSR1 promotes: only someone with a shell on this machine can send it. Handled on every
    // server, so one sent to the leader by mistake is refused instead of killing it.
    {
        let app = shared.clone();
        tokio::spawn(async move {
            let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()) else { return };
            while sig.recv().await.is_some() {
                let app = app.clone();
                match tokio::task::spawn_blocking(move || promote(&app)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => eprintln!("zeptoverse: SIGUSR1: {e}"),
                    Err(_) => eprintln!("zeptoverse: SIGUSR1: promotion failed"),
                }
            }
        });
    }
    let app = Router::new()
        .route("/v1/events", post(post_event))
        .route("/v1/log", get(get_log))
        .route("/v1/promote", post(post_promote))
        .route("/v1/admin/status", get(admin_status))
        .route("/admin", get(|st: AxState<Shared>| admin_asset(st, "page")))
        .route("/admin/app.js", get(|st: AxState<Shared>| admin_asset(st, "js")))
        .route("/admin/app.css", get(|st: AxState<Shared>| admin_asset(st, "css")))
        .route("/v1/state", get(get_state))
        .route("/v1/accounts/:id", get(get_account))
        .route("/v1/alerts", get(alerts))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(cors(&a.cors_origins))
        .with_state(shared);
    let tls = match (&a.tls_cert, &a.tls_key) {
        (Some(c), Some(k)) => Some(zeptoverse::pqtls::server_config(c, k, a.pq_only).unwrap_or_else(|e| {
            eprintln!("zeptoverse: TLS: {e}");
            std::process::exit(1);
        })),
        _ if a.pq_only && a.alert_urls.is_empty() && a.alert_ntfy.is_none() && a.alert_pushover.is_none() && a.follow.is_none() => {
            eprintln!("zeptoverse: --pq-only needs --tls-cert/--tls-key (or HTTPS alerts, or --follow) to apply to");
            std::process::exit(1);
        }
        _ => None,
    };
    let listener = tokio::net::TcpListener::bind(&a.listen).await.unwrap_or_else(|e| {
        eprintln!("zeptoverse: cannot listen on {}: {e}", a.listen);
        std::process::exit(1);
    });
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    match tls {
        Some(cfg) => {
            eprintln!("zeptoverse: HTTPS, key exchange X25519MLKEM768{}", if a.pq_only { " only (TLS 1.3)" } else { " preferred" });
            zeptoverse::pqtls::serve(listener, cfg, app, shutdown).await;
        }
        None => axum::serve(listener, app).with_graceful_shutdown(shutdown).await.unwrap(),
    }
}
