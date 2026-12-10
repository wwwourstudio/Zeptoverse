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
    /// SEQ:HASH the log must still contain (repeatable). Keep the latest from /health somewhere
    /// the server can't write; a log cut short or rewritten then refuses to start.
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
    /// Shell command run for each alert, with the alert JSON on its stdin (e.g. a script that
    /// pushes it to the owner's phone). Alerts also stream at GET /v1/alerts.
    #[arg(long)]
    alert_cmd: Option<String>,
    /// Settled transfers kept in memory (the log keeps them all). 0 keeps every one.
    #[arg(long, default_value_t = 1_000_000)]
    keep_settled: usize,
    /// Save a snapshot (LOG.snap) every this many events, so a restart re-checks signatures only
    /// for events after it. 0 turns snapshots off.
    #[arg(long, default_value_t = 100_000)]
    snapshot_every: u64,
    /// Ignore any snapshot and re-check every event since genesis.
    #[arg(long)]
    full_replay: bool,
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
    /// Bounded queue to the one thread that runs `--alert-cmd`: a flood of alerts can't start a
    /// flood of processes; past the bound, alerts for the command are dropped and counted.
    alert_cmd: Option<std::sync::mpsc::SyncSender<String>>,
    dropped: std::sync::atomic::AtomicU64,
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
}

/// What the advisor decided about one new transfer.
enum Verdict {
    /// Held: the advice event (already applied to the state, not yet journaled) and the alert.
    Hold(Box<Event<Sig>>, Value),
    /// Not held, but the owner should hear about it.
    Notice(Value),
    Fine,
}

/// Runs the advisor on newly queued transfer `id`. The model is advisory: whatever it says, the
/// engine's own rules decide what the advice may do.
fn assess(state: &mut State<Sig>, auth: &Ed25519Auth, adv: &Advisor, id: N) -> Verdict {
    let Some(e) = state.queue.get(id).cloned() else { return Verdict::Fine };
    let Some(ctx) = zeptoverse::risk::context(state, &adv.addr, id, &adv.history.of(e.payer)) else { return Verdict::Fine };
    let f = zeptoverse::risk::features(&ctx);
    if !zeptoverse::risk::should_advise(&f, adv.threshold) {
        // Not held, but money to an address this payer has never paid is worth a heads-up: a
        // patient thief who warms an address up slowly looks normal to any model, not to the owner.
        if !ctx.history.is_empty() && !zeptoverse::risk::paid_before(&ctx) {
            return Verdict::Notice(json!({
                "type": "notice", "id": s(id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
                "now": s(state.now), "settlesAt": s(e.submitted_at.saturating_add(e.hold)),
                "message": format!("New payee: transfer {id} of {} goes to an address you've never paid. If you didn't make it, cancel it now.", e.amount),
            }));
        }
        return Verdict::Fine;
    }
    let extra = state.cfg.max_advice;
    let ev = Event::Advise { id, extra, sig: zeptoverse::crypto::sign(&adv.key, &zeptoverse::engine::advise_msg(&state.cfg, id, extra)) };
    if !state.apply(auth, &ev) {
        eprintln!("zeptoverse: advisor: advice for transfer {id} refused ({})", state.explain(auth, &ev));
        return Verdict::Fine;
    }
    // No score in the alert: the stream is public, and scores would teach a thief the boundary.
    let alert = json!({
        "type": "hold", "id": s(id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
        "heldUntil": s(state.advice_hold(id)), "now": s(state.now),
        "reasons": zeptoverse::risk::reasons(&ctx, &f),
        "message": format!("DON'T TRUST THIS TRANSFER until you've checked it. Transfer {id} of {} is held until time {}. If you didn't make it, cancel it now.",
                           e.amount, state.advice_hold(id)),
    });
    Verdict::Hold(Box::new(ev), alert)
}

/// Sends an alert to the live streams and the alert command. Only after it is on disk.
fn raise(adv: &Advisor, alert: &Value) {
    let line = alert.to_string();
    let _ = adv.alerts.send(line.clone());
    if let Some(tx) = &adv.alert_cmd {
        if tx.try_send(line).is_err() {
            let n = adv.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!("zeptoverse: alert command is behind; {n} alert(s) not passed to it (still on GET /v1/alerts)");
        }
    }
}

/// The one thread that runs the alert command, one alert at a time, each with a time limit.
fn alert_worker(cmd: String, rx: std::sync::mpsc::Receiver<String>) {
    use std::io::Write;
    for line in rx {
        match std::process::Command::new("sh").arg("-c").arg(&cmd).stdin(std::process::Stdio::piped()).spawn() {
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
}

struct CommitState {
    buf: String,
    staged: (u64, String),
    /// Newest (seq, head) known to be on disk.
    durable: (u64, String),
    writing: bool,
}

impl Commit {
    fn new(file: std::fs::File, seq: u64, head: String) -> Commit {
        Commit {
            s: Mutex::new(CommitState { buf: String::new(), staged: (seq, head.clone()), durable: (seq, head), writing: false }),
            cv: Default::default(),
            file: Mutex::new(file),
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
            st.durable = upto;
            st.writing = false;
            self.cv.notify_all();
        }
    }
    fn durable(&self) -> (u64, String) {
        self.s.lock().unwrap_or_else(|_| fatal("commit state")).durable.clone()
    }
}

fn fatal(what: &str) -> ! {
    eprintln!("zeptoverse: FATAL: {what} poisoned; exiting so the log stays the truth");
    std::process::exit(70)
}

/// Checks the one signature of a transfer, tick or advice before taking the node lock (they
/// depend only on the fixed deployment), so the lock is held for bookkeeping, not cryptography.
/// Returns the verified (key, message) to reuse inside the lock, or a rejection for a transfer
/// whose signature fails (its first check, so the reason is the same as the engine's).
fn preverify(auth: &Ed25519Auth, cfg: &zeptoverse::engine::Config, ev: &Event<Sig>) -> Result<Option<(N, Vec<N>)>, &'static str> {
    use zeptoverse::engine::{advise_msg, pay_msg, tick_msg, Auth};
    let (pk, msg, sig) = match ev {
        Event::Submit { payer, payee, amount, nonce, sig } => (*payer, pay_msg(cfg, *payer, *payee, *amount, *nonce), sig),
        Event::Tick { time, sig } => (cfg.clock_key, tick_msg(cfg, *time), sig),
        Event::Advise { id, extra, sig } => (cfg.advisor_key, advise_msg(cfg, *id, *extra), sig),
        _ => return Ok(None),
    };
    if auth.verify(pk, &msg, sig) {
        Ok(Some((pk, msg)))
    } else if matches!(ev, Event::Submit { .. }) {
        Err("signature does not verify for the payer and this exact transfer")
    } else {
        Ok(None)
    }
}

/// The deployment's signature checks (with an open's own key), plus one already-verified
/// (key, message, signature).
struct Pre<'a> {
    inner: zeptoverse::crypto::WithOpen<'a, Ed25519Auth>,
    ok: Option<(N, Vec<N>, &'a Sig)>,
}

impl zeptoverse::engine::Auth for Pre<'_> {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        if let Some((p, m, s)) = &self.ok {
            if *p == pk && m.as_slice() == msg && *s == sig {
                return true;
            }
        }
        self.inner.verify(pk, msg, sig)
    }
}

#[derive(Clone)]
struct Shared {
    snap_path: Arc<String>,
    snap_every: u64,
    snap_busy: Arc<std::sync::atomic::AtomicBool>,
    node: Arc<Mutex<Node>>,
    commit: Arc<Commit>,
    auth: Arc<Ed25519Auth>,
    cfg: Arc<zeptoverse::engine::Config>,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "applied": false, "error": msg.into() }))).into_response()
}

async fn post_event(AxState(node): AxState<Shared>, body: String) -> Response {
    let ev: Event<Sig> = match serde_json::from_str::<Value>(&body).map_err(|e| e.to_string()).and_then(|v| event_from_json(&v)) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("malformed event: {e}")),
    };
    if let Event::Freeze { approvals, .. } | Event::Release { approvals, .. } = &ev {
        if approvals.len() > MAX_APPROVALS {
            return err(StatusCode::BAD_REQUEST, "too many approvals");
        }
    }
    let app = node.clone();
    // Signature checks and waiting for the disk are blocking work: keep them off the async workers.
    tokio::task::spawn_blocking(move || {
        let pre = match preverify(&app.auth, &app.cfg, &ev) {
            Ok(p) => p,
            Err(reason) => {
                return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason }))).into_response();
            }
        };
        let sig_of = |e: &'_ Event<Sig>| -> Option<Sig> {
            match e {
                Event::Submit { sig, .. } | Event::Tick { sig, .. } | Event::Advise { sig, .. } => Some(sig.clone()),
                _ => None,
            }
        };
        let presig = sig_of(&ev);
        let (seq, out, alert, snap) = {
            let mut n = lock(&app);
            let Node { state, auth, journal, advisor } = &mut *n;
            // An open whose key already signs for another id is refused before the engine.
            if let Some(reason) = auth.precheck(&ev) {
                return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason }))).into_response();
            }
            let checks = Pre { inner: zeptoverse::crypto::WithOpen::new(auth, &ev), ok: pre.zip(presig.as_ref()).map(|((p, m), s)| (p, m, s)) };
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
                        Verdict::Notice(al) => alert = Some(al),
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
            // Crossed a snapshot boundary: copy the state now (it matches `seq` exactly), write it
            // once those events are on disk, off the lock. One snapshot at a time.
            let snap = (app.snap_every > 0 && seq / app.snap_every > before / app.snap_every
                && !app.snap_busy.swap(true, std::sync::atomic::Ordering::AcqRel))
                .then(|| (seq, head.clone(), state.clone()));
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
        if let Some((sq, hd, st)) = snap {
            let (path, busy) = (app.snap_path.clone(), app.snap_busy.clone());
            std::thread::spawn(move || {
                if let Err(e) = zeptoverse::journal::Snapshot::write(&path, sq, &hd, &st) {
                    eprintln!("zeptoverse: snapshot at {sq} failed ({e}); the log is unaffected");
                }
                busy.store(false, std::sync::atomic::Ordering::Release);
            });
        }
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
    Json(json!({ "ok": true, "seq": seq, "checkpoint": format!("{seq}:{head}"), "fingerprint": format!("{fp:032x}") }))
}

/// Exactly the listed origins, only GET/POST, only the content-type header, no credentials:
/// every event carries its own signature, so the browser never needs cookies here.
fn cors(origins: &[String]) -> tower_http::cors::CorsLayer {
    use axum::http::{header, HeaderValue, Method};
    let list: Vec<HeaderValue> = origins
        .iter()
        .map(|o| {
            if o == "*" || !(o.starts_with("https://") || o.starts_with("http://127.0.0.1") || o.starts_with("http://localhost")) {
                eprintln!("zeptoverse: --cors-origin must be an exact https:// origin (or localhost for testing), got {o}");
                std::process::exit(1);
            }
            HeaderValue::from_str(o.trim_end_matches('/')).unwrap_or_else(|_| {
                eprintln!("zeptoverse: bad --cors-origin {o}");
                std::process::exit(1)
            })
        })
        .collect();
    tower_http::cors::CorsLayer::new()
        .allow_origin(list)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE])
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let run = || -> Result<Node, String> {
        let text = std::fs::read_to_string(&a.deployment).map_err(|e| format!("{}: {e}", a.deployment))?;
        let d: Deployment = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", a.deployment))?;
        let auth = Arc::new(d.auth()?);
        let mut state = d.genesis()?;
        state.settled_cap = (a.keep_settled > 0).then_some(a.keep_settled);
        let snap_path = format!("{}.snap", a.log);
        let snap = if a.full_replay {
            None
        } else {
            match zeptoverse::journal::Snapshot::read(&snap_path, state.cfg.fingerprint) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("zeptoverse: ignoring snapshot ({e}); re-checking the whole log");
                    None
                }
            }
        };
        let from = snap.as_ref().map_or(0, |s| s.seq);
        let journal = Journal::open_from(&a.log, &mut state, &auth, &a.checkpoints, snap)?;
        if from > 0 {
            eprintln!("zeptoverse: started from the snapshot at {from}; signatures re-checked for the {} events after it", journal.seq - from);
        }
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
                let alert_cmd = a.alert_cmd.clone().map(|cmd| {
                    let (tx, rx) = std::sync::mpsc::sync_channel(1024);
                    std::thread::spawn(move || alert_worker(cmd, rx));
                    tx
                });
                let history = zeptoverse::risk::History::from_state(&state);
                Some(Advisor { key, threshold, addr, history, alerts: tokio::sync::broadcast::channel(256).0, alert_cmd,
                               dropped: Default::default() })
            }
        };
        let mut node = Node { state, auth, journal, advisor };
        // A crash between writing a transfer and writing its advice can't happen (one write), but a
        // log whose newest event is a transfer never assessed (written by a server running without
        // the advisor, or cut at that line) gets assessed now, before anyone can settle it.
        let last_is_submit = matches!(node.journal.last, Some(Event::Submit { .. }));
        if let (Some(adv), true) = (node.advisor.as_ref(), last_is_submit) {
            let id = node.state.next_id.saturating_sub(1);
            if node.state.queue.contains(id) && !node.state.advice.contains_key(&id) {
                if let Verdict::Hold(ev, al) = assess(&mut node.state, &node.auth, adv, id) {
                    node.journal.append(ev.as_ref()).map_err(|e| format!("could not persist advice: {e}"))?;
                    eprintln!("zeptoverse: advisor: held transfer {id}, the log's newest event, on start");
                    raise(adv, &al);
                }
            }
        }
        Ok(node)
    };
    let node = match run() {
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
    let shared = Shared { snap_path: Arc::new(format!("{}.snap", a.log)), snap_every: a.snapshot_every,
        snap_busy: Default::default(), auth: node.auth.clone(), cfg: Arc::new(node.state.cfg.clone()), node: Arc::new(Mutex::new(node)), commit };
    let app = Router::new()
        .route("/v1/events", post(post_event))
        .route("/v1/state", get(get_state))
        .route("/v1/accounts/:id", get(get_account))
        .route("/v1/alerts", get(alerts))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(cors(&a.cors_origins))
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(&a.listen).await.unwrap_or_else(|e| {
        eprintln!("zeptoverse: cannot listen on {}: {e}", a.listen);
        std::process::exit(1);
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .unwrap();
}
