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
    auth: Ed25519Auth,
    journal: Journal,
    advisor: Option<Advisor>,
}

/// What the advisor decided about one new transfer.
enum Verdict {
    /// Held: the advice event (already applied to the state, not yet journaled) and the alert.
    Hold(Event<Sig>, Value),
    /// Not held, but the owner should hear about it.
    Notice(Value),
    Fine,
}

/// Runs the advisor on newly queued transfer `id`. The model is advisory: whatever it says, the
/// engine's own rules decide what the advice may do.
fn assess(state: &mut State<Sig>, auth: &Ed25519Auth, adv: &Advisor, id: N) -> Verdict {
    let Some(e) = state.queue.iter().find(|e| e.id == id).cloned() else { return Verdict::Fine };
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
    Verdict::Hold(ev, alert)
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

type Shared = Arc<Mutex<Node>>;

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
    let node = node.clone();
    // Signature checks and the fsync are blocking work: keep them off the async workers.
    tokio::task::spawn_blocking(move || {
        let mut n = lock(&node);
        let Node { state, auth, journal, advisor } = &mut *n;
        let new_id = state.next_id;
        if !state.apply(auth, &ev) {
            // A rejected event changed nothing, so explaining it afterwards sees the same state.
            let reason = state.explain(auth, &ev);
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason })))
                .into_response();
        }
        // A new transfer is assessed before the lock is released (nobody can settle it first),
        // and its advice goes to the log in the same write as the transfer.
        let mut batch = vec![ev.clone()];
        let mut alert = None;
        if let Some(adv) = advisor.as_mut() {
            match &ev {
                Event::Submit { .. } => match assess(state, auth, adv, new_id) {
                    Verdict::Hold(a, al) => {
                        batch.push(a);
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
        match journal.append_all(&batch) {
            Ok(seq) => {
                let mut out = json!({ "applied": true, "seq": seq, "logHead": journal.head() });
                if matches!(ev, Event::Submit { .. }) {
                    out["id"] = json!(new_id.to_string());
                }
                if let (Some(adv), Some(al)) = (advisor.as_ref(), alert.as_ref()) {
                    if al["type"] == "hold" {
                        out["held"] = json!(true);
                        out["heldUntil"] = al["heldUntil"].clone();
                    }
                    raise(adv, al);
                }
                Json(out).into_response()
            }
            Err(e) => {
                // Memory now has an event the disk doesn't. Never serve from that state:
                // stop, and let the restart rebuild the state from the log.
                eprintln!("zeptoverse: FATAL: could not persist an accepted event ({e}); exiting so the log stays the truth");
                std::process::exit(70);
            }
        }
    })
    .await
    .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "worker failed"))
}

/// A panic while holding the lock could leave a half-applied event in memory. Never serve from
/// that: exit, and let the restart rebuild the state from the log.
fn lock(node: &Shared) -> std::sync::MutexGuard<'_, Node> {
    node.lock().unwrap_or_else(|_| {
        eprintln!("zeptoverse: FATAL: a request panicked mid-event; exiting so the log stays the truth");
        std::process::exit(70)
    })
}

fn s(n: N) -> String {
    n.to_string()
}

fn entry_json(st: &State<Sig>, e: &zeptoverse::engine::Entry<Sig>) -> Value {
    let held = st.advice_hold(e.id);
    json!({ "id": s(e.id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
            "nonce": s(e.nonce), "submittedAt": s(e.submitted_at), "hold": s(e.hold),
            "advised": st.advice.contains_key(&e.id), "heldUntil": s(held), "held": held > st.now,
            "settlesAt": s(e.submitted_at.saturating_add(e.hold).max(held)) })
}

async fn get_state(AxState(node): AxState<Shared>) -> Json<Value> {
    let n = lock(&node);
    let st = &n.state;
    Json(json!({
        "fingerprint": format!("{:032x}", st.cfg.fingerprint),
        "now": s(st.now), "nextId": s(st.next_id), "supply": s(st.supply),
        "seq": n.journal.seq, "logHead": n.journal.head(),
        "accounts": st.cfg.accounts.iter().map(|&k| json!({
            "id": s(k), "balance": s(st.bal.get(k)), "queued": s(st.queued_by(k)),
            "lastNonce": s(st.last_nonce.get(k)), "frozen": st.is_frozen(k), "epoch": s(st.captures.get(k)) })).collect::<Vec<_>>(),
        "queue": st.queue.iter().map(|e| entry_json(st, e)).collect::<Vec<_>>(),
        "frozen": st.frozen.iter().map(|&k| s(k)).collect::<Vec<_>>(),
        "tempFrozen": st.temp_frozen.iter().map(|t| json!({"id": s(t.0), "until": s(t.1)})).collect::<Vec<_>>(),
        "settledCount": st.settled.len(),
    }))
}

async fn get_account(AxState(node): AxState<Shared>, Path(id): Path<String>) -> Response {
    let Ok(k) = id.parse::<N>() else { return err(StatusCode::BAD_REQUEST, "bad account id") };
    let n = lock(&node);
    let st = &n.state;
    if !st.cfg.accounts.contains(&k) {
        return err(StatusCode::NOT_FOUND, "unknown account");
    }
    Json(json!({
        "id": s(k), "balance": s(st.bal.get(k)), "queued": s(st.queued_by(k)),
        "available": s(st.bal.get(k).saturating_sub(st.queued_by(k))),
        "lastNonce": s(st.last_nonce.get(k)), "frozen": st.is_frozen(k), "epoch": s(st.captures.get(k)),
        "queue": st.queue.iter().filter(|e| e.payer == k).map(|e| entry_json(st, e)).collect::<Vec<_>>(),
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
    let n = lock(&node);
    Json(json!({ "ok": true, "seq": n.journal.seq, "checkpoint": n.journal.checkpoint(),
                 "fingerprint": format!("{:032x}", n.state.cfg.fingerprint) }))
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
        let auth = d.auth()?;
        let mut state = d.genesis()?;
        let journal = Journal::open_checked(&a.log, &mut state, &auth, &a.checkpoints)?;
        let advisor = match &a.advisor_key {
            None => None,
            Some(path) => {
                let key = zeptoverse::crypto::load_signing_key(path)?;
                let id = d.advisor.as_ref().ok_or("--advisor-key given, but the deployment has no advisor")?.id;
                if d.registry()?.get(&id) != Some(&zeptoverse::crypto::PublicKey::Ed25519(key.verifying_key())) {
                    return Err(format!("{path} is not the advisor key the deployment lists"));
                }
                let addr = d.accounts.iter().map(|x| {
                    let p = x.passkey.as_ref().map(|p| p.public_key.clone());
                    (x.id, x.eth_address.clone().or(x.key.clone()).or(p).unwrap_or_default())
                }).collect();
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
            if node.state.queue.iter().any(|e| e.id == id) && !node.state.advice.contains_key(&id) {
                if let Verdict::Hold(ev, al) = assess(&mut node.state, &node.auth, adv, id) {
                    node.journal.append(&ev).map_err(|e| format!("could not persist advice: {e}"))?;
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
    let shared: Shared = Arc::new(Mutex::new(node));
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
