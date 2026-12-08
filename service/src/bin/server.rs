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
}

/// Largest number of approvals one event may carry (approver sets are small).
const MAX_APPROVALS: usize = 32;

struct Node {
    state: State<Sig>,
    auth: Ed25519Auth,
    journal: Journal,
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
        let Node { state, auth, journal } = &mut *n;
        let new_id = state.next_id;
        if !state.apply(auth, &ev) {
            // A rejected event changed nothing, so explaining it afterwards sees the same state.
            let reason = state.explain(auth, &ev);
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "applied": false, "reason": reason })))
                .into_response();
        }
        match journal.append(&ev) {
            Ok(seq) => {
                let mut out = json!({ "applied": true, "seq": seq, "logHead": journal.head() });
                if matches!(ev, Event::Submit { .. }) {
                    out["id"] = json!(new_id.to_string());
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

fn entry_json(e: &zeptoverse::engine::Entry<Sig>) -> Value {
    json!({ "id": s(e.id), "payer": s(e.payer), "payee": s(e.payee), "amount": s(e.amount),
            "nonce": s(e.nonce), "submittedAt": s(e.submitted_at), "hold": s(e.hold),
            "settlesAt": s(e.submitted_at.saturating_add(e.hold)) })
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
        "queue": st.queue.iter().map(entry_json).collect::<Vec<_>>(),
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
        "pausedUntil": s(st.paused_until.get(k)), "paused": st.paused_until.get(k) > st.now,
        "queue": st.queue.iter().filter(|e| e.payer == k).map(entry_json).collect::<Vec<_>>(),
    }))
    .into_response()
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
        Ok(Node { state, auth, journal })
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
