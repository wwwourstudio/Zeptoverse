//! Copying a line log to a standby, for logs that are one hash-chained entry per line (checkout's
//! and payguard's). Same wire protocol as the ledger server's standby:
//! `GET /v1/log?after=N&limit=M&wait=S` with `Authorization: Bearer TOKEN` answers the complete
//! lines after line N, verbatim, one per line, with the count of complete lines in `zv-durable`.
//!
//! The leader side (`router`, `serve`; needs the `native` feature) only reads the file: the
//! product keeps writing it as before. Only complete lines go out (a line being written, or torn
//! by a crash, has no newline yet).
//!
//! The standby side (`Standby`) asks for lines after its own count, runs each one through the
//! product's own check (`Verify`: the hash chain and every rule and signature, as on a restart),
//! and only then appends it to its copy and flushes. A line that doesn't verify stops the copying
//! for good: the standby never writes it, and says why. `promote` releases the copy so the product
//! can open it as its own log.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

/// Most lines in one answer.
pub const PAGE: usize = 1000;

/// The complete lines of `path` after the first `after`, at most `limit`, and how many complete
/// lines the file has.
pub fn lines_after(path: &str, after: u64, limit: usize) -> Result<(u64, Vec<String>), String> {
    let mut bytes = Vec::new();
    File::open(path).and_then(|mut f| f.read_to_end(&mut bytes)).map_err(|e| format!("{path}: {e}"))?;
    let end = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let text = std::str::from_utf8(&bytes[..end]).map_err(|_| format!("{path}: not text"))?;
    let mut total = 0u64;
    let mut out = Vec::new();
    for l in text.lines() {
        total += 1;
        if total > after && out.len() < limit {
            out.push(l.to_string());
        }
    }
    Ok((total, out))
}

/// The product's check of one line, in order: the hash chain and the rules, as when it replays
/// its own log on a restart. Called for the copy's existing lines when the standby starts, then
/// for each new one.
pub trait Verify {
    fn verify(&mut self, line: &str) -> Result<(), String>;
}

/// A token file's contents: at least 32 characters, whitespace around them ignored.
pub fn read_token(path: &str) -> Result<String, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?.trim().to_string();
    if t.len() < 32 {
        return Err(format!("{path}: a token needs at least 32 characters (e.g. openssl rand -hex 32)"));
    }
    Ok(t)
}

/// Fetches pages of a leader's log over post-quantum HTTPS.
pub struct LogClient {
    agent: ureq::Agent,
    url: String,
    token: String,
}

impl LogClient {
    /// `leader`: the base URL (https://, or http:// to localhost). `pq_only`: X25519MLKEM768 only.
    /// `ca`: an extra root (PEM) to trust.
    pub fn new(leader: &str, token: String, pq_only: bool, ca: Option<&str>) -> Result<LogClient, String> {
        crate::pqtls::check_url(leader)?;
        Ok(LogClient { agent: crate::pqtls::client(pq_only, ca)?, url: leader.trim_end_matches('/').to_string(), token })
    }

    /// Lines after the first `after`; waits up to `wait` seconds (at most 30) when there are none.
    /// Returns the leader's count of complete lines and the lines.
    pub fn fetch(&self, after: u64, wait: u64) -> Result<(u64, Vec<String>), String> {
        let url = format!("{}/v1/log?after={after}&limit={PAGE}&wait={}", self.url, wait.min(30));
        let mut r = self.agent.get(&url).header("Authorization", format!("Bearer {}", self.token)).call().map_err(|e| format!("leader: {e}"))?;
        if !r.status().is_success() {
            return Err(format!("leader answered HTTP {}", r.status()));
        }
        let durable = r.headers().get("zv-durable").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok())
            .ok_or("leader didn't say how long its log is (zv-durable)")?;
        let body = r.body_mut().with_config().limit(64 << 20).read_to_string().map_err(|e| format!("leader: {e}"))?;
        Ok((durable, body.lines().map(str::to_string).collect()))
    }
}

/// A standby's copy of the leader's log.
pub struct Standby<V: Verify> {
    path: String,
    file: File,
    lines: u64,
    verify: V,
    client: LogClient,
    stopped: Option<String>,
}

impl<V: Verify> Standby<V> {
    /// Opens (or creates) the copy at `path`, re-checks every line already in it, and locks it so
    /// nothing else writes it. A torn last line (a crash while copying) is dropped.
    pub fn open(path: &str, client: LogClient, mut verify: V) -> Result<Standby<V>, String> {
        let at = |e: std::io::Error| format!("{path}: {e}");
        let mut file = OpenOptions::new().create(true).read(true).append(true).open(path).map_err(at)?;
        file.try_lock().map_err(|_| format!("{path} is in use"))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(at)?;
        let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if keep < bytes.len() {
            bytes.truncate(keep);
            file.set_len(keep as u64).and_then(|_| file.sync_all()).map_err(at)?;
        }
        let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not text"))?;
        let mut lines = 0;
        for l in text.lines() {
            lines += 1;
            verify.verify(l).map_err(|e| format!("{path} line {lines}: {e}"))?;
        }
        Ok(Standby { path: path.to_string(), file, lines, verify, client, stopped: None })
    }

    /// Copies what the leader has that this copy doesn't, waiting up to `wait` seconds for news.
    /// Returns how many lines were added. After a line fails its check, or the leader's log turns
    /// out shorter than the copy, every call returns that error: the standby stops for good.
    pub fn step(&mut self, wait: u64) -> Result<usize, String> {
        if let Some(e) = &self.stopped {
            return Err(e.clone());
        }
        let (durable, got) = self.client.fetch(self.lines, wait)?;
        if durable < self.lines {
            return self.stop(format!("the leader's log has {durable} lines but this copy has {}: it was cut short or replaced", self.lines));
        }
        let mut out = String::new();
        let mut n = 0;
        let mut bad = None;
        for l in got.iter().take((durable - self.lines) as usize) {
            match self.verify.verify(l) {
                Ok(()) => {
                    out.push_str(l);
                    out.push('\n');
                    n += 1;
                }
                Err(e) => {
                    bad = Some(format!("the leader's line {} doesn't verify: {e}", self.lines + n as u64 + 1));
                    break;
                }
            }
        }
        if n > 0 {
            self.file.write_all(out.as_bytes()).and_then(|_| self.file.sync_data()).map_err(|e| format!("{}: {e}", self.path))?;
            self.lines += n as u64;
        }
        match bad {
            Some(e) => self.stop(e),
            None => Ok(n),
        }
    }

    fn stop(&mut self, why: String) -> Result<usize, String> {
        eprintln!("standby: stopped copying: {why}");
        self.stopped = Some(why.clone());
        Err(why)
    }

    /// Lines in the copy, all verified.
    pub fn lines(&self) -> u64 {
        self.lines
    }

    /// Why copying stopped for good, if it did.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// The product's own state, as of the last verified line.
    pub fn verifier(&self) -> &V {
        &self.verify
    }

    /// Stops copying and releases the copy, so the product can open it as its log and take over.
    /// Fence the old leader first: two writers would fork the history.
    pub fn promote(self) -> String {
        let _ = self.file.sync_all();
        self.path
    }
}

#[cfg(feature = "native")]
mod serve_side {
    use axum::extract::{Query, State};
    use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
    use axum::response::{IntoResponse, Response};
    use std::collections::HashMap;
    use std::sync::Arc;

    struct Shared {
        path: String,
        token: blake3::Hash,
    }

    /// GET /v1/log for the log at `path`, to callers that present `token`.
    pub fn router(path: String, token: &str) -> axum::Router {
        let s = Arc::new(Shared { path, token: blake3::hash(token.as_bytes()) });
        axum::Router::new().route("/v1/log", axum::routing::get(get_log)).with_state(s)
    }

    fn bad(code: StatusCode, msg: &str) -> Response {
        (code, axum::Json(serde_json::json!({ "error": msg }))).into_response()
    }

    async fn get_log(State(s): State<Arc<Shared>>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
        let ok = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| blake3::hash(t.trim().as_bytes()) == s.token); // constant-time compare
        if !ok {
            return bad(StatusCode::UNAUTHORIZED, "the replication token is required");
        }
        let num = |k: &str, d: u64| q.get(k).map_or(Ok(d), |v| v.parse::<u64>().map_err(|_| format!("{k} must be a number")));
        let (after, limit, wait) = match (num("after", 0), num("limit", super::PAGE as u64), num("wait", 0)) {
            (Ok(a), Ok(l), Ok(w)) => (a, (l as usize).clamp(1, super::PAGE), w.min(30)),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return bad(StatusCode::BAD_REQUEST, &e),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
        loop {
            let p = s.path.clone();
            let read = tokio::task::spawn_blocking(move || super::lines_after(&p, after, limit)).await;
            let (total, lines) = match read {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return bad(StatusCode::INTERNAL_SERVER_ERROR, &e),
                Err(_) => return bad(StatusCode::INTERNAL_SERVER_ERROR, "worker failed"),
            };
            if !lines.is_empty() || std::time::Instant::now() >= deadline {
                let mut body = lines.join("\n");
                if !body.is_empty() {
                    body.push('\n');
                }
                return ([(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson")),
                         (HeaderName::from_static("zv-durable"), HeaderValue::from(total))], body).into_response();
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    /// Serves `router(path, token)` over post-quantum HTTPS until `shutdown` resolves.
    pub async fn serve(listener: tokio::net::TcpListener, tls: Arc<rustls::ServerConfig>, path: String, token: &str,
                       shutdown: impl std::future::Future<Output = ()>) {
        crate::pqtls::serve(listener, tls, router(path, token), shutdown).await
    }
}

#[cfg(feature = "native")]
pub use serve_side::{router, serve};
