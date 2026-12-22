//! The log's hash chain and its replay, with no files: shared by the server's journal (which adds
//! the disk), a standby (which checks lines from its leader) and the browser SDK (which checks a
//! log someone hands it, offline). One implementation, so the three can't disagree about what a
//! valid log is.

use crate::crypto::{KeyAuth, Sig, WithOpen};
use crate::engine::{Event, State};
use crate::wire::{event_from_json, event_to_json};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// A log file's first line.
#[derive(Serialize, Deserialize)]
pub(crate) struct Header {
    pub(crate) zeptoverse_log: u32,
    pub(crate) fingerprint: String,
    /// A rotated log continues the chain after event `from_seq`, whose hash is `from_head`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) from_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) from_head: Option<String>,
}

/// Every other line: one event, chained to the one before.
#[derive(Serialize, Deserialize)]
pub(crate) struct Line {
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) hash: String,
    pub(crate) event: Value,
}

/// The hash of an event that follows `prev`. The first event follows the deployment fingerprint.
pub(crate) fn link(prev: &str, event_json: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("zeptoverse log v1");
    h.update(prev.as_bytes());
    h.update(event_json.as_bytes());
    h.finalize().to_hex().to_string()
}

pub(crate) fn parse_header(first: &str, fp: &str) -> Result<Header, String> {
    let header: Header = serde_json::from_str(first).map_err(|e| format!("log header: {e}"))?;
    if header.fingerprint != fp {
        return Err(format!("log belongs to deployment {} but this deployment is {fp}; refusing to replay", header.fingerprint));
    }
    Ok(header)
}

/// Checks one log line against the chain as it stands: it must be event `seq + 1`, continue
/// `head`, and its hash must be the hash of its own event. Returns the event and its hash. This
/// proves the line extends the log; whether the event is allowed (signatures, balances, holds) is
/// the engine's to say when it is applied.
pub fn check_line(text: &str, seq: u64, head: &str) -> Result<(Event<Sig>, String), String> {
    let line: Line = serde_json::from_str(text).map_err(|e| format!("not a log line: {e}"))?;
    let event = event_from_json(&line.event)?;
    let ev_json = serde_json::to_string(&event_to_json(&event)).unwrap();
    if line.seq != seq + 1 {
        return Err(format!("expected event {} but got event {}", seq + 1, line.seq));
    }
    if line.prev != head {
        return Err(format!("event {} doesn't continue this log (it follows {}, this log is at {head})", line.seq, line.prev));
    }
    if line.hash != link(head, &ev_json) {
        return Err(format!("event {}'s hash doesn't match its content — it was altered", line.seq));
    }
    Ok((event, line.hash))
}

/// The hash a log line carries, read without checking it.
pub fn line_hash(text: &str) -> Option<(u64, String)> {
    let line: Line = serde_json::from_str(text).ok()?;
    Some((line.seq, line.hash))
}

/// Replays a log from genesis, the way the server does with `--full-replay`: every line's place
/// in the chain, every signature and every rule of the proved step function. Feed it each file's
/// header, then its lines, oldest file first (sealed segments, then the active log).
pub struct Replay {
    pub state: State<Sig>,
    pub auth: KeyAuth,
    fp: String,
    pub seq: u64,
    pub head: String,
    /// Positions whose hash must match (checkpoints kept outside the server).
    want: BTreeMap<u64, String>,
    /// How many of them matched.
    pub matched: Vec<u64>,
}

impl Replay {
    /// From a deployment's genesis state and keys.
    pub fn new(state: State<Sig>, auth: KeyAuth) -> Replay {
        let fp = format!("{:032x}", state.cfg.fingerprint);
        Replay { state, auth, head: fp.clone(), fp, seq: 0, want: BTreeMap::new(), matched: Vec::new() }
    }

    /// Adds a checkpoint (`SEQ:HASH`) the log must contain.
    pub fn expect(&mut self, seq: u64, hash: &str) -> Result<(), String> {
        let h = hash.trim().to_lowercase();
        if seq == 0 || h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("checkpoint {seq}:{hash} is not SEQ:HASH (a 64-character hex hash)"));
        }
        self.want.insert(seq, h);
        Ok(())
    }

    /// A file's first line. It must belong to this deployment and start where the chain is.
    pub fn header(&mut self, text: &str) -> Result<(), String> {
        let h = parse_header(text, &self.fp)?;
        let from = h.from_seq.unwrap_or(0);
        let from_head = h.from_head.unwrap_or_else(|| self.fp.clone());
        if from != self.seq {
            return Err(if self.seq == 0 {
                format!("this log continues after event {from}: add the sealed segments before it (LOG.seg.…), oldest first")
            } else if from > self.seq {
                format!("this file starts after event {from} but the chain so far ends at {}: a segment is missing between them", self.seq)
            } else {
                format!("this file starts after event {from} but the chain is already at {}: the files overlap or are out of order", self.seq)
            });
        }
        if from_head != self.head {
            return Err(format!("this file says event {from}'s hash is {from_head}, but the log so far has {} — the files don't belong together", self.head));
        }
        Ok(())
    }

    /// One event line. Returns the event it applied.
    pub fn line(&mut self, text: &str) -> Result<Event<Sig>, String> {
        let (event, hash) = check_line(text, self.seq, &self.head)?;
        let at = self.seq + 1;
        if let Some(r) = self.auth.precheck(&event) {
            return Err(format!("event {at} is refused by the proved rules ({r}) — the log was altered"));
        }
        if !self.state.apply(&WithOpen::new(&self.auth, &event), &event) {
            return Err(format!("event {at} is refused by the proved rules (a bad signature, or something they forbid) — the log was altered"));
        }
        self.auth.record(&event);
        if let Some(w) = self.want.get(&at) {
            if *w != hash {
                return Err(format!("checkpoint {at}:{w} doesn't match the log (it has {hash} there) — the log was rewritten"));
            }
            self.matched.push(at);
        }
        self.seq = at;
        self.head = hash;
        Ok(event)
    }

    /// After the last line: every checkpoint must have been reached.
    pub fn finish(&self) -> Result<(), String> {
        if let Some((s, h)) = self.want.range(self.seq + 1..).next() {
            return Err(format!("the log ends at event {} but checkpoint {s}:{h} is past that — the log was cut short (rolled back)", self.seq));
        }
        if let Some(k) = self.state.accounts.iter().find(|&&k| self.auth.get(k).is_none()) {
            return Err(format!("account {k} has no key in the log — the log was altered"));
        }
        Ok(())
    }

    /// `SEQ:HASH` of where the replay is.
    pub fn checkpoint(&self) -> String {
        format!("{}:{}", self.seq, self.head)
    }
}
