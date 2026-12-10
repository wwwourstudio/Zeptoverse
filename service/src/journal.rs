//! The event log: append-only, hash-chained, fsync'd before an event takes effect.
//!
//! The state is never stored; it is rebuilt by replaying the log through the proved step
//! function. Only accepted events are logged, so on replay every event must be accepted again,
//! and the chain must be unbroken. Anything else means tampering, and the server refuses to start.

use crate::crypto::{Ed25519Auth, Sig};
use crate::engine::{Event, State, N};
use crate::wire::{event_from_json, event_to_json};
use serde_json::Value;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};

#[derive(Serialize, Deserialize)]
struct Header {
    zeptoverse_log: u32,
    fingerprint: String,
}

#[derive(Serialize, Deserialize)]
struct Line {
    seq: u64,
    prev: String,
    hash: String,
    event: Value,
}

fn link(prev: &str, event_json: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("zeptoverse log v1");
    h.update(prev.as_bytes());
    h.update(event_json.as_bytes());
    h.finalize().to_hex().to_string()
}

/// A (seq, hash) the log must still contain: kept outside the server (a monitor, a witness,
/// a printout), it turns "the log was cut short" from silent into fatal.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub seq: u64,
    pub hash: String,
}

impl std::str::FromStr for Checkpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, b) = s.split_once(':').ok_or("checkpoint must be SEQ:HASH")?;
        Ok(Checkpoint { seq: a.parse().map_err(|_| "bad checkpoint seq")?, hash: b.to_lowercase() })
    }
}

pub struct Journal {
    file: File,
    pub seq: u64,
    head: String,
    /// The newest event in the log when it was opened.
    pub last: Option<Event<Sig>>,
}

impl Journal {
    /// Opens (or creates) the log for this deployment and replays it onto `state`.
    pub fn open(path: &str, state: &mut State<Sig>, auth: &Ed25519Auth) -> Result<Journal, String> {
        Self::open_checked(path, state, auth, &[])
    }

    /// As `open`, and fails unless the log still contains every checkpoint.
    pub fn open_checked(path: &str, state: &mut State<Sig>, auth: &Ed25519Auth, checkpoints: &[Checkpoint]) -> Result<Journal, String> {
        Self::open_from(path, state, auth, checkpoints, None)
    }

    /// As `open_checked`, starting from a snapshot: every log line's hash chain is still checked,
    /// but events up to the snapshot aren't re-applied (no signature checks), and the snapshot's
    /// position must be on the chain with the same head.
    pub fn open_from(path: &str, state: &mut State<Sig>, auth: &Ed25519Auth, checkpoints: &[Checkpoint],
                     snap: Option<Snapshot>) -> Result<Journal, String> {
        let fp = format!("{:032x}", state.cfg.fingerprint);
        // One writer per log, enforced by the OS: a second server would fork the chain.
        let mut file = OpenOptions::new().create(true).append(true).read(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        file.try_lock().map_err(|_| format!("{path} is locked by another running zeptoverse; refusing to start a second writer"))?;
        let exists = file.metadata().map(|m| m.len() > 0).unwrap_or(false);
        if !exists {
            if let Some(c) = checkpoints.first() {
                return Err(format!("log is empty but must contain checkpoint {}:{}", c.seq, c.hash));
            }
            let h = serde_json::to_string(&Header { zeptoverse_log: 1, fingerprint: fp.clone() }).unwrap();
            file.write_all(format!("{h}\n").as_bytes()).and_then(|_| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
            return Ok(Journal { file, seq: 0, head: fp, last: None });
        }
        let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        // Every acknowledged line ends in a newline (written in one call, then fsync'd, then
        // acknowledged). Only bytes after the last newline can be a crash's torn write.
        let torn = !raw.ends_with(b"\n");
        let reader = BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?);
        let mut all: Vec<String> = reader.lines().collect::<Result<_, _>>().map_err(|e| e.to_string())?;
        if torn {
            all.pop();
        }
        let mut lines = all.into_iter();
        let first = lines.next().ok_or("empty log")?;
        let header: Header = serde_json::from_str(&first).map_err(|e| format!("log header: {e}"))?;
        if header.fingerprint != fp {
            return Err(format!(
                "log belongs to deployment {} but this deployment is {fp}; refusing to replay",
                header.fingerprint
            ));
        }
        let mut head = fp;
        let mut seq = 0u64;
        let mut hashes: Vec<String> = Vec::new();
        let mut last = None;
        let mut snap = snap;
        if let Some(sn) = &snap {
            if sn.state.cfg != state.cfg {
                return Err("snapshot is of a different deployment".into());
            }
            if sn.seq == 0 {
                snap = None;
            }
        }
        for (i, l) in lines.enumerate() {
            let line: Line = serde_json::from_str(&l).map_err(|e| format!("log line {}: {e} — the log was altered", i + 2))?;
            let event = event_from_json(&line.event).map_err(|e| format!("log line {}: {e}", i + 2))?;
            let ev_json = serde_json::to_string(&event_to_json(&event)).unwrap();
            if line.seq != seq + 1 || line.prev != head || line.hash != link(&head, &ev_json) {
                return Err(format!("log line {}: hash chain broken — the log was altered", i + 2));
            }
            let covered = snap.as_ref().is_some_and(|sn| line.seq <= sn.seq);
            if covered {
                if snap.as_ref().is_some_and(|sn| line.seq == sn.seq) {
                    let sn = snap.take().unwrap();
                    if sn.head != line.hash {
                        return Err(format!("snapshot at {} doesn't match the log there (head {} vs {})", sn.seq, sn.head, line.hash));
                    }
                    let cap = state.settled_cap;
                    *state = sn.state;
                    state.settled_cap = cap;
                }
            } else if auth.precheck(&event).is_some() || !state.apply(&crate::crypto::WithOpen::new(auth, &event), &event) {
                return Err(format!("log line {}: event no longer applies — the log was altered", i + 2));
            }
            // An accepted open (re-checked above, or covered by the snapshot) registers its key,
            // so the keys of opened accounts come back in log order.
            auth.record(&event);
            head = line.hash;
            seq = line.seq;
            hashes.push(head.clone());
            last = Some(event);
        }
        if let Some(sn) = snap {
            return Err(format!("snapshot is at {} but the log ends at {seq} — the log was cut short", sn.seq));
        }
        if let Some(k) = state.accounts.iter().find(|&&k| auth.get(k).is_none()) {
            return Err(format!("account {k} has no key in the log — the log or snapshot was altered"));
        }
        for c in checkpoints {
            match hashes.get((c.seq as usize).wrapping_sub(1)) {
                _ if c.seq == 0 => {}
                Some(h) if *h == c.hash => {}
                Some(_) => return Err(format!("checkpoint {}:{} does not match the log — the log was rewritten", c.seq, c.hash)),
                None => return Err(format!("log ends at {seq} but checkpoint {} exists — the log was cut short (rollback)", c.seq)),
            }
        }
        if torn {
            Self::drop_torn_tail(path)?;
            eprintln!("zeptoverse: dropped a partial last log line (crash during write; never acknowledged)");
        }
        Ok(Journal { file, seq, head, last })
    }

    fn drop_torn_tail(path: &str) -> Result<(), String> {
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        let body = if data.ends_with(b"\n") { &data[..data.len() - 1] } else { &data[..] };
        let cut = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let f = OpenOptions::new().write(true).open(path).map_err(|e| e.to_string())?;
        f.set_len(cut as u64).and_then(|_| f.sync_all()).map_err(|e| e.to_string())
    }

    /// Durably appends an accepted event. Call before committing it to memory.
    pub fn append(&mut self, event: &Event<Sig>) -> std::io::Result<u64> {
        self.append_all(std::slice::from_ref(event))
    }

    /// Appends events that belong together (a transfer and the advice that holds it) with one
    /// write call and one fsync, so they reach the disk together or, after a crash mid-write, the
    /// tail rule drops the partial one. Returns the last sequence number.
    pub fn append_all(&mut self, events: &[Event<Sig>]) -> std::io::Result<u64> {
        let (buf, seq, head) = self.render(events);
        // One write call for all of it, newlines included: see the tail rule in `open`.
        self.file.write_all(buf.as_bytes())?;
        self.file.sync_data()?;
        self.seq = seq;
        self.head = head;
        Ok(self.seq)
    }

    fn render(&self, events: &[Event<Sig>]) -> (String, u64, String) {
        let (mut seq, mut head, mut buf) = (self.seq, self.head.clone(), String::new());
        for event in events {
            let canon = event_to_json(event);
            let ev_json = serde_json::to_string(&canon).unwrap();
            let hash = link(&head, &ev_json);
            seq += 1;
            let line = Line { seq, prev: head, hash: hash.clone(), event: canon };
            buf.push_str(&serde_json::to_string(&line).unwrap());
            buf.push('\n');
            head = hash;
        }
        (buf, seq, head)
    }

    /// For group commit: chains `events` onto the log in memory and returns the bytes to write
    /// (in this order, after everything staged before) with the new sequence number and head.
    /// The caller must not acknowledge them until a writer has written and synced those bytes.
    pub fn stage(&mut self, events: &[Event<Sig>]) -> (String, u64, String) {
        let (buf, seq, head) = self.render(events);
        self.seq = seq;
        self.head = head.clone();
        (buf, seq, head)
    }

    /// A second handle on the log file for the group-commit writer (appends only).
    pub fn writer(&self) -> std::io::Result<File> {
        self.file.try_clone()
    }

    /// `SEQ:HASH` of the newest entry, for storing outside the server as a checkpoint.
    pub fn checkpoint(&self) -> String {
        format!("{}:{}", self.seq, self.head)
    }

    pub fn head(&self) -> &str {
        &self.head
    }
}

/// A saved state at a log position, so a restart needn't re-check every signature since genesis.
/// It's trusted like the machine it's on (it skips signature checks for what it covers), so
/// loading it checks what can be checked: the deployment, the content hash, the log's hash chain
/// at its position, and the conservation and solvency invariants. `zeptoverse --full-replay`
/// ignores snapshots.
pub struct Snapshot {
    pub seq: u64,
    pub head: String,
    pub state: State<Sig>,
}

#[derive(Serialize, Deserialize)]
struct SnapMeta {
    zeptoverse_snapshot: u32,
    seq: u64,
    head: String,
    fingerprint: String,
    state_hash: String,
}

impl Snapshot {
    /// Writes `path` atomically: a temporary file, fsync'd, then renamed over the old one.
    pub fn write(path: &str, seq: u64, head: &str, state: &State<Sig>) -> std::io::Result<()> {
        let body = serde_json::to_string(state).map_err(std::io::Error::other)?;
        let meta = SnapMeta { zeptoverse_snapshot: 1, seq, head: head.to_string(),
                              fingerprint: format!("{:032x}", state.cfg.fingerprint),
                              state_hash: blake3::hash(body.as_bytes()).to_hex().to_string() };
        let tmp = format!("{path}.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(serde_json::to_string(&meta).map_err(std::io::Error::other)?.as_bytes())?;
        f.write_all(b"\n")?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// Reads and checks a snapshot. `Ok(None)` if there is none.
    pub fn read(path: &str, fingerprint: N) -> Result<Option<Snapshot>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{path}: {e}")),
        };
        let (m, body) = text.split_once('\n').ok_or("snapshot: no state")?;
        let meta: SnapMeta = serde_json::from_str(m).map_err(|e| format!("snapshot header: {e}"))?;
        if meta.fingerprint != format!("{fingerprint:032x}") {
            return Err("snapshot is of a different deployment".into());
        }
        if blake3::hash(body.as_bytes()).to_hex().as_str() != meta.state_hash {
            return Err("snapshot content doesn't match its hash".into());
        }
        let state: State<Sig> = serde_json::from_str(body).map_err(|e| format!("snapshot state: {e}"))?;
        // Zeptoverse's invariant, the parts a snapshot could break: money conserved, everyone solvent.
        if crate::engine::total(&state.accounts, &state.bal) != Some(state.supply) {
            return Err("snapshot fails conservation: balances don't add up to the supply".into());
        }
        let set: std::collections::BTreeSet<N> = state.accounts.iter().copied().collect();
        if set != state.account_set || set.len() != state.accounts.len() || !state.cfg.accounts.iter().all(|k| set.contains(k)) {
            return Err("snapshot's account list is inconsistent".into());
        }
        if state.accounts.iter().any(|&p| state.queued_by(p) > state.bal.get(p)) {
            return Err("snapshot fails solvency: someone has queued more than they hold".into());
        }
        Ok(Some(Snapshot { seq: meta.seq, head: meta.head, state }))
    }
}
