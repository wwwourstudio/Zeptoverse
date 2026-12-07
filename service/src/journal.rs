//! The event log: append-only, hash-chained, fsync'd before an event takes effect.
//!
//! The state is never stored; it is rebuilt by replaying the log through the proved step
//! function. Only accepted events are logged, so on replay every event must be accepted again,
//! and the chain must be unbroken. Anything else means tampering, and the server refuses to start.

use crate::crypto::{Ed25519Auth, Sig};
use crate::engine::{Event, State};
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

pub struct Journal {
    file: File,
    pub seq: u64,
    head: String,
}

impl Journal {
    /// Opens (or creates) the log for this deployment and replays it onto `state`.
    pub fn open(path: &str, state: &mut State<Sig>, auth: &Ed25519Auth) -> Result<Journal, String> {
        let fp = format!("{:032x}", state.cfg.fingerprint);
        let exists = std::fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false);
        if !exists {
            let mut file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{path}: {e}"))?;
            let h = serde_json::to_string(&Header { zeptoverse_log: 1, fingerprint: fp.clone() }).unwrap();
            writeln!(file, "{h}").and_then(|_| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
            return Ok(Journal { file, seq: 0, head: fp });
        }
        let reader = BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?);
        let all: Vec<String> = reader.lines().collect::<Result<_, _>>().map_err(|e| e.to_string())?;
        let last_idx = all.len().saturating_sub(1);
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
        let mut torn = false;
        for (i, l) in lines.enumerate() {
            if l.trim().is_empty() {
                continue;
            }
            let line: Line = match serde_json::from_str(&l) {
                Ok(x) => x,
                // A crash mid-write leaves a partial last line. It was never fsync'd, so it was
                // never acknowledged: drop it. A bad line anywhere else is tampering.
                Err(_) if i + 1 == last_idx => {
                    torn = true;
                    break;
                }
                Err(e) => return Err(format!("log line {}: {e}", i + 2)),
            };
            let event = event_from_json(&line.event).map_err(|e| format!("log line {}: {e}", i + 2))?;
            let ev_json = serde_json::to_string(&event_to_json(&event)).unwrap();
            if line.seq != seq + 1 || line.prev != head || line.hash != link(&head, &ev_json) {
                return Err(format!("log line {}: hash chain broken — the log was altered", i + 2));
            }
            if !state.apply(auth, &event) {
                return Err(format!("log line {}: event no longer applies — the log was altered", i + 2));
            }
            head = line.hash;
            seq = line.seq;
        }
        if torn {
            Self::drop_torn_tail(path)?;
            eprintln!("zeptoverse: dropped a partial last log line (crash during write; never acknowledged)");
        }
        let file = OpenOptions::new().append(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        Ok(Journal { file, seq, head })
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
        let canon = event_to_json(event);
        let ev_json = serde_json::to_string(&canon).unwrap();
        let hash = link(&self.head, &ev_json);
        let line = Line { seq: self.seq + 1, prev: self.head.clone(), hash: hash.clone(), event: canon };
        writeln!(self.file, "{}", serde_json::to_string(&line).unwrap())?;
        self.file.sync_data()?;
        self.seq += 1;
        self.head = hash;
        Ok(self.seq)
    }

    pub fn head(&self) -> &str {
        &self.head
    }
}
