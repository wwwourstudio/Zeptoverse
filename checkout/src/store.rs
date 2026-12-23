//! The service's log on disk: one line per step, each `<hash> <step as JSON>`, where the hash
//! covers the line before. A line is flushed to disk before the step it describes is acted on.
//!
//! One writer at a time (a file lock). A last line cut off by a crash is dropped: nothing was done
//! about it yet. Any other line that doesn't fit is refused by number.
use crate::{Addr, CancelReason, Canceller, Config, PaymentId};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use zeptoverse::webauthn::{parse_public_key, Assertion, Passkey};

/// A passkey as written in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PasskeySpec {
    key: String,
    rp_id: String,
    origins: Vec<String>,
}
impl From<&Passkey> for PasskeySpec {
    fn from(p: &Passkey) -> PasskeySpec {
        PasskeySpec { key: hex::encode(p.key.to_sec1_point(false).as_bytes()), rp_id: p.rp_id.clone(), origins: p.origins.clone() }
    }
}
impl PasskeySpec {
    pub(crate) fn passkey(&self) -> Result<Passkey, String> {
        Ok(Passkey { key: parse_public_key(&self.key)?, rp_id: self.rp_id.clone(), origins: self.origins.clone() })
    }
}

/// A passkey signature as written in the log (hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Signed(String);
impl From<&Assertion> for Signed {
    fn from(a: &Assertion) -> Signed {
        Signed(hex::encode(a.encode()))
    }
}
impl Signed {
    pub(crate) fn assertion(&self) -> Option<Assertion> {
        Assertion::decode(&hex::decode(&self.0).ok()?).ok()
    }
}

/// Why an order was paid out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum How {
    Instant,
    HoldEnded,
    /// The buyer confirmed delivery, with this signature.
    Confirmed(Signed),
    /// The escrow had already paid when we looked.
    FoundLate,
}

/// What became of a quote that never turned into an order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Unopened {
    Unpaid,
    Refunded,
    /// The money left the escrow, but not to the buyer. This service never does that.
    PaidOut,
}

/// Everything that changes the service's state. Replaying these in order rebuilds it exactly.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "ev")]
pub(crate) enum Event {
    Buyer { addr: Addr, passkey: PasskeySpec, guardian: Option<PasskeySpec> },
    Merchant { addr: Addr, deposit: u64 },
    Quote { buyer: Addr, merchant: Addr, amount: u64, now: u64 },
    Unopened { #[serde(with = "hex::serde")] salt: [u8; 32], why: Unopened },
    Open { #[serde(with = "hex::serde")] salt: [u8; 32], #[serde(with = "hex::serde")] payment: PaymentId, now: u64 },
    /// A cancel was accepted. Written before the escrow is asked for the refund.
    Cancel { id: u64, by: Canceller, sig: Signed, now: u64 },
    /// The escrow refused to pay out because its time was up, so the buyer is refunded instead.
    Expired { id: u64 },
    Released { id: u64, how: How, now: u64 },
    Cancelled { id: u64, reason: CancelReason },
    /// The service was working at this time.
    Alive { now: u64 },
    /// The service is back after a stop: buyers get back the time they couldn't cancel in.
    Back { now: u64 },
}

impl Event {
    pub(crate) fn time(&self) -> Option<u64> {
        match self {
            Event::Quote { now, .. } | Event::Open { now, .. } | Event::Cancel { now, .. } | Event::Released { now, .. } | Event::Alive { now } | Event::Back { now } => Some(*now),
            Event::Buyer { .. } | Event::Merchant { .. } | Event::Unopened { .. } | Event::Expired { .. } | Event::Cancelled { .. } => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Head {
    checkout_log: u32,
    config: Config,
}

const VERSION: u32 = 1;
const START: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn line_hash(prev: &str, body: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("checkout log v1");
    h.update(prev.as_bytes());
    h.update(body.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

/// Lines with correct hashes for these steps, without checking the steps. For tests and tools:
/// `Service::reopen` still re-checks every step and refuses one whose signature doesn't fit.
pub fn chained(bodies: &[String]) -> String {
    let (mut out, mut prev) = (String::new(), START.to_string());
    for b in bodies {
        prev = line_hash(&prev, b);
        out += &format!("{prev} {b}\n");
    }
    out
}

/// Steps read back from a log, each with its line number.
pub(crate) type Steps = Vec<(usize, Event)>;

pub(crate) struct Log {
    pub(crate) file: File,
    head: String,
}

/// Frees the log at once. Closing the file isn't enough: a child process starting at that moment
/// holds a copy of it, and the lock, until it runs its program.
impl Drop for Log {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Log {
    pub(crate) fn create(path: &str, config: &Config) -> Result<Log, String> {
        let at = |e: std::io::Error| format!("{path}: {e}");
        let file = OpenOptions::new().create_new(true).append(true).read(true).open(path).map_err(at)?;
        file.try_lock().map_err(|_| format!("{path} is in use by another service"))?;
        let mut log = Log { file, head: START.into() };
        log.write(&Head { checkout_log: VERSION, config: config.clone() }).map_err(|e| format!("{path}: {e}"))?;
        // The file's name has to survive a power cut too, not only its contents.
        let dir = std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        File::open(dir).and_then(|d| d.sync_all()).map_err(at)?;
        Ok(log)
    }

    /// Reads a log back: the settings, then each step with its line number.
    pub(crate) fn open(path: &str) -> Result<(Log, Config, Steps), String> {
        let at = |e: std::io::Error| format!("{path}: {e}");
        let mut file = OpenOptions::new().read(true).append(true).open(path).map_err(at)?;
        file.try_lock().map_err(|_| format!("{path} is in use by another service"))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(at)?;
        let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if keep == 0 {
            return Err(format!("{path}: no complete line"));
        }
        if keep < bytes.len() {
            bytes.truncate(keep);
            file.set_len(keep as u64).and_then(|_| file.sync_all()).map_err(at)?;
        }
        let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not text"))?;
        let (mut head, mut config, mut events) = (START.to_string(), None, Vec::new());
        for (i, line) in text.lines().enumerate() {
            let err = |m: String| format!("{path} line {}: {m}", i + 1);
            let (hash, body) = line.split_once(' ').ok_or_else(|| err("not a log line".into()))?;
            if hash != line_hash(&head, body) {
                return Err(err("doesn't follow from the line before (something was changed, removed or moved)".into()));
            }
            if config.is_none() {
                let h: Head = serde_json::from_str(body).map_err(|e| err(e.to_string()))?;
                if h.checkout_log != VERSION {
                    return Err(err(format!("log version {} isn't supported", h.checkout_log)));
                }
                config = Some(h.config);
            } else {
                events.push((i + 1, serde_json::from_str(body).map_err(|e| err(e.to_string()))?));
            }
            head = hash.to_string();
        }
        let config = config.ok_or_else(|| format!("{path}: empty"))?;
        Ok((Log { file, head }, config, events))
    }

    /// Adds a line and flushes it to disk.
    pub(crate) fn write<T: Serialize>(&mut self, step: &T) -> Result<(), String> {
        let body = serde_json::to_string(step).map_err(|e| e.to_string())?;
        let hash = line_hash(&self.head, &body);
        self.file.write_all(format!("{hash} {body}\n").as_bytes()).and_then(|_| self.file.sync_data()).map_err(|e| e.to_string())?;
        self.head = hash;
        Ok(())
    }

    pub(crate) fn head(&self) -> &str {
        &self.head
    }
}

/// Replays a log one line at a time, as `Service::reopen` does: each line's hash must follow from
/// the one before, and each step is checked against the rules and its signatures before it's
/// applied. A standby runs every copied line through this before writing it.
pub struct Replay {
    head: String,
    lines: u64,
    service: Option<crate::Service>,
}

impl Default for Replay {
    fn default() -> Replay {
        Replay::new()
    }
}

impl Replay {
    pub fn new() -> Replay {
        Replay { head: START.into(), lines: 0, service: None }
    }

    /// Checks and applies one line.
    pub fn line(&mut self, raw: &str) -> Result<(), String> {
        let (hash, body) = raw.split_once(' ').ok_or("not a log line")?;
        if hash != line_hash(&self.head, body) {
            return Err("doesn't follow from the line before (something was changed, removed or moved)".into());
        }
        match self.service.as_mut() {
            None => {
                let h: Head = serde_json::from_str(body).map_err(|e| e.to_string())?;
                if h.checkout_log != VERSION {
                    return Err(format!("log version {} isn't supported", h.checkout_log));
                }
                self.service = Some(crate::Service::new(h.config));
            }
            Some(s) => {
                let ev: Event = serde_json::from_str(body).map_err(|e| e.to_string())?;
                s.apply(&ev).map_err(|e| format!("refused: {e:?}"))?;
            }
        }
        self.head = hash.to_string();
        self.lines += 1;
        Ok(())
    }

    /// The service as of the last line (in memory only).
    pub fn service(&self) -> Option<&crate::Service> {
        self.service.as_ref()
    }

    pub fn lines(&self) -> u64 {
        self.lines
    }

    pub fn head(&self) -> &str {
        &self.head
    }
}

#[cfg(feature = "net")]
impl zeptoverse::logship::Verify for Replay {
    fn verify(&mut self, line: &str) -> Result<(), String> {
        self.line(line)
    }
}

/// A standby copy of a leader's log at `path`: `step` copies new lines, each re-checked by
/// `Replay` before it's written; `promote` then hands back the path, for `Service::reopen`. The
/// leader's log is served by `zv-logship` (or `zeptoverse::logship::serve`).
#[cfg(feature = "net")]
pub fn standby(path: &str, leader: &str, token: String, pq_only: bool, ca: Option<&str>)
    -> Result<zeptoverse::logship::Standby<Replay>, String> {
    let client = zeptoverse::logship::LogClient::new(leader, token, pq_only, ca)?;
    zeptoverse::logship::Standby::open(path, client, Replay::new())
}
