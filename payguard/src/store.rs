//! A durable log for payguard: every accepted command is appended as one JSON line, hash-chained
//! to the line before, and flushed to disk before `apply` returns. Opening the log replays every
//! command from the start, so the state after a restart is exactly the state before it.
//!
//! Replay re-checks every passkey and supplier signature, not just the hash chain. Someone who
//! edits the file and recomputes every hash still can't make an approval say something it didn't.
//!
//! Like the Zeptoverse journal: one writer at a time (a file lock), a torn last line from a crash
//! is dropped, and a line that doesn't fit names its line number.
use crate::{BankAccount, Error, Guard, SupplierRecord};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use zeptoverse::webauthn::{parse_public_key, Assertion, Passkey};

/// Bytes written as hex: a passkey assertion, an Ed25519 signature or an Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Hex(pub String);

impl From<Assertion> for Hex {
    fn from(a: Assertion) -> Hex {
        Hex(hex::encode(a.encode()))
    }
}
impl From<Signature> for Hex {
    fn from(s: Signature) -> Hex {
        Hex(hex::encode(s.to_bytes()))
    }
}
impl From<VerifyingKey> for Hex {
    fn from(k: VerifyingKey) -> Hex {
        Hex(hex::encode(k.to_bytes()))
    }
}

impl Hex {
    fn bytes(&self) -> Result<Vec<u8>, String> {
        hex::decode(&self.0).map_err(|_| "not hex".to_string())
    }
    fn assertion(&self) -> Result<Assertion, String> {
        Assertion::decode(&self.bytes()?)
    }
    fn ed_sig(&self) -> Result<Signature, String> {
        let b: [u8; 64] = self.bytes()?.try_into().map_err(|_| "an Ed25519 signature is 64 bytes")?;
        Ok(Signature::from_bytes(&b))
    }
    fn ed_key(&self) -> Result<VerifyingKey, String> {
        let b: [u8; 32] = self.bytes()?.try_into().map_err(|_| "an Ed25519 key is 32 bytes")?;
        VerifyingKey::from_bytes(&b).map_err(|e| format!("bad Ed25519 key: {e}"))
    }
}

/// A passkey as written in the log: the uncompressed P-256 point (hex), the site and its origins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySpec {
    pub key: String,
    pub rp_id: String,
    pub origins: Vec<String>,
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

/// One input to the guard, exactly as it arrived, signatures included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd")]
pub enum Command {
    Sync { records: Vec<SupplierRecord>, now: u64 },
    MarkKnownGood { supplier: u64, approver: usize, sig: Hex },
    RegisterSupplierKey { supplier: u64, key: Hex, approver: usize, sig: Hex },
    SupplierChange { supplier: u64, account: BankAccount, sig: Hex, now: u64 },
    Submit { supplier: u64, amount: u64, now: u64 },
    Approve { payment: u64, approver: usize, sig: Hex, now: u64 },
    Refuse { payment: u64, approver: usize, sig: Hex, now: u64 },
    Tick { now: u64 },
    AddApprover { passkey: PasskeySpec, by: usize, sig: Hex },
    RemoveApprover { index: usize, by: usize, sig: Hex },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The guard refused the command; nothing was written.
    Rejected(Error),
    /// A signature or key in the command couldn't be read; nothing was written.
    Malformed(String),
    /// The disk failed. The store refuses further commands until it is reopened.
    Io(String),
}

/// Runs one command on the guard. Returns the new payment's id for `Submit`, and whether the
/// command changed anything worth writing (a tick that cancels nothing doesn't).
fn run(g: &mut Guard, c: &Command) -> Result<(Option<u64>, bool), StoreError> {
    let bad = StoreError::Malformed;
    let rej = StoreError::Rejected;
    Ok(match c {
        Command::Sync { records, now } => {
            g.sync(records, *now);
            (None, true)
        }
        Command::MarkKnownGood { supplier, approver, sig } => {
            g.mark_known_good(*supplier, *approver, &sig.assertion().map_err(bad)?).map_err(rej)?;
            (None, true)
        }
        Command::RegisterSupplierKey { supplier, key, approver, sig } => {
            g.register_supplier_key(*supplier, key.ed_key().map_err(bad)?, *approver, &sig.assertion().map_err(bad)?).map_err(rej)?;
            (None, true)
        }
        Command::SupplierChange { supplier, account, sig, now } => {
            g.supplier_change(*supplier, account.clone(), &sig.ed_sig().map_err(bad)?, *now).map_err(rej)?;
            (None, true)
        }
        Command::Submit { supplier, amount, now } => (Some(g.submit(*supplier, *amount, *now).map_err(rej)?), true),
        Command::Approve { payment, approver, sig, now } => {
            g.approve(*payment, *approver, &sig.assertion().map_err(bad)?, *now).map_err(rej)?;
            (None, true)
        }
        Command::Refuse { payment, approver, sig, now } => {
            g.refuse(*payment, *approver, &sig.assertion().map_err(bad)?, *now).map_err(rej)?;
            (None, true)
        }
        Command::Tick { now } => (None, !g.tick(*now).is_empty()),
        Command::AddApprover { passkey, by, sig } => {
            g.add_approver(passkey.passkey().map_err(bad)?, *by, &sig.assertion().map_err(bad)?).map_err(rej)?;
            (None, true)
        }
        Command::RemoveApprover { index, by, sig } => {
            g.remove_approver(*index, *by, &sig.assertion().map_err(bad)?).map_err(rej)?;
            (None, true)
        }
    })
}

#[derive(Serialize, Deserialize)]
struct Genesis {
    payguard_log: u32,
    approvers: Vec<PasskeySpec>,
    hold_ticks: u64,
}

const VERSION: u32 = 1;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn line_hash(seq: u64, prev: &str, body: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("payguard store v1");
    h.update(&seq.to_be_bytes());
    h.update(prev.as_bytes());
    h.update(&(body.len() as u64).to_be_bytes());
    h.update(body.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

fn line(seq: u64, prev: &str, body: &serde_json::Value) -> (String, String) {
    let b = serde_json::to_string(body).expect("json");
    let hash = line_hash(seq, prev, &b);
    (format!("{{\"seq\":{seq},\"prev\":\"{prev}\",\"body\":{b},\"hash\":\"{hash}\"}}\n"), hash)
}

fn sync_dir(path: &str) -> std::io::Result<()> {
    match std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => File::open(d)?.sync_all(),
        None => File::open(".")?.sync_all(),
    }
}

/// Replays a log one line at a time: checks each line's place in the chain and its hash, then
/// re-runs its command, signatures included. Used to open a log, by `verify`, and by a standby for
/// every line it copies.
pub struct Replay {
    guard: Option<Guard>,
    /// Lines seen so far (the next line's seq).
    lines: u64,
    head: String,
    genesis: String,
    /// Lines up to here are covered by a snapshot: only their chain is checked.
    snap: Option<SnapFile>,
}

impl Default for Replay {
    fn default() -> Replay {
        Replay::new()
    }
}

impl Replay {
    pub fn new() -> Replay {
        Replay { guard: None, lines: 0, head: ZERO.to_string(), genesis: String::new(), snap: None }
    }

    fn with_snapshot(snap: SnapFile) -> Replay {
        Replay { snap: Some(snap), ..Replay::new() }
    }

    /// Checks and applies one line.
    pub fn line(&mut self, raw: &str) -> Result<(), String> {
        let v: serde_json::Value = serde_json::from_str(raw).map_err(|_| "not JSON".to_string())?;
        let (Some(s), Some(prev), Some(body), Some(hash)) = (v["seq"].as_u64(), v["prev"].as_str(), v.get("body"), v["hash"].as_str()) else {
            return Err("missing seq, prev, body or hash".into());
        };
        if s != self.lines || prev != self.head {
            return Err("out of place in the chain (a line was removed, added or moved)".into());
        }
        let b = serde_json::to_string(body).unwrap();
        if hash != line_hash(s, prev, &b) {
            return Err("hash doesn't match (the line was edited)".into());
        }
        if s == 0 {
            self.genesis = hash.to_string();
        }
        let covered = self.snap.as_ref().is_some_and(|sn| s <= sn.meta.seq);
        if covered {
            if s == 0 && self.snap.as_ref().is_some_and(|sn| sn.meta.genesis != hash) {
                return Err("the snapshot belongs to another log".into());
            }
            if self.snap.as_ref().is_some_and(|sn| sn.meta.seq == s) {
                let sn = self.snap.take().unwrap();
                if sn.meta.head != hash {
                    return Err(format!("the snapshot at line {s} doesn't match the log there: the log was rewritten"));
                }
                self.guard = Some(Guard::from_state(sn.state).map_err(|e| format!("snapshot: {e}"))?);
            }
        } else {
            match self.guard.as_mut() {
                None if s == 0 => {
                    let g: Genesis = serde_json::from_value(body.clone()).map_err(|e| format!("bad first line: {e}"))?;
                    if g.payguard_log != VERSION {
                        return Err(format!("log version {} isn't supported", g.payguard_log));
                    }
                    let approvers = g.approvers.iter().map(|p| p.passkey()).collect::<Result<Vec<_>, _>>()?;
                    if approvers.is_empty() {
                        return Err("no approvers".into());
                    }
                    self.guard = Some(Guard::new(approvers, g.hold_ticks));
                }
                None => return Err("no state to apply this line to".into()),
                Some(g) => {
                    let c: Command = serde_json::from_value(body.clone()).map_err(|e| format!("bad command: {e}"))?;
                    run(g, &c).map_err(|e| format!("command refused on replay: {e:?}"))?;
                }
            }
        }
        self.head = hash.to_string();
        self.lines += 1;
        Ok(())
    }

    /// The guard as of the last line, once there is one.
    pub fn guard(&self) -> Option<&Guard> {
        self.guard.as_ref()
    }

    pub fn lines(&self) -> u64 {
        self.lines
    }

    pub fn head(&self) -> &str {
        &self.head
    }

    fn finish(self, path: &str) -> Result<(Guard, u64, String, String), String> {
        if let Some(sn) = self.snap {
            return Err(format!("{path}: the snapshot is at line {} but the log ends at {}: the log was cut short", sn.meta.seq, self.lines.saturating_sub(1)));
        }
        let guard = self.guard.ok_or_else(|| format!("{path}: empty log"))?;
        Ok((guard, self.lines - 1, self.head, self.genesis))
    }
}

/// A standby re-checks every copied line exactly as a restart would.
#[cfg(feature = "net")]
impl zeptoverse::logship::Verify for Replay {
    fn verify(&mut self, line: &str) -> Result<(), String> {
        self.line(line)
    }
}

#[derive(Serialize, Deserialize)]
struct SnapMeta {
    payguard_snapshot: u32,
    seq: u64,
    head: String,
    /// The hash of the log's first line, which names its approvers and settings: the deployment.
    genesis: String,
    state_hash: String,
}

struct SnapFile {
    meta: SnapMeta,
    state: crate::GuardState,
}

/// The snapshot written next to a log.
pub fn snapshot_path(log: &str) -> String {
    format!("{log}.snap")
}

/// Reads and checks a snapshot. `Ok(None)` if there is none. It's trusted like the machine it's on
/// (it skips the signature checks of what it covers), so what can be checked is: its content
/// hash, its version, the guard's own consistency (approvers, payment order, the receipt chain),
/// and, while the log is read, that its first line and its position are on the log's chain.
fn read_snapshot(path: &str) -> Result<Option<SnapFile>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let (m, body) = text.split_once('\n').ok_or("no state")?;
    let meta: SnapMeta = serde_json::from_str(m).map_err(|e| format!("header: {e}"))?;
    if meta.payguard_snapshot != 1 {
        return Err(format!("snapshot version {} isn't supported", meta.payguard_snapshot));
    }
    if hex::encode(blake3::hash(body.as_bytes()).as_bytes()) != meta.state_hash {
        return Err("content doesn't match its hash".into());
    }
    let state: crate::GuardState = serde_json::from_str(body).map_err(|e| format!("state: {e}"))?;
    Guard::from_state(serde_json::from_str(body).map_err(|e| format!("state: {e}"))?)?; // checks only
    Ok(Some(SnapFile { meta, state }))
}

/// Writes a snapshot atomically: a temporary file, flushed, then renamed over the old one.
fn write_snapshot(path: &str, seq: u64, head: &str, genesis: &str, g: &Guard) -> std::io::Result<()> {
    let body = serde_json::to_string(&g.to_state()).map_err(std::io::Error::other)?;
    let meta = SnapMeta { payguard_snapshot: 1, seq, head: head.into(), genesis: genesis.into(),
                          state_hash: hex::encode(blake3::hash(body.as_bytes()).as_bytes()) };
    let tmp = format!("{path}.tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(serde_json::to_string(&meta).map_err(std::io::Error::other)?.as_bytes())?;
    f.write_all(b"\n")?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    sync_dir(path)
}

/// How to open a log.
#[derive(Clone, Debug)]
pub struct Options {
    /// Write a snapshot every this many lines (0: never). A restart then re-checks signatures only
    /// for the lines after the newest snapshot, so it doesn't slow down as the log grows.
    pub snapshot_every: u64,
    /// Ignore any snapshot and re-check every line from the start.
    pub full_replay: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options { snapshot_every: 10_000, full_replay: false }
    }
}

/// The guard plus its log.
pub struct Store {
    file: File,
    path: String,
    guard: Guard,
    seq: u64,
    head: String,
    genesis: String,
    poisoned: bool,
    snapshot_every: u64,
    from_snapshot: Option<u64>,
    #[cfg(feature = "net")]
    alerts: Option<std::sync::Arc<zeptoverse::alerts::Alerts>>,
}

/// Frees the log at once. Closing the file isn't enough: a child process starting at that moment
/// holds a copy of it, and the lock, until it runs its program.
impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Store {
    /// Starts a new log. Refuses if the file exists.
    pub fn create(path: &str, approvers: Vec<Passkey>, hold_ticks: u64) -> Result<Store, String> {
        if approvers.is_empty() {
            return Err("at least one approver".into());
        }
        let mut file = OpenOptions::new().create_new(true).append(true).read(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        file.try_lock().map_err(|_| format!("{path} is locked by another payguard"))?;
        let g = Genesis { payguard_log: VERSION, approvers: approvers.iter().map(PasskeySpec::from).collect(), hold_ticks };
        let (text, head) = line(0, ZERO, &serde_json::to_value(&g).unwrap());
        file.write_all(text.as_bytes()).and_then(|_| file.sync_all()).and_then(|_| sync_dir(path)).map_err(|e| format!("{path}: {e}"))?;
        // A stale snapshot of an earlier log with this name must not be read with this one.
        let _ = std::fs::remove_file(snapshot_path(path));
        Ok(Store { file, path: path.into(), guard: Guard::new(approvers, hold_ticks), seq: 0, genesis: head.clone(), head, poisoned: false,
                   snapshot_every: Options::default().snapshot_every, from_snapshot: None,
                   #[cfg(feature = "net")] alerts: None })
    }

    /// Opens a log with the default options (a snapshot every 10,000 lines).
    pub fn open(path: &str) -> Result<Store, String> {
        Self::open_with(path, Options::default())
    }

    /// Opens a log and replays it: checks every line's place in the chain and re-runs every
    /// command after the newest usable snapshot, signatures included. A torn last line (no newline)
    /// is dropped. A snapshot that fails its own checks is ignored, with a warning, and the whole
    /// log is re-checked; one that is checked but doesn't sit on this log's chain, or lies beyond
    /// its end, is an error: the log was rewritten or cut short.
    pub fn open_with(path: &str, opts: Options) -> Result<Store, String> {
        let mut file = OpenOptions::new().read(true).append(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        file.try_lock().map_err(|_| format!("{path} is locked by another payguard; refusing to start a second writer"))?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| format!("{path}: {e}"))?;
        if !text.ends_with('\n') {
            let keep = text.rfind('\n').map_or(0, |i| i + 1);
            text.truncate(keep);
            file.set_len(keep as u64).and_then(|_| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
        }
        let snap = if opts.full_replay {
            None
        } else {
            match read_snapshot(&snapshot_path(path)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("payguard: ignoring the snapshot of {path} ({e}); re-checking the whole log");
                    None
                }
            }
        };
        // A snapshot of another log (another first line: other approvers or settings) is ignored.
        let first = text.lines().next().and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok()).and_then(|v| v["hash"].as_str().map(str::to_string));
        let snap = match snap {
            Some(sn) if Some(&sn.meta.genesis) != first.as_ref() => {
                eprintln!("payguard: ignoring the snapshot of {path} (it belongs to another log); re-checking the whole log");
                None
            }
            s => s,
        };
        let from_snapshot = snap.as_ref().map(|s| s.meta.seq);
        let mut r = snap.map_or_else(Replay::new, Replay::with_snapshot);
        for (i, raw) in text.lines().enumerate() {
            r.line(raw).map_err(|e| format!("{path} line {}: {e}", i + 1))?;
        }
        let (guard, seq, head, genesis) = r.finish(path)?;
        Ok(Store { file, path: path.into(), guard, seq, head, genesis, poisoned: false, snapshot_every: opts.snapshot_every, from_snapshot,
                   #[cfg(feature = "net")] alerts: None })
    }

    /// The snapshot's line this store started from, if it used one.
    pub fn started_from_snapshot(&self) -> Option<u64> {
        self.from_snapshot
    }

    /// Sends a phone or webhook alert for each payment held and each warning about a supplier
    /// (changed bank details, a look-alike name, a shared account, a payment to a flagged account).
    /// Only commands applied from now on raise alerts; replaying the log raises none.
    #[cfg(feature = "net")]
    pub fn set_alerts(&mut self, alerts: std::sync::Arc<zeptoverse::alerts::Alerts>) {
        self.alerts = Some(alerts);
    }

    /// Runs a command; if the guard accepts it, writes it and flushes to disk before returning.
    /// Returns the new payment's id for `Submit`.
    pub fn apply(&mut self, c: &Command) -> Result<Option<u64>, StoreError> {
        if self.poisoned {
            return Err(StoreError::Io("an earlier write failed; reopen the log".into()));
        }
        let before = self.guard.receipts().len();
        let (id, changed) = run(&mut self.guard, c)?;
        if changed {
            let (text, hash) = line(self.seq + 1, &self.head, &serde_json::to_value(c).unwrap());
            if let Err(e) = self.file.write_all(text.as_bytes()).and_then(|_| self.file.sync_data()) {
                // The guard moved on but the disk didn't: stop, so memory and disk can't drift.
                self.poisoned = true;
                return Err(StoreError::Io(e.to_string()));
            }
            self.seq += 1;
            self.head = hash;
            if self.snapshot_every > 0 && self.seq.is_multiple_of(self.snapshot_every) {
                // A failed snapshot costs only restart time; the log is the truth.
                if let Err(e) = write_snapshot(&snapshot_path(&self.path), self.seq, &self.head, &self.genesis, &self.guard) {
                    eprintln!("payguard: snapshot at line {} failed ({e}); the log is unaffected", self.seq);
                }
            }
            // Alerts only for what is on disk.
            #[cfg(feature = "net")]
            self.alert_since(before);
        }
        let _ = before;
        Ok(id)
    }

    #[cfg(feature = "net")]
    fn alert_since(&self, before: usize) {
        let Some(a) = &self.alerts else { return };
        for r in &self.guard.receipts()[before..] {
            if let Some(al) = alert_for(&r.event) {
                a.raise(al);
            }
        }
    }

    /// Writes a snapshot now.
    pub fn snapshot(&self) -> std::io::Result<()> {
        write_snapshot(&snapshot_path(&self.path), self.seq, &self.head, &self.genesis, &self.guard)
    }

    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// The hash of the last line: a checkpoint someone can keep elsewhere.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// The last line's number (the first line, naming the approvers, is 0).
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

/// The alert for a receipt, if it calls for one: a held payment or a warning, all urgent.
#[cfg(feature = "net")]
fn alert_for(event: &str) -> Option<zeptoverse::alerts::Alert> {
    let v: serde_json::Value = serde_json::from_str(event).ok()?;
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let (kind, title, message) = match v["event"].as_str()? {
        "PaymentHeld" => ("hold", "DON'T PAY YET: payment held".to_string(),
            format!("Payment {} of {} to supplier {} is held: an approver must confirm it with a passkey by {}, or it is cancelled.",
                    n("payment"), n("amount"), n("supplier"), n("deadline"))),
        "PaymentCancelled" if v["reason"] == "FlaggedAccount" => ("warning", "Payment to a flagged account stopped".to_string(),
            format!("Payment {} of {} to supplier {} was cancelled: the account was refused before.", n("payment"), n("amount"), n("supplier"))),
        "BankDetailsChanged" => ("warning", "Supplier bank details changed".to_string(),
            format!("Supplier {} has a new bank account. The next payment to it is held until an approver confirms it.", n("supplier"))),
        "LookAlike" => ("warning", "Look-alike supplier name".to_string(),
            format!("Supplier {}'s name looks like supplier {}'s. Payments to it are held.", n("supplier"), n("resembles"))),
        "SharedAccount" => ("warning", "Two suppliers, one bank account".to_string(),
            format!("Supplier {} lists the same bank account as supplier {}. Payments to it are held.", n("supplier"), n("with"))),
        _ => return None,
    };
    let json = serde_json::json!({ "source": "payguard", "type": kind, "title": title, "message": message, "event": v }).to_string();
    Some(zeptoverse::alerts::Alert { urgent: true, title, message, json })
}

/// What `verify` reports about a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub lines: u64,
    pub head: String,
    pub payments: usize,
    pub torn_tail: bool,
}

/// Checks a log without changing it or taking its lock: the chain, every command and every
/// signature, from the start (it ignores snapshots). A torn last line is reported, not removed.
pub fn verify(path: &str) -> Result<Summary, String> {
    let mut text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let torn_tail = !text.is_empty() && !text.ends_with('\n');
    if torn_tail {
        text.truncate(text.rfind('\n').map_or(0, |i| i + 1));
    }
    let mut r = Replay::new();
    for (i, raw) in text.lines().enumerate() {
        r.line(raw).map_err(|e| format!("{path} line {}: {e}", i + 1))?;
    }
    let (g, seq, head, _) = r.finish(path)?;
    Ok(Summary { lines: seq + 1, head, payments: g.payment_count(), torn_tail })
}

/// Writes a log with a correct hash chain without running the commands. For tests and tools:
/// `Store::open` still re-runs every command and refuses one whose signatures don't fit.
pub fn write_unchecked(path: &str, approvers: Vec<Passkey>, hold_ticks: u64, cmds: &[Command]) -> std::io::Result<()> {
    let g = Genesis { payguard_log: VERSION, approvers: approvers.iter().map(PasskeySpec::from).collect(), hold_ticks };
    let (mut out, mut head) = line(0, ZERO, &serde_json::to_value(&g).unwrap());
    for (i, c) in cmds.iter().enumerate() {
        let (t, h) = line(i as u64 + 1, &head, &serde_json::to_value(c).unwrap());
        out.push_str(&t);
        head = h;
    }
    std::fs::write(path, out)
}

/// A standby copy of a leader's log at `path`: `step` copies new lines, each re-checked by
/// `Replay` (chain, rules, every signature) before it's written; `promote` then hands back the
/// path, for `Store::open`. The leader's log is served by `zv-logship` (or `logship::serve`).
#[cfg(feature = "net")]
pub fn standby(path: &str, leader: &str, token: String, pq_only: bool, ca: Option<&str>)
    -> Result<zeptoverse::logship::Standby<Replay>, String> {
    let client = zeptoverse::logship::LogClient::new(leader, token, pq_only, ca)?;
    zeptoverse::logship::Standby::open(path, client, Replay::new())
}
