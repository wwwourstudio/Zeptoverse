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
    fn passkey(&self) -> Result<Passkey, String> {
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

/// The guard plus its log.
pub struct Store {
    file: File,
    guard: Guard,
    seq: u64,
    head: String,
    poisoned: bool,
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
        Ok(Store { file, guard: Guard::new(approvers, hold_ticks), seq: 0, head, poisoned: false })
    }

    /// Opens a log and replays it: checks every line's place in the chain and re-runs every
    /// command, signatures included. A torn last line (no newline) is dropped.
    pub fn open(path: &str) -> Result<Store, String> {
        let mut file = OpenOptions::new().read(true).append(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        file.try_lock().map_err(|_| format!("{path} is locked by another payguard; refusing to start a second writer"))?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| format!("{path}: {e}"))?;
        if !text.ends_with('\n') {
            let keep = text.rfind('\n').map_or(0, |i| i + 1);
            text.truncate(keep);
            file.set_len(keep as u64).and_then(|_| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
        }
        let (guard, seq, head) = replay(path, &text)?;
        Ok(Store { file, guard, seq, head, poisoned: false })
    }


    /// Runs a command; if the guard accepts it, writes it and flushes to disk before returning.
    /// Returns the new payment's id for `Submit`.
    pub fn apply(&mut self, c: &Command) -> Result<Option<u64>, StoreError> {
        if self.poisoned {
            return Err(StoreError::Io("an earlier write failed; reopen the log".into()));
        }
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
        }
        Ok(id)
    }

    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// The hash of the last line: a checkpoint someone can keep elsewhere.
    pub fn head(&self) -> &str {
        &self.head
    }
}

/// Checks a log's chain and re-runs every command. Returns the guard, the last line's number and
/// its hash.
fn replay(path: &str, text: &str) -> Result<(Guard, u64, String), String> {
    let mut guard: Option<Guard> = None;
    let mut head = ZERO.to_string();
    let mut seq = 0;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let err = |m: &str| format!("{path} line {n}: {m}");
        let v: serde_json::Value = serde_json::from_str(raw).map_err(|_| err("not JSON"))?;
        let (Some(s), Some(prev), Some(body), Some(hash)) = (v["seq"].as_u64(), v["prev"].as_str(), v.get("body"), v["hash"].as_str()) else {
            return Err(err("missing seq, prev, body or hash"));
        };
        if s != i as u64 || prev != head {
            return Err(err("out of place in the chain (a line was removed, added or moved)"));
        }
        let b = serde_json::to_string(body).unwrap();
        if hash != line_hash(s, prev, &b) {
            return Err(err("hash doesn't match (the line was edited)"));
        }
        match guard.as_mut() {
            None => {
                let g: Genesis = serde_json::from_value(body.clone()).map_err(|e| err(&format!("bad first line: {e}")))?;
                if g.payguard_log != VERSION {
                    return Err(err(&format!("log version {} isn't supported", g.payguard_log)));
                }
                let approvers = g.approvers.iter().map(|p| p.passkey()).collect::<Result<Vec<_>, _>>().map_err(|e| err(&e))?;
                if approvers.is_empty() {
                    return Err(err("no approvers"));
                }
                guard = Some(Guard::new(approvers, g.hold_ticks));
            }
            Some(g) => {
                let c: Command = serde_json::from_value(body.clone()).map_err(|e| err(&format!("bad command: {e}")))?;
                run(g, &c).map_err(|e| err(&format!("command refused on replay: {e:?}")))?;
            }
        }
        head = hash.to_string();
        seq = s;
    }
    let guard = guard.ok_or_else(|| format!("{path}: empty log"))?;
    Ok((guard, seq, head))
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
/// signature. A torn last line is reported, not removed.
pub fn verify(path: &str) -> Result<Summary, String> {
    let mut text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let torn_tail = !text.is_empty() && !text.ends_with('\n');
    if torn_tail {
        text.truncate(text.rfind('\n').map_or(0, |i| i + 1));
    }
    let (g, seq, head) = replay(path, &text)?;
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
