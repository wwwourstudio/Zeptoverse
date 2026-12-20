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
    /// A rotated log continues the chain after event `from_seq`, whose hash is `from_head`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_head: Option<String>,
}

/// The sealed segments of a rotated log, oldest first: (first seq, last seq, path).
pub fn segments(path: &str) -> Result<Vec<(u64, u64, String)>, String> {
    let p = std::path::Path::new(path);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let prefix = format!("{}.seg.", p.file_name().and_then(|n| n.to_str()).ok_or("bad log path")?);
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(rest) = name.strip_prefix(&prefix) else { continue };
        let Some((a, b)) = rest.split_once('-') else { continue };
        let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) else { continue };
        out.push((a, b, dir.join(&name).display().to_string()));
    }
    out.sort();
    Ok(out)
}

fn seg_name(path: &str, first: u64, last: u64) -> String {
    format!("{path}.seg.{first:020}-{last:020}")
}

fn sync_dir(path: &str) -> std::io::Result<()> {
    match std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => File::open(d)?.sync_all(),
        None => File::open(".")?.sync_all(),
    }
}

/// Finishes or undoes a rotation a crash interrupted. Rotation writes `LOG.next` first, then
/// renames `LOG` to its segment name, then `LOG.next` to `LOG`.
fn recover_rotation(path: &str) -> Result<(), String> {
    let next = format!("{path}.next");
    let (has_log, has_next) = (std::path::Path::new(path).exists(), std::path::Path::new(&next).exists());
    if has_next && has_log {
        std::fs::remove_file(&next).map_err(|e| format!("{next}: {e}"))?; // rotation never happened
    } else if has_next {
        std::fs::rename(&next, path).map_err(|e| format!("{next}: {e}"))?; // it had sealed the old log
        sync_dir(path).map_err(|e| e.to_string())?;
        eprintln!("zeptoverse: finished a log rotation a crash interrupted");
    }
    Ok(())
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

fn read_lines(path: &str, allow_torn: bool) -> Result<(Vec<String>, bool), String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    // Every acknowledged line ends in a newline (written in one call, then fsync'd, then
    // acknowledged). Only bytes after the last newline can be a crash's torn write.
    let torn = !raw.is_empty() && !raw.ends_with(b"\n");
    let mut all: Vec<String> = BufReader::new(&raw[..]).lines().collect::<Result<_, _>>().map_err(|e| format!("{path}: {e}"))?;
    if torn && allow_torn {
        all.pop();
    }
    Ok((all, torn))
}

fn parse_header(first: &str, fp: &str) -> Result<Header, String> {
    let header: Header = serde_json::from_str(first).map_err(|e| format!("log header: {e}"))?;
    if header.fingerprint != fp {
        return Err(format!("log belongs to deployment {} but this deployment is {fp}; refusing to replay", header.fingerprint));
    }
    Ok(header)
}

/// The sequence number a log line starts with (`{"seq":N,...`), without parsing the rest.
fn line_seq(l: &[u8]) -> Option<u64> {
    let rest = l.strip_prefix(b"{\"seq\":")?;
    let end = rest.iter().position(|b| !b.is_ascii_digit())?;
    std::str::from_utf8(&rest[..end]).ok()?.parse().ok()
}

/// The log lines of events `after + 1` up to `upto` (at most `limit` of them), verbatim, for a
/// standby catching up: from the sealed segment holding `after + 1`, or else the active log. Only
/// whole lines (ending in a newline) are returned. Fewer than asked for means "ask again from
/// where this ends"; none, with `after < upto`, means those events are no longer on this machine
/// (archived) or a rotation moved them meanwhile (asking again finds them).
pub fn lines_after(path: &str, after: u64, upto: u64, limit: usize) -> Result<Vec<String>, String> {
    use std::io::Read;
    let want = after + 1;
    if want > upto || limit == 0 {
        return Ok(Vec::new());
    }
    let file = segments(path)?.into_iter().find(|(a, b, _)| *a <= want && want <= *b).map(|s| s.2).unwrap_or_else(|| path.to_string());
    let f = match File::open(&file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()), // renamed by a rotation just now
        Err(e) => return Err(format!("{file}: {e}")),
    };
    let mut r = BufReader::new(f);
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut header = true;
    loop {
        buf.clear();
        // A line is never longer than an event (64 KiB request limit) plus its chain fields.
        if (&mut r).take(1 << 20).read_until(b'\n', &mut buf).map_err(|e| format!("{file}: {e}"))? == 0 || !buf.ends_with(b"\n") {
            break;
        }
        if std::mem::take(&mut header) {
            continue;
        }
        let Some(seq) = line_seq(&buf) else { return Err(format!("{file}: a line without a sequence number — the log was altered")) };
        if seq < want {
            continue;
        }
        if out.is_empty() && seq != want {
            return Ok(Vec::new()); // `want` isn't on this machine any more (archived)
        }
        if seq > upto || out.len() >= limit {
            break;
        }
        buf.pop();
        out.push(String::from_utf8(std::mem::take(&mut buf)).map_err(|_| format!("{file}: not UTF-8 — the log was altered"))?);
    }
    Ok(out)
}

/// Checks one log line received from another server (a standby's leader) against the chain as it
/// stands here: it must be event `seq + 1`, continue `head`, and its hash must be the hash of its
/// own event. Returns the event and its hash. This proves the line extends this log; whether the
/// event is allowed (signatures, balances, holds) is the engine's to say when it is applied.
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
        return Err(format!("event {}'s hash doesn't match its content — altered in transit or at the source", line.seq));
    }
    Ok((event, line.hash))
}

/// The hash a log line carries, read without checking it (to compare a standby's head with the
/// leader's line at the same position).
pub fn line_hash(text: &str) -> Option<(u64, String)> {
    let line: Line = serde_json::from_str(text).ok()?;
    Some((line.seq, line.hash))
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
    path: String,
    pub seq: u64,
    head: String,
    /// The event this log file continues after (0 unless it was rotated).
    pub base: u64,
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
        recover_rotation(path)?;
        let segs = segments(path)?;
        // One writer per log, enforced by the OS: a second server would fork the chain.
        let mut file = OpenOptions::new().create(true).append(true).read(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        file.try_lock().map_err(|_| format!("{path} is locked by another running zeptoverse; refusing to start a second writer"))?;
        let exists = file.metadata().map(|m| m.len() > 0).unwrap_or(false);
        if !exists {
            if !segs.is_empty() {
                return Err(format!("{path} is empty but rotated segments of it exist; refusing to start a new chain (restore the log)"));
            }
            if let Some(c) = checkpoints.first() {
                return Err(format!("log is empty but must contain checkpoint {}:{}", c.seq, c.hash));
            }
            let h = serde_json::to_string(&Header { zeptoverse_log: 1, fingerprint: fp.clone(), from_seq: None, from_head: None }).unwrap();
            file.write_all(format!("{h}\n").as_bytes()).and_then(|_| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
            return Ok(Journal { file, path: path.to_string(), seq: 0, head: fp, base: 0, last: None });
        }
        let (active, torn) = read_lines(path, true)?;
        let header = parse_header(active.first().ok_or("empty log")?, &fp)?;
        let base = header.from_seq.unwrap_or(0);
        let base_head = match (base, header.from_head.clone()) {
            (0, _) => fp.clone(),
            (_, Some(h)) => h,
            (_, None) => return Err("rotated log header has no from_head — the log was altered".into()),
        };
        let mut snap = snap;
        if let Some(sn) = &snap {
            if sn.state.cfg != state.cfg {
                return Err("snapshot is of a different deployment".into());
            }
            if sn.seq == 0 {
                snap = None;
            }
        }
        // Which files to read: the active log alone when a snapshot covers everything before it,
        // otherwise every sealed segment first, which must join up from event 1 to `base`.
        let replay_segments = base > 0 && !snap.as_ref().is_some_and(|sn| sn.seq >= base);
        let mut files: Vec<(String, Vec<String>)> = Vec::new();
        if replay_segments {
            let mut next = 1;
            for (a, b, p) in segs.iter().filter(|(a, _, _)| *a <= base) {
                if *a != next || b < a {
                    return Err(format!("rotated segments don't join up at event {next} ({p}); replaying needs every segment, or a snapshot at or after {base}"));
                }
                let (lines, torn) = read_lines(p, false)?;
                if torn {
                    return Err(format!("{p}: a sealed segment doesn't end cleanly — it was altered"));
                }
                files.push((p.clone(), lines));
                next = b + 1;
            }
            if next != base + 1 {
                return Err(format!("the log starts after event {base}, and there is no snapshot at or after it nor segments up to it (found up to {}); \
                                    restore the archived segments or the snapshot", next - 1));
            }
        }
        files.push((path.to_string(), active));
        let (mut seq, mut head) = if replay_segments || base == 0 { (0u64, fp.clone()) } else { (base, base_head.clone()) };
        if !replay_segments && base > 0 {
            if let Some(sn) = snap.as_ref().filter(|sn| sn.seq == base) {
                if sn.head != base_head {
                    return Err(format!("snapshot at {base} doesn't match where the log continues (head {} vs {base_head})", sn.head));
                }
                let sn = snap.take().unwrap();
                let cap = state.settled_cap;
                *state = sn.state;
                state.settled_cap = cap;
            }
        }
        let hash_base = seq;
        let mut hashes: Vec<String> = Vec::new();
        let mut last = None;
        for (name, lines) in files {
            let mut it = lines.into_iter();
            let hdr = parse_header(&it.next().ok_or_else(|| format!("{name}: empty"))?, &fp)?;
            if hdr.from_seq.unwrap_or(0) != seq || hdr.from_head.clone().unwrap_or_else(|| fp.clone()) != head {
                return Err(format!("{name}: starts after event {} but the chain is at {seq} — segments were altered or are out of order",
                                   hdr.from_seq.unwrap_or(0)));
            }
            for (i, l) in it.enumerate() {
                let at = || format!("{name} line {}", i + 2);
                let line: Line = serde_json::from_str(&l).map_err(|e| format!("{}: {e} — the log was altered", at()))?;
                let event = event_from_json(&line.event).map_err(|e| format!("{}: {e}", at()))?;
                let ev_json = serde_json::to_string(&event_to_json(&event)).unwrap();
                if line.seq != seq + 1 || line.prev != head || line.hash != link(&head, &ev_json) {
                    return Err(format!("{}: hash chain broken — the log was altered", at()));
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
                    return Err(format!("{}: event no longer applies — the log was altered", at()));
                }
                // An accepted open (re-checked above, or covered by the snapshot) registers its key,
                // so the keys of opened accounts come back in log order.
                auth.record(&event);
                head = line.hash;
                seq = line.seq;
                hashes.push(head.clone());
                last = Some(event);
            }
        }
        if let Some(sn) = snap {
            return Err(format!("snapshot is at {} but the log ends at {seq} — the log was cut short", sn.seq));
        }
        if let Some(k) = state.accounts.iter().find(|&&k| auth.get(k).is_none()) {
            return Err(format!("account {k} has no key in the log — the log or snapshot was altered"));
        }
        for c in checkpoints {
            if c.seq == 0 {
                continue;
            }
            if c.seq <= hash_base {
                if c.seq == hash_base && c.hash != base_head {
                    return Err(format!("checkpoint {}:{} does not match the log — the log was rewritten", c.seq, c.hash));
                }
                if c.seq < hash_base {
                    eprintln!("zeptoverse: checkpoint {} is in an archived segment (not read this start); not re-checked", c.seq);
                }
                continue;
            }
            match hashes.get((c.seq - hash_base - 1) as usize) {
                Some(h) if *h == c.hash => {}
                Some(_) => return Err(format!("checkpoint {}:{} does not match the log — the log was rewritten", c.seq, c.hash)),
                None => return Err(format!("log ends at {seq} but checkpoint {} exists — the log was cut short (rollback)", c.seq)),
            }
        }
        if torn {
            Self::drop_torn_tail(path)?;
            eprintln!("zeptoverse: dropped a partial last log line (crash during write; never acknowledged)");
        }
        Ok(Journal { file, path: path.to_string(), seq, head, base, last })
    }

    /// Seals this log file as segment `LOG.seg.<first>-<last>` and starts a new one that continues
    /// the chain, after saving the state there as `LOG.base.snap` (and `LOG.snap`). Call only when
    /// everything appended is on disk and nothing else is appending. Returns the new file's writer.
    /// Crash-safe in every order: see `recover_rotation`.
    pub fn rotate(&mut self, state: &State<Sig>) -> std::io::Result<File> {
        if self.seq == self.base {
            return self.writer(); // nothing to seal
        }
        Snapshot::write(&format!("{}.base.snap", self.path), self.seq, &self.head, state)?;
        Snapshot::write(&format!("{}.snap", self.path), self.seq, &self.head, state)?;
        let next = format!("{}.next", self.path);
        let h = serde_json::to_string(&Header { zeptoverse_log: 1, fingerprint: format!("{:032x}", state.cfg.fingerprint),
                                                from_seq: Some(self.seq), from_head: Some(self.head.clone()) }).map_err(std::io::Error::other)?;
        let mut f = File::create(&next)?;
        f.write_all(format!("{h}\n").as_bytes())?;
        f.sync_all()?;
        drop(f);
        sync_dir(&self.path)?;
        std::fs::rename(&self.path, seg_name(&self.path, self.base + 1, self.seq))?;
        std::fs::rename(&next, &self.path)?;
        sync_dir(&self.path)?;
        let file = OpenOptions::new().append(true).read(true).open(&self.path)?;
        file.try_lock().map_err(|_| std::io::Error::other("new log file is locked"))?;
        self.file = file;
        self.base = self.seq;
        self.writer()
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
