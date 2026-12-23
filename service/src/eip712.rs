//! Ethereum wallet signatures (EIP-712), so people approve Zeptoverse events in MetaMask or any
//! Ethereum wallet and the private key never enters a web page.
//!
//! Each Zeptoverse message becomes a typed struct the wallet shows field by field:
//!   [1, fp, payer, payee, amount, nonce] → Transfer(bytes16 deployment, uint256 payer, …)
//!   [2, fp, id]                          → Cancel(bytes16 deployment, uint256 id)
//!   [3, fp, account, epoch]              → Freeze(bytes16 deployment, uint256 account, uint256 epoch)
//!   [4, fp, account, epoch]              → Release(…)
//!   [5, fp, time]                        → Tick(bytes16 deployment, uint256 time)
//!   [6, fp, id, extra]                   → Advise(bytes16 deployment, uint256 id, uint256 extra)
//!   [7, fp, id]                          → Open(bytes16 deployment, uint256 id)
//! The deployment fingerprint is a signed field, so a signature is bound to one deployment, as with
//! Ed25519. The domain is {name: "Zeptoverse", version: "1"} with no chain id, so users can sign
//! whichever network their wallet is on.

use crate::engine::N;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

enum V {
    B16([u8; 16]),
    U(N),
}

struct Typed {
    primary: &'static str,
    fields: Vec<(&'static str, &'static str, V)>, // (name, solidity type, value)
}

fn typed(msg: &[N]) -> Option<Typed> {
    let fp = |x: N| V::B16(x.to_be_bytes());
    let (primary, names): (&str, &[&str]) = match (msg.first()?, msg.len()) {
        (1, 6) => ("Transfer", &["payer", "payee", "amount", "nonce"]),
        (2, 3) => ("Cancel", &["id"]),
        (3, 4) => ("Freeze", &["account", "epoch"]),
        (4, 4) => ("Release", &["account", "epoch"]),
        (5, 3) => ("Tick", &["time"]),
        (6, 4) => ("Advise", &["id", "extra"]),
        (7, 3) => ("Open", &["id"]),
        _ => return None,
    };
    let mut fields = vec![("deployment", "bytes16", fp(msg[1]))];
    for (n, v) in names.iter().zip(&msg[2..]) {
        fields.push((n, "uint256", V::U(*v)));
    }
    Some(Typed { primary, fields })
}

fn type_string(t: &Typed) -> String {
    let inner: Vec<String> = t.fields.iter().map(|(n, ty, _)| format!("{ty} {n}")).collect();
    format!("{}({})", t.primary, inner.join(","))
}

fn domain_separator() -> [u8; 32] {
    keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version)"]),
        &keccak(&[b"Zeptoverse"]),
        &keccak(&[b"1"]),
    ])
}

/// The 32-byte digest a wallet signs for this message (`eth_signTypedData_v4`).
pub fn digest(msg: &[N]) -> Option<[u8; 32]> {
    let t = typed(msg)?;
    let mut enc = keccak(&[type_string(&t).as_bytes()]).to_vec();
    for (_, _, v) in &t.fields {
        let mut word = [0u8; 32];
        match v {
            V::B16(b) => word[..16].copy_from_slice(b), // bytesN: left-aligned
            V::U(x) => word[16..].copy_from_slice(&x.to_be_bytes()), // uint256: big-endian
        }
        enc.extend(word);
    }
    Some(keccak(&[b"\x19\x01", &domain_separator(), &keccak(&[&enc])]))
}

/// The typed data to hand to a wallet (`eth_signTypedData_v4`), in its JSON form.
pub fn typed_data(msg: &[N]) -> Option<Value> {
    let t = typed(msg)?;
    let fields: Vec<Value> = t.fields.iter().map(|(n, ty, _)| json!({ "name": n, "type": ty })).collect();
    let mut message = serde_json::Map::new();
    for (n, _, v) in &t.fields {
        message.insert(
            n.to_string(),
            match v {
                V::B16(b) => json!(format!("0x{}", hex::encode(b))),
                V::U(x) => json!(x.to_string()),
            },
        );
    }
    Some(json!({
        "types": {
            "EIP712Domain": [{ "name": "name", "type": "string" }, { "name": "version", "type": "string" }],
            t.primary: fields,
        },
        "primaryType": t.primary,
        "domain": { "name": "Zeptoverse", "version": "1" },
        "message": message,
    }))
}

/// The same fields as plain text, one per line, for wallets that sign text (`bip322`).
pub(crate) fn plain(msg: &[N]) -> Option<String> {
    let t = typed(msg)?;
    let mut out = format!("Zeptoverse {}", t.primary);
    for (n, _, v) in &t.fields {
        out += &match v {
            V::B16(b) => format!("\n{n}: 0x{}", hex::encode(b)),
            V::U(x) => format!("\n{n}: {x}"),
        };
    }
    Some(out)
}

/// The Ethereum address (last 20 bytes of Keccak of the public key) that made `sig` over `msg`.
/// Rejects high-s signatures (every wallet produces low-s; the other form is a malleated copy) and
/// any recovery byte other than 0, 1, 27 or 28.
pub fn recover(msg: &[N], sig: &[u8; 65]) -> Option<[u8; 20]> {
    let d = digest(msg)?;
    let s = Signature::from_slice(&sig[..64]).ok()?;
    // (k256 0.14: normalize_s returns the low-s form; it differs exactly when s was high.)
    if s.normalize_s() != s {
        return None;
    }
    let v = match sig[64] {
        0 | 1 => sig[64],
        27 | 28 => sig[64] - 27,
        _ => return None,
    };
    let vk = VerifyingKey::recover_from_prehash(&d, &s, RecoveryId::from_byte(v)?).ok()?;
    Some(address_of(&vk))
}

pub fn address_of(vk: &VerifyingKey) -> [u8; 20] {
    let p = vk.to_sec1_point(false);
    let h = keccak(&[&p.as_bytes()[1..]]);
    h[12..].try_into().unwrap()
}

/// Signs as a wallet would (for tests and tools; real users sign in their wallet).
pub fn sign(key: &SigningKey, msg: &[N]) -> Option<[u8; 65]> {
    let d = digest(msg)?;
    let (s, rid) = key.sign_prehash_recoverable(&d);
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&s.to_bytes());
    out[64] = 27 + rid.to_byte();
    Some(out)
}

/// Parses "0x" + 40 hex. Mixed case must be a valid EIP-55 checksum, so a typo in a copied address
/// is caught instead of silently binding the deployment to an address nobody holds.
pub fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let h = s.strip_prefix("0x").ok_or("an Ethereum address starts with 0x")?;
    if h.len() != 40 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("an Ethereum address is 0x followed by 40 hex characters".into());
    }
    let bytes: [u8; 20] = hex::decode(h).unwrap().try_into().unwrap();
    let mixed = h.bytes().any(|b| b.is_ascii_uppercase()) && h.bytes().any(|b| b.is_ascii_lowercase());
    if mixed && checksum(&bytes) != h {
        return Err(format!("{s} fails its EIP-55 checksum (a typo?)"));
    }
    Ok(bytes)
}

/// EIP-55 mixed-case form, without the 0x.
pub fn checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let h = keccak(&[lower.as_bytes()]);
    lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
            if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c }
        })
        .collect()
}
