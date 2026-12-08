//! Passkeys (WebAuthn / FIDO2, P-256): keys that live in a phone's or laptop's secure hardware
//! (iPhone Secure Enclave, Android Keystore, Windows Hello, Touch ID, security keys) and are
//! unlocked with Face ID, a fingerprint or a PIN. The private key never leaves the hardware.
//!
//! A passkey signs `authenticatorData ‖ SHA-256(clientDataJSON)`. Zeptoverse accepts that as a
//! signature over a message only if:
//!   - clientDataJSON.type is "webauthn.get" and its challenge is base64url(SHA-256(message bytes)),
//!     so the passkey signed exactly this Zeptoverse message;
//!   - clientDataJSON.origin is one of the passkey's allowed origins;
//!   - authenticatorData's rpIdHash is SHA-256 of the passkey's rpId (the site it belongs to);
//!   - the user was present (UP) and verified (UV: Face ID, fingerprint or PIN);
//!   - the P-256 signature verifies under the passkey's public key.

use crate::crypto::msg_bytes;
use crate::engine::N;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// A passkey as listed in the deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    pub key: VerifyingKey,
    pub rp_id: String,
    pub origins: Vec<String>,
}

/// What a passkey returns from `navigator.credentials.get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>, // ASN.1 DER
}

const MAX_AUTH_DATA: usize = 1024;
const MAX_CLIENT_DATA: usize = 4096;
const MAX_SIG: usize = 80;

impl Assertion {
    /// Compact wire form, hex-encoded in a `sig` field: 0x03 ‖ (u16 len ‖ bytes) × 3. Its length is
    /// never 64 or 65, so it can't be confused with an Ed25519 or wallet signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![3u8];
        for part in [&self.authenticator_data, &self.client_data_json, &self.signature] {
            out.extend((part.len() as u16).to_be_bytes());
            out.extend(part);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Assertion, String> {
        if b.first() != Some(&3) {
            return Err("not a passkey signature".into());
        }
        let mut i = 1;
        let mut take = |cap: usize| -> Result<Vec<u8>, String> {
            let n = u16::from_be_bytes(b.get(i..i + 2).ok_or("truncated passkey signature")?.try_into().unwrap()) as usize;
            if n > cap {
                return Err("passkey signature part too large".into());
            }
            let part = b.get(i + 2..i + 2 + n).ok_or("truncated passkey signature")?.to_vec();
            i += 2 + n;
            Ok(part)
        };
        let a = Assertion { authenticator_data: take(MAX_AUTH_DATA)?, client_data_json: take(MAX_CLIENT_DATA)?, signature: take(MAX_SIG)? };
        if i != b.len() {
            return Err("trailing bytes after passkey signature".into());
        }
        Ok(a)
    }
}

/// The WebAuthn challenge for a Zeptoverse message: base64url(SHA-256(message bytes)).
pub fn challenge(msg: &[N]) -> String {
    B64.encode(Sha256::digest(msg_bytes(msg)))
}

/// Parses a P-256 public key: the 65-byte uncompressed point (hex), as `Passkey.create` returns it.
pub fn parse_public_key(hexkey: &str) -> Result<VerifyingKey, String> {
    let b = hex::decode(hexkey.trim()).map_err(|_| "passkey public key must be hex")?;
    if b.len() != 65 || b[0] != 4 {
        return Err("passkey public key must be the 65-byte uncompressed P-256 point (04…)".into());
    }
    VerifyingKey::from_sec1_bytes(&b).map_err(|_| "not a valid P-256 point".to_string())
}

pub fn verify(pk: &Passkey, msg: &[N], a: &Assertion) -> bool {
    check(pk, msg, a).is_ok()
}

/// The same checks as `verify`, naming the first that fails (for tests and error messages).
pub fn check(pk: &Passkey, msg: &[N], a: &Assertion) -> Result<(), &'static str> {
    let cd: serde_json::Value = serde_json::from_slice(&a.client_data_json).map_err(|_| "client data is not JSON")?;
    if cd.get("type").and_then(|t| t.as_str()) != Some("webauthn.get") {
        return Err("not a WebAuthn assertion (type must be webauthn.get)");
    }
    if cd.get("challenge").and_then(|c| c.as_str()) != Some(challenge(msg).as_str()) {
        return Err("challenge is not this exact Zeptoverse message");
    }
    let origin = cd.get("origin").and_then(|o| o.as_str()).ok_or("client data has no origin")?;
    if !pk.origins.iter().any(|o| o == origin) {
        return Err("origin is not one of the passkey's allowed origins");
    }
    let ad = &a.authenticator_data;
    if ad.len() < 37 {
        return Err("authenticator data too short");
    }
    if ad[..32] != Sha256::digest(pk.rp_id.as_bytes())[..] {
        return Err("passkey belongs to another site (rpId)");
    }
    if ad[32] & 0x01 == 0 {
        return Err("user was not present");
    }
    if ad[32] & 0x04 == 0 {
        return Err("user was not verified (Face ID, fingerprint or PIN)");
    }
    let sig = Signature::from_der(&a.signature).map_err(|_| "signature is not ASN.1 DER")?;
    // Some authenticators produce high-s signatures; both forms are the same approval, and replays
    // are stopped by nonces and epochs, not by signature uniqueness.
    let sig = sig.normalize_s().unwrap_or(sig);
    let mut h = Sha256::new();
    h.update(ad);
    h.update(Sha256::digest(&a.client_data_json));
    pk.key.verify_prehash(&h.finalize(), &sig).map_err(|_| "signature does not verify")
}

/// Signs like an authenticator would (for tests and tools).
pub fn sign_for_test(key: &p256::ecdsa::SigningKey, rp_id: &str, origin: &str, flags: u8, msg: &[N]) -> Assertion {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
    ad.push(flags);
    ad.extend(0u32.to_be_bytes());
    let cd = serde_json::to_vec(&serde_json::json!({ "type": "webauthn.get", "challenge": challenge(msg), "origin": origin, "crossOrigin": false })).unwrap();
    let mut h = Sha256::new();
    h.update(&ad);
    h.update(Sha256::digest(&cd));
    let sig: Signature = key.sign_prehash(&h.finalize()).unwrap();
    Assertion { authenticator_data: ad, client_data_json: cd, signature: sig.to_der().as_bytes().to_vec() }
}
