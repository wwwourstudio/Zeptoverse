//! The keys people approve with, outside the ledger: payguard's approvers, checkout's buyers and
//! guardians. A passkey, or an ML-DSA-65 (post-quantum) key.
//!
//! A browser only lets a passkey sign for its own site. Nothing does that for an ML-DSA key, so its
//! signature covers the site by name: an approval given at one site is worth nothing at another
//! that lists the same key. The signed message also starts with a constant no ledger message starts
//! with, so an approval is never a transfer, or the other way round.

use crate::engine::N;
use crate::mldsa::{self, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::webauthn::{self, parse_public_key, Assertion, Passkey};
use serde::{Deserialize, Serialize};

const TAG_SITE: N = 0x7a76_6170_7072_6f76_6572_0001; // "zvapprover" ‖ 1

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApproverKey {
    Passkey(Passkey),
    MlDsa65 { key: Box<[u8; PUBLIC_KEY_LEN]>, site: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApproverSig {
    Passkey(Assertion),
    MlDsa65(Box<[u8; SIGNATURE_LEN]>),
}

/// What an ML-DSA key signs to approve `msg` at `site`.
pub fn site_message(site: &str, msg: &[N]) -> Vec<N> {
    let h = blake3::derive_key("zeptoverse approver site v1", site.as_bytes());
    let half = |r: std::ops::Range<usize>| N::from_be_bytes(h[r].try_into().unwrap());
    [&[TAG_SITE, half(0..16), half(16..32)], msg].concat()
}

impl ApproverKey {
    pub fn ml_dsa(key: &mldsa::SecretKey, site: &str) -> ApproverKey {
        ApproverKey::MlDsa65 { key: Box::new(*key.public()), site: site.into() }
    }

    /// Is `sig` this key's signature over exactly `msg`?
    pub fn check(&self, msg: &[N], sig: &ApproverSig) -> Result<(), &'static str> {
        match (self, sig) {
            (ApproverKey::Passkey(p), ApproverSig::Passkey(a)) => webauthn::check(p, msg, a),
            (ApproverKey::MlDsa65 { key, site }, ApproverSig::MlDsa65(s)) if mldsa::verify(key, &site_message(site, msg), s) => Ok(()),
            (ApproverKey::MlDsa65 { .. }, ApproverSig::MlDsa65(_)) => Err("not this key's signature for this message at this site"),
            _ => Err("the signature is of another kind than the key"),
        }
    }
}

impl ApproverSig {
    pub fn ml_dsa(key: &mldsa::SecretKey, site: &str, msg: &[N]) -> ApproverSig {
        match key.sign(&site_message(site, msg)) {
            crate::crypto::Sig::MlDsa65(b) => ApproverSig::MlDsa65(b),
            _ => unreachable!("an ML-DSA key makes ML-DSA signatures"),
        }
    }

    /// The same hex forms as on the ledger: a passkey's starts with 03, ML-DSA's with 05.
    pub fn to_hex(&self) -> String {
        match self {
            ApproverSig::Passkey(a) => hex::encode(a.encode()),
            ApproverSig::MlDsa65(b) => format!("05{}", hex::encode(&b[..])),
        }
    }
    pub fn from_hex(s: &str) -> Result<ApproverSig, String> {
        let b = hex::decode(s).map_err(|_| "not hex")?;
        match b.first() {
            Some(5) => Ok(ApproverSig::MlDsa65(Box::new(b[1..].try_into().map_err(|_| format!("an ML-DSA-65 signature is 05 and then {SIGNATURE_LEN} bytes"))?))),
            _ => Assertion::decode(&b).map(ApproverSig::Passkey),
        }
    }
}

/// Anything a caller can hand in as an approval: a passkey's assertion, or an `ApproverSig`.
pub trait AsApproval {
    fn approval(&self) -> ApproverSig;
}
impl AsApproval for Assertion {
    fn approval(&self) -> ApproverSig {
        ApproverSig::Passkey(self.clone())
    }
}
impl AsApproval for ApproverSig {
    fn approval(&self) -> ApproverSig {
        self.clone()
    }
}
/// The same for keys: a passkey, or an `ApproverKey`.
pub trait AsApprover {
    fn approver(&self) -> ApproverKey;
}
impl AsApprover for Passkey {
    fn approver(&self) -> ApproverKey {
        ApproverKey::Passkey(self.clone())
    }
}
impl AsApprover for ApproverKey {
    fn approver(&self) -> ApproverKey {
        self.clone()
    }
}

impl From<Passkey> for ApproverKey {
    fn from(p: Passkey) -> ApproverKey {
        ApproverKey::Passkey(p)
    }
}
impl From<Assertion> for ApproverSig {
    fn from(a: Assertion) -> ApproverSig {
        ApproverSig::Passkey(a)
    }
}

/// An approver's key as written in a log. A passkey is the uncompressed P-256 point (hex), the site
/// and its origins, as it was before ML-DSA keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KeySpec {
    Passkey(PasskeySpec),
    MlDsa65(MlDsaSpec),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySpec {
    pub key: String,
    pub rp_id: String,
    pub origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlDsaSpec {
    #[serde(rename = "mlDsa65")]
    pub ml_dsa65: String,
    pub site: String,
}

impl From<&ApproverKey> for KeySpec {
    fn from(k: &ApproverKey) -> KeySpec {
        match k {
            ApproverKey::Passkey(p) => p.into(),
            ApproverKey::MlDsa65 { key, site } => KeySpec::MlDsa65(MlDsaSpec { ml_dsa65: hex::encode(&key[..]), site: site.clone() }),
        }
    }
}
impl From<&Passkey> for KeySpec {
    fn from(p: &Passkey) -> KeySpec {
        KeySpec::Passkey(PasskeySpec { key: hex::encode(p.key.to_sec1_point(false).as_bytes()), rp_id: p.rp_id.clone(), origins: p.origins.clone() })
    }
}

impl KeySpec {
    pub fn key(&self) -> Result<ApproverKey, String> {
        Ok(match self {
            KeySpec::Passkey(p) => ApproverKey::Passkey(Passkey { key: parse_public_key(&p.key)?, rp_id: p.rp_id.clone(), origins: p.origins.clone() }),
            KeySpec::MlDsa65(k) => {
                let b = hex::decode(&k.ml_dsa65).map_err(|_| "an ML-DSA key must be hex")?;
                ApproverKey::MlDsa65 { key: Box::new(b.try_into().map_err(|_| format!("an ML-DSA-65 key is {PUBLIC_KEY_LEN} bytes"))?), site: k.site.clone() }
            }
        })
    }
}
