//! Real signatures (Ed25519) and a real fingerprint (BLAKE3), and the deployment file.

use crate::engine::{Auth, Config, NatMap, State, N};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

/// An Ed25519 signature, hex-encoded in JSON.
#[derive(Clone, Debug, PartialEq)]
pub struct Sig(pub [u8; 64]);

impl Serialize for Sig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}
impl<'de> Deserialize<'de> for Sig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(s).map_err(serde::de::Error::custom)?;
        let a: [u8; 64] = b.try_into().map_err(|_| serde::de::Error::custom("signature must be 64 bytes"))?;
        Ok(Sig(a))
    }
}

/// Domain-separated encoding of a Zeptoverse message: every number as 16 big-endian bytes.
pub fn msg_bytes(msg: &[N]) -> Vec<u8> {
    let mut out = b"zeptoverse/msg/v1\0".to_vec();
    out.extend((msg.len() as u64).to_be_bytes());
    for x in msg {
        out.extend(x.to_be_bytes());
    }
    out
}

/// Ed25519 over the deployment's fixed key registry (id → public key).
pub struct Ed25519Auth {
    pub keys: BTreeMap<N, VerifyingKey>,
}

impl Auth for Ed25519Auth {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        match self.keys.get(&pk) {
            Some(k) => k.verify_strict(&msg_bytes(msg), &Signature::from_bytes(&sig.0)).is_ok(),
            None => false,
        }
    }
}

pub fn sign(key: &SigningKey, msg: &[N]) -> Sig {
    Sig(key.sign(&msg_bytes(msg)).to_bytes())
}

/* ---------- Deployment file ---------- */

/// Accepts a JSON number or a decimal string (for values past 2^53 that JS clients can't hold).
fn de_u128<'de, D: Deserializer<'de>>(d: D) -> Result<N, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = N;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a non-negative integer or decimal string")
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<N, E> {
            Ok(v as N)
        }
        fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<N, E> {
            Ok(v)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<N, E> {
            v.parse().map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyedAccount {
    #[serde(deserialize_with = "de_u128")]
    pub id: N,
    pub key: String,
    #[serde(default, deserialize_with = "de_u128")]
    pub balance: N,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyedId {
    #[serde(deserialize_with = "de_u128")]
    pub id: N,
    pub key: String,
}

/// Everything fixed at genesis. Every public key is hashed into the fingerprint, so swapping a
/// key makes a different deployment, and every signature made for this one dies.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Deployment {
    #[serde(deserialize_with = "de_u128")]
    pub salt: N,
    pub accounts: Vec<KeyedAccount>,
    pub approvers: Vec<KeyedId>,
    pub clock: KeyedId,
    #[serde(deserialize_with = "de_u128")]
    pub max_queued: N,
    #[serde(deserialize_with = "de_u128")]
    pub window_len: N,
    #[serde(deserialize_with = "de_u128")]
    pub freeze_len: N,
}

pub fn parse_key(hexkey: &str) -> Result<VerifyingKey, String> {
    let b = hex::decode(hexkey.trim()).map_err(|e| format!("bad key hex: {e}"))?;
    let a: [u8; 32] = b.try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&a).map_err(|e| format!("bad public key: {e}"))
}

impl Deployment {
    /// id → public key. The proofs treat different ids as different signers ("two different
    /// approvers" means two people), so every id must be used once, in one role, and every key
    /// must belong to exactly one id. One key behind two approver ids would let one person freeze
    /// or release alone; an account's key as the clock key would let its owner skip every hold.
    pub fn registry(&self) -> Result<BTreeMap<N, VerifyingKey>, String> {
        let mut reg: BTreeMap<N, VerifyingKey> = BTreeMap::new();
        let mut seen_keys: BTreeMap<[u8; 32], N> = BTreeMap::new();
        let all = self
            .accounts
            .iter()
            .map(|a| ("account", a.id, &a.key))
            .chain(self.approvers.iter().map(|a| ("approver", a.id, &a.key)))
            .chain(std::iter::once(("clock", self.clock.id, &self.clock.key)));
        for (role, id, k) in all {
            let vk = parse_key(k)?;
            if reg.insert(id, vk).is_some() {
                return Err(format!("id {id} is used more than once (each account, approver and the clock need their own id)"));
            }
            if let Some(other) = seen_keys.insert(vk.to_bytes(), id) {
                return Err(format!("the {role} {id} uses the same public key as id {other}; every id needs its own key"));
            }
        }
        Ok(reg)
    }

    fn config_unhashed(&self) -> Config {
        Config {
            salt: self.salt,
            accounts: self.accounts.iter().map(|a| a.id).collect(),
            approvers: self.approvers.iter().map(|a| a.id).collect(),
            clock_key: self.clock.id,
            max_queued: self.max_queued,
            window_len: self.window_len,
            freeze_len: self.freeze_len,
            fingerprint: 0,
        }
    }

    /// BLAKE3 over Lean's `configHash` input plus every (id, public key), truncated to 128 bits.
    pub fn fingerprint(&self) -> Result<N, String> {
        let reg = self.registry()?;
        let mut h = blake3::Hasher::new_derive_key("zeptoverse config v1");
        for x in self.config_unhashed().hash_input() {
            h.update(&x.to_be_bytes());
        }
        h.update(&(reg.len() as u64).to_be_bytes());
        for (id, k) in &reg {
            h.update(&id.to_be_bytes());
            h.update(k.as_bytes());
        }
        let out = h.finalize();
        Ok(u128::from_be_bytes(out.as_bytes()[..16].try_into().unwrap()))
    }

    pub fn config(&self) -> Result<Config, String> {
        let mut c = self.config_unhashed();
        c.validate().map_err(|e| format!("invalid configuration: {e:?}"))?;
        c.fingerprint = self.fingerprint()?;
        Ok(c)
    }

    pub fn auth(&self) -> Result<Ed25519Auth, String> {
        Ok(Ed25519Auth { keys: self.registry()? })
    }

    pub fn genesis(&self) -> Result<State<Sig>, String> {
        let mut bal = NatMap::default();
        for a in &self.accounts {
            bal.set(a.id, a.balance);
        }
        State::genesis(self.config()?, bal).ok_or_else(|| "total supply exceeds u128".to_string())
    }
}

/// Secret key files: 32 bytes, hex.
#[cfg(feature = "native")]
pub fn load_signing_key(path: &str) -> Result<SigningKey, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let b = hex::decode(s.trim()).map_err(|e| format!("{path}: bad hex: {e}"))?;
    let a: [u8; 32] = b.try_into().map_err(|_| format!("{path}: secret key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&a))
}
