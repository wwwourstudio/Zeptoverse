//! Real signatures (Ed25519, or Ethereum wallets via EIP-712), a real fingerprint (BLAKE3), and the
//! deployment file.

use crate::engine::{Auth, Config, NatMap, State, N};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

/// A signature: Ed25519 (64 bytes), an Ethereum wallet's EIP-712 signature (65 bytes: r, s, v),
/// or a passkey's WebAuthn assertion (tagged 0x03). Hex in JSON; the form says which.
#[derive(Clone, Debug, PartialEq)]
pub enum Sig {
    Ed25519([u8; 64]),
    Eth([u8; 65]),
    Passkey(crate::webauthn::Assertion),
}

impl Sig {
    pub fn to_hex(&self) -> String {
        match self {
            Sig::Ed25519(b) => hex::encode(b),
            Sig::Eth(b) => hex::encode(b),
            Sig::Passkey(a) => hex::encode(a.encode()),
        }
    }
    pub fn from_hex(s: &str) -> Result<Sig, String> {
        let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "sig must be hex".to_string())?;
        match b.len() {
            64 => Ok(Sig::Ed25519(b.try_into().unwrap())),
            65 => Ok(Sig::Eth(b.try_into().unwrap())),
            _ if b.first() == Some(&3) => Ok(Sig::Passkey(crate::webauthn::Assertion::decode(&b)?)),
            _ => Err("sig must be Ed25519 (64 bytes), an Ethereum wallet's (65 bytes) or a passkey's".into()),
        }
    }
}

impl Serialize for Sig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}
impl<'de> Deserialize<'de> for Sig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Sig::from_hex(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A public key in the deployment: Ed25519, an Ethereum address (a wallet), or a passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(VerifyingKey),
    Eth([u8; 20]),
    Passkey(crate::webauthn::Passkey),
}

impl PublicKey {
    fn tagged_bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::Ed25519(k) => [&[1u8, 32][..], k.as_bytes()].concat(),
            PublicKey::Eth(a) => [&[2u8, 20][..], a].concat(),
            PublicKey::Passkey(p) => {
                // the key, the site and every allowed origin are part of the deployment
                let mut v = vec![3u8, 65];
                v.extend(p.key.to_encoded_point(false).as_bytes());
                for part in std::iter::once(&p.rp_id).chain(p.origins.iter()) {
                    v.extend((part.len() as u32).to_be_bytes());
                    v.extend(part.as_bytes());
                }
                v
            }
        }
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

/// Signature checks over the deployment's fixed key registry (id → public key). An Ed25519 key
/// accepts only Ed25519 signatures and a wallet address only EIP-712 wallet signatures.
pub struct KeyAuth {
    pub keys: BTreeMap<N, PublicKey>,
}

/// The old name, kept so existing code reads naturally.
pub type Ed25519Auth = KeyAuth;

impl Auth for KeyAuth {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        match (self.keys.get(&pk), sig) {
            (Some(PublicKey::Ed25519(k)), Sig::Ed25519(s)) => k.verify_strict(&msg_bytes(msg), &Signature::from_bytes(s)).is_ok(),
            (Some(PublicKey::Eth(addr)), Sig::Eth(s)) => crate::eip712::recover(msg, s).is_some_and(|a| a == *addr),
            (Some(PublicKey::Passkey(p)), Sig::Passkey(a)) => crate::webauthn::verify(p, msg, a),
            _ => false,
        }
    }
}

pub fn sign(key: &SigningKey, msg: &[N]) -> Sig {
    Sig::Ed25519(key.sign(&msg_bytes(msg)).to_bytes())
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
    /// An Ed25519 public key (hex) …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// … or an Ethereum address, for a person who signs with their wallet.
    #[serde(default, rename = "ethAddress", skip_serializing_if = "Option::is_none")]
    pub eth_address: Option<String>,
    /// … or a passkey (Face ID, fingerprint, PIN on the person's own device).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeySpec>,
    #[serde(default, deserialize_with = "de_u128")]
    pub balance: N,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyedId {
    #[serde(deserialize_with = "de_u128")]
    pub id: N,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, rename = "ethAddress", skip_serializing_if = "Option::is_none")]
    pub eth_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeySpec>,
}

/// A passkey in the deployment file, as `Zeptoverse.Passkey.create` produces it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySpec {
    /// The 65-byte uncompressed P-256 public key, hex.
    pub public_key: String,
    /// The site the passkey belongs to, e.g. "gathered.ai.studio".
    pub rp_id: String,
    /// Pages allowed to ask for it, e.g. ["https://gathered.ai.studio"].
    pub origins: Vec<String>,
    /// Lets the browser pick the right passkey; not part of what's checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
}

fn public_key(id: N, key: &Option<String>, eth: &Option<String>, passkey: &Option<PasskeySpec>) -> Result<PublicKey, String> {
    match (key, eth, passkey) {
        (Some(k), None, None) => Ok(PublicKey::Ed25519(parse_key(k)?)),
        (None, Some(a), None) => Ok(PublicKey::Eth(crate::eip712::parse_address(a.trim())?)),
        (None, None, Some(p)) => {
            if p.rp_id.is_empty() || p.origins.is_empty() {
                return Err(format!("id {id}: a passkey needs its rpId and at least one origin"));
            }
            for o in &p.origins {
                let local = o.starts_with("http://localhost") || o.starts_with("http://127.0.0.1");
                if !(o.starts_with("https://") || local) || o.ends_with('/') {
                    return Err(format!("id {id}: passkey origin {o} must be an exact https:// origin (no path, no trailing /)"));
                }
            }
            Ok(PublicKey::Passkey(crate::webauthn::Passkey {
                key: crate::webauthn::parse_public_key(&p.public_key)?,
                rp_id: p.rp_id.clone(),
                origins: p.origins.clone(),
            }))
        }
        _ => Err(format!("id {id} needs exactly one of key (Ed25519), ethAddress (wallet) or passkey")),
    }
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
    /// Optional risk advisor (e.g. a model's signing key). It can only hold a queued transfer back,
    /// by at most `maxAdvice` ticks, once per transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisor: Option<KeyedId>,
    #[serde(default, deserialize_with = "de_u128")]
    pub max_advice: N,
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
    pub fn registry(&self) -> Result<BTreeMap<N, PublicKey>, String> {
        let mut reg: BTreeMap<N, PublicKey> = BTreeMap::new();
        let mut seen_keys: BTreeMap<Vec<u8>, N> = BTreeMap::new();
        let all = self
            .accounts
            .iter()
            .map(|a| ("account", a.id, &a.key, &a.eth_address, &a.passkey))
            .chain(self.approvers.iter().map(|a| ("approver", a.id, &a.key, &a.eth_address, &a.passkey)))
            .chain(std::iter::once(("clock", self.clock.id, &self.clock.key, &self.clock.eth_address, &self.clock.passkey)))
            .chain(self.advisor.iter().map(|a| ("advisor", a.id, &a.key, &a.eth_address, &a.passkey)));
        if self.advisor.is_some() != (self.max_advice > 0) {
            return Err("an advisor and a positive maxAdvice go together: set both, or neither".into());
        }
        for (role, id, k, eth, passkey) in all {
            let pk = public_key(id, k, eth, passkey)?;
            let tagged = match &pk {
                // A passkey's identity is its key alone: the same passkey can't hide behind two ids
                // by listing different origins.
                PublicKey::Passkey(p) => [&[3u8][..], p.key.to_encoded_point(false).as_bytes()].concat(),
                other => other.tagged_bytes(),
            };
            if reg.insert(id, pk).is_some() {
                return Err(format!("id {id} is used more than once (each account, approver and the clock need their own id)"));
            }
            if let Some(other) = seen_keys.insert(tagged, id) {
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
            advisor_key: self.advisor.as_ref().map_or(0, |a| a.id),
            max_advice: self.max_advice,
            fingerprint: 0,
        }
    }

    /// BLAKE3 over Lean's `configHash` input plus every (id, public key), truncated to 128 bits.
    /// Deployments with only Ed25519 keys hash exactly as before (v1); any wallet address switches
    /// to v2, where every key is tagged with its type and length, so no two deployments collide.
    pub fn fingerprint(&self) -> Result<N, String> {
        let reg = self.registry()?;
        let v2 = reg.values().any(|k| !matches!(k, PublicKey::Ed25519(_)));
        let mut h = blake3::Hasher::new_derive_key(if v2 { "zeptoverse config v2" } else { "zeptoverse config v1" });
        for x in self.config_unhashed().hash_input() {
            h.update(&x.to_be_bytes());
        }
        h.update(&(reg.len() as u64).to_be_bytes());
        for (id, k) in &reg {
            h.update(&id.to_be_bytes());
            match (v2, k) {
                (false, PublicKey::Ed25519(vk)) => h.update(vk.as_bytes()),
                _ => h.update(&k.tagged_bytes()),
            };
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

    pub fn auth(&self) -> Result<KeyAuth, String> {
        Ok(KeyAuth { keys: self.registry()? })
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
