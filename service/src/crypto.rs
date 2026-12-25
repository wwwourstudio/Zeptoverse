//! Real signatures (Ed25519, ML-DSA-65, passkeys, Ethereum wallets via EIP-712, Bitcoin wallets via BIP-322), a real fingerprint (BLAKE3), and the
//! deployment file.

use crate::engine::{Auth, Config, NatMap, State, N};
use crate::mldsa::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

/// A signature: Ed25519 (64 bytes), an Ethereum wallet's EIP-712 signature (65 bytes: r, s, v),
/// a passkey's WebAuthn assertion (tagged 0x03), a Bitcoin wallet's BIP-322 witness (tagged 0x04),
/// or ML-DSA-65 (0x05, then 3,309 bytes). Hex in JSON; the form says which.
#[derive(Clone, Debug, PartialEq)]
pub enum Sig {
    Ed25519([u8; 64]),
    Eth([u8; 65]),
    Passkey(crate::webauthn::Assertion),
    Bitcoin(crate::bip322::Witness),
    MlDsa65(Box<[u8; SIGNATURE_LEN]>),
}

impl Sig {
    pub fn to_hex(&self) -> String {
        match self {
            Sig::Ed25519(b) => hex::encode(b),
            Sig::Eth(b) => hex::encode(b),
            Sig::Passkey(a) => hex::encode(a.encode()),
            Sig::Bitcoin(w) => hex::encode(w.encode()),
            Sig::MlDsa65(b) => format!("05{}", hex::encode(&b[..])),
        }
    }
    pub fn from_hex(s: &str) -> Result<Sig, String> {
        let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "sig must be hex".to_string())?;
        match b.len() {
            64 => Ok(Sig::Ed25519(b.try_into().unwrap())),
            65 => Ok(Sig::Eth(b.try_into().unwrap())),
            _ if b.first() == Some(&3) => Ok(Sig::Passkey(crate::webauthn::Assertion::decode(&b)?)),
            _ if b.first() == Some(&4) => Ok(Sig::Bitcoin(crate::bip322::Witness::decode(&b)?)),
            _ if b.first() == Some(&5) => match b[1..].try_into() {
                Ok(sig) => Ok(Sig::MlDsa65(Box::new(sig))),
                Err(_) => Err(format!("an ML-DSA-65 sig is 05 and then {SIGNATURE_LEN} bytes")),
            },
            _ => Err("sig must be Ed25519 (64 bytes), an Ethereum wallet's (65 bytes), a passkey's, a Bitcoin wallet's or ML-DSA-65's".into()),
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

/// A public key in the deployment: Ed25519, an Ethereum or Bitcoin address (a wallet), a passkey, or
/// ML-DSA-65.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(VerifyingKey),
    Eth([u8; 20]),
    Passkey(crate::webauthn::Passkey),
    Bitcoin(crate::bip322::Address),
    MlDsa65(Box<[u8; PUBLIC_KEY_LEN]>),
}

impl Sig {
    /// Only an ML-DSA key verifies an ML-DSA signature (`verify_key`), so the kind of a signature
    /// that verifies is the kind of its key.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Sig::MlDsa65(_))
    }
}

impl PublicKey {
    /// Type and length tagged encoding (the v2 fingerprint's, and what an account id derives from).
    pub fn tagged_bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::Ed25519(k) => [&[1u8, 32][..], k.as_bytes()].concat(),
            PublicKey::Eth(a) => [&[2u8, 20][..], a].concat(),
            PublicKey::Passkey(p) => {
                // the key, the site and every allowed origin are part of the deployment
                let mut v = vec![3u8, 65];
                v.extend(p.key.to_sec1_point(false).as_bytes());
                for part in std::iter::once(&p.rp_id).chain(p.origins.iter()) {
                    v.extend((part.len() as u32).to_be_bytes());
                    v.extend(part.as_bytes());
                }
                v
            }
            PublicKey::Bitcoin(a) => {
                // the address's script, which says its type: bc1q… and bc1p… are different keys
                let s = a.script();
                [&[4u8, s.len() as u8][..], &s].concat()
            }
            // 1,952 doesn't fit in one byte: a two-byte length
            PublicKey::MlDsa65(k) => [&[5u8][..], &(PUBLIC_KEY_LEN as u16).to_be_bytes(), &k[..]].concat(),
        }
    }
}

impl PublicKey {
    /// Inverse of `tagged_bytes` (only canonical encodings; passkey origins are checked as in a
    /// deployment).
    pub fn from_tagged(b: &[u8]) -> Result<PublicKey, String> {
        let bad = || "malformed tagged public key".to_string();
        let pk = match (b.first(), b.get(1)) {
            (Some(1), Some(32)) if b.len() == 34 => PublicKey::Ed25519(parse_key(&hex::encode(&b[2..]))?),
            (Some(2), Some(20)) if b.len() == 22 => PublicKey::Eth(b[2..].try_into().unwrap()),
            (Some(3), Some(65)) if b.len() >= 67 => {
                let point = hex::encode(&b[2..67]);
                let mut parts = vec![];
                let mut i = 67;
                while i < b.len() {
                    let n = u32::from_be_bytes(b.get(i..i + 4).ok_or_else(bad)?.try_into().unwrap()) as usize;
                    let s = b.get(i + 4..i + 4 + n).ok_or_else(bad)?;
                    parts.push(String::from_utf8(s.to_vec()).map_err(|_| bad())?);
                    i += 4 + n;
                }
                if parts.is_empty() {
                    return Err(bad());
                }
                let rp_id = parts.remove(0);
                let spec = PasskeySpec { public_key: point, rp_id, origins: parts, credential_id: None };
                public_key(0, KeyRef { passkey: Some(&spec), ..KeyRef::default() })?
            }
            (Some(4), Some(_)) => PublicKey::Bitcoin(crate::bip322::Address::from_script(&b[2..]).ok_or_else(bad)?),
            (Some(5), _) if b.len() == 3 + PUBLIC_KEY_LEN => PublicKey::MlDsa65(Box::new(b[3..].try_into().unwrap())),
            _ => return Err(bad()),
        };
        if pk.tagged_bytes() != b {
            return Err(bad());
        }
        Ok(pk)
    }

    /// What makes two keys the same signer: a passkey is its key alone (whatever origins it lists).
    pub fn identity(&self) -> Vec<u8> {
        match self {
            PublicKey::Passkey(p) => [&[3u8][..], p.key.to_sec1_point(false).as_bytes()].concat(),
            other => other.tagged_bytes(),
        }
    }

    /// The key as JSON, in the deployment file's form: `{"key":hex}`, `{"key":{"mlDsa65":hex}}`,
    /// `{"ethAddress":"0x…"}`, `{"bitcoinAddress":"bc1…"}` or `{"passkey":{publicKey,rpId,origins}}`.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            PublicKey::Ed25519(k) => json!({ "key": hex::encode(k.as_bytes()) }),
            PublicKey::Eth(a) => json!({ "ethAddress": format!("0x{}", crate::eip712::checksum(a)) }),
            PublicKey::Passkey(p) => json!({ "passkey": {
                "publicKey": hex::encode(p.key.to_sec1_point(false).as_bytes()), "rpId": p.rp_id, "origins": p.origins } }),
            PublicKey::Bitcoin(a) => json!({ "bitcoinAddress": a.to_string() }),
            PublicKey::MlDsa65(k) => json!({ "key": { "mlDsa65": hex::encode(&k[..]) } }),
        }
    }

    /// Parses the JSON form `to_json` writes.
    pub fn from_json(v: &serde_json::Value) -> Result<PublicKey, String> {
        let k: KeySpec = serde_json::from_value(v.clone()).map_err(|e| format!("key: {e}"))?;
        public_key(0, KeyRef { key: k.key.as_ref(), eth: k.eth_address.as_deref(), bitcoin: k.bitcoin_address.as_deref(), passkey: k.passkey.as_ref() })
            .map_err(|e| e.replace("id 0", "key"))
    }
}

/// A key in JSON, without an id.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeySpec {
    #[serde(default)]
    key: Option<KeyText>,
    #[serde(default, rename = "ethAddress")]
    eth_address: Option<String>,
    #[serde(default, rename = "bitcoinAddress")]
    bitcoin_address: Option<String>,
    #[serde(default)]
    passkey: Option<PasskeySpec>,
}

/// The id of an account opened after genesis: derived from its key, top bit set, so it never
/// collides with the small hand-picked ids genesis uses.
pub fn account_id(pk: &PublicKey) -> N {
    let out = blake3::derive_key("zeptoverse account id v1", &pk.tagged_bytes());
    u128::from_be_bytes(out[..16].try_into().unwrap()) | 1 << 127
}

/// Does `sig` by `pk` sign `msg`? An Ed25519 key accepts only Ed25519 signatures, a wallet
/// address only EIP-712 wallet signatures, a passkey only WebAuthn assertions, a Bitcoin address
/// only BIP-322 signatures by its own key and of its own type, an ML-DSA key only ML-DSA signatures.
pub fn verify_key(pk: &PublicKey, msg: &[N], sig: &Sig) -> bool {
    match (pk, sig) {
        (PublicKey::Ed25519(k), Sig::Ed25519(s)) => k.verify_strict(&msg_bytes(msg), &Signature::from_bytes(s)).is_ok(),
        (PublicKey::Eth(addr), Sig::Eth(s)) => crate::eip712::recover(msg, s).is_some_and(|a| a == *addr),
        (PublicKey::Passkey(p), Sig::Passkey(a)) => crate::webauthn::verify(p, msg, a),
        (PublicKey::Bitcoin(a), Sig::Bitcoin(w)) => crate::bip322::verify(a, msg, w),
        (PublicKey::MlDsa65(k), Sig::MlDsa65(s)) => crate::mldsa::verify(k, msg, s),
        _ => false,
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

/// Signature checks over the key registry (id → public key): the deployment's fixed keys, plus
/// the keys of accounts opened since genesis. An opened account's id is derived from its key, so
/// the registry only caches a fixed function ("the key whose account id is `id`").
pub struct KeyAuth {
    /// The deployment's keys (fixed at genesis).
    pub keys: BTreeMap<N, PublicKey>,
    opened: RwLock<Opened>,
}

#[derive(Default)]
struct Opened {
    keys: BTreeMap<N, PublicKey>,
    /// Every registered signer (`PublicKey::identity`), genesis and opened.
    identities: BTreeSet<Vec<u8>>,
}

/// The old name, kept so existing code reads naturally.
pub type Ed25519Auth = KeyAuth;

impl KeyAuth {
    pub fn new(keys: BTreeMap<N, PublicKey>) -> KeyAuth {
        let identities = keys.values().map(PublicKey::identity).collect();
        KeyAuth { keys, opened: RwLock::new(Opened { keys: BTreeMap::new(), identities }) }
    }

    fn opened(&self) -> std::sync::RwLockReadGuard<'_, Opened> {
        self.opened.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The key registered for `id` (genesis or opened).
    pub fn get(&self, id: N) -> Option<PublicKey> {
        self.keys.get(&id).cloned().or_else(|| self.opened().keys.get(&id).cloned())
    }

    /// Keys of accounts opened since genesis, by id.
    pub fn opened_keys(&self) -> BTreeMap<N, PublicKey> {
        self.opened().keys.clone()
    }

    /// The service's check on an open before the engine sees it: the key must not already sign
    /// for a different id (one person, one signer: an approver's or the clock's key opening an
    /// account would give that id a second role).
    pub fn open_refusal(&self, id: N, key: &PublicKey) -> Option<&'static str> {
        let o = self.opened();
        let same = self.keys.get(&id).or_else(|| o.keys.get(&id)).is_some_and(|k| k.identity() == key.identity());
        (!same && o.identities.contains(&key.identity()))
            .then_some("this key already signs for another id; every account needs its own key")
    }

    /// Records the key of an account the engine just opened.
    pub fn register(&self, id: N, key: PublicKey) {
        let mut o = self.opened.write().unwrap_or_else(|e| e.into_inner());
        o.identities.insert(key.identity());
        o.keys.insert(id, key);
    }
}

impl Auth for KeyAuth {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        match self.keys.get(&pk) {
            Some(k) => verify_key(k, msg, sig),
            None => self.opened().keys.get(&pk).is_some_and(|k| verify_key(k, msg, sig)),
        }
    }
    fn pq(&self, sig: &Sig) -> bool {
        sig.is_post_quantum()
    }
}

impl KeyAuth {
    /// `open_refusal` for an event (None for anything but an open).
    pub fn precheck(&self, ev: &crate::engine::Event<Sig>) -> Option<&'static str> {
        match ev {
            crate::engine::Event::Open { id, key, .. } => match PublicKey::from_tagged(key) {
                Ok(k) => self.open_refusal(*id, &k),
                Err(_) => Some("malformed key"),
            },
            _ => None,
        }
    }

    /// After the engine accepted `ev`: if it opened an account, register the account's key.
    pub fn record(&self, ev: &crate::engine::Event<Sig>) {
        if let crate::engine::Event::Open { id, key, .. } = ev {
            if let Ok(k) = PublicKey::from_tagged(key) {
                self.register(*id, k);
            }
        }
    }
}

/// The registry plus the key an `open` event carries, for checking that event: the new account's
/// key isn't registered until the engine accepts the open.
pub struct WithOpen<'a, A> {
    pub inner: &'a A,
    pub open: Option<(N, PublicKey)>,
}

impl<'a, A: Auth<Sig = Sig>> WithOpen<'a, A> {
    /// For `ev`: carries the open's key if it is one (the key was checked against the id when the
    /// event was parsed).
    pub fn new(inner: &'a A, ev: &crate::engine::Event<Sig>) -> Self {
        let open = match ev {
            crate::engine::Event::Open { id, key, .. } => PublicKey::from_tagged(key).ok().map(|k| (*id, k)),
            _ => None,
        };
        WithOpen { inner, open }
    }
}

impl<A: Auth<Sig = Sig>> Auth for WithOpen<'_, A> {
    type Sig = Sig;
    fn verify(&self, pk: N, msg: &[N], sig: &Sig) -> bool {
        match &self.open {
            Some((id, k)) if *id == pk => verify_key(k, msg, sig),
            _ => self.inner.verify(pk, msg, sig),
        }
    }
    fn pq(&self, sig: &Sig) -> bool {
        self.inner.pq(sig)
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

/// An account id inside `groups`: a number or a decimal string, like every other id.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Id(#[serde(deserialize_with = "de_u128")] pub N);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyedAccount {
    #[serde(deserialize_with = "de_u128")]
    pub id: N,
    /// An Ed25519 public key (hex), or `{"mlDsa65": hex}` …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyText>,
    /// … or an Ethereum address, for a person who signs with their wallet.
    #[serde(default, rename = "ethAddress", skip_serializing_if = "Option::is_none")]
    pub eth_address: Option<String>,
    /// … or a Bitcoin address (bc1q… or bc1p…), for a person who signs with their Bitcoin wallet.
    #[serde(default, rename = "bitcoinAddress", skip_serializing_if = "Option::is_none")]
    pub bitcoin_address: Option<String>,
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
    pub key: Option<KeyText>,
    #[serde(default, rename = "ethAddress", skip_serializing_if = "Option::is_none")]
    pub eth_address: Option<String>,
    #[serde(default, rename = "bitcoinAddress", skip_serializing_if = "Option::is_none")]
    pub bitcoin_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeySpec>,
}

/// The key an entry gives, in whichever of the forms (exactly one is allowed).
#[derive(Clone, Copy, Default)]
struct KeyRef<'a> {
    key: Option<&'a KeyText>,
    eth: Option<&'a str>,
    bitcoin: Option<&'a str>,
    passkey: Option<&'a PasskeySpec>,
}
impl KeyedAccount {
    fn key_ref(&self) -> KeyRef<'_> {
        KeyRef { key: self.key.as_ref(), eth: self.eth_address.as_deref(), bitcoin: self.bitcoin_address.as_deref(), passkey: self.passkey.as_ref() }
    }
}
impl KeyedId {
    fn key_ref(&self) -> KeyRef<'_> {
        KeyRef { key: self.key.as_ref(), eth: self.eth_address.as_deref(), bitcoin: self.bitcoin_address.as_deref(), passkey: self.passkey.as_ref() }
    }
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

/// The `key` field: an Ed25519 public key as a plain hex string, or another kind by name.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, expecting = "key must be an Ed25519 public key in hex, or {\"mlDsa65\": an ML-DSA-65 public key in hex}")]
pub enum KeyText {
    Ed25519(String),
    Named(NamedKey),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NamedKey {
    #[serde(rename = "mlDsa65")]
    MlDsa65(String),
}

fn public_key(id: N, from: KeyRef) -> Result<PublicKey, String> {
    match (from.key, from.eth, from.bitcoin, from.passkey) {
        (Some(KeyText::Ed25519(k)), None, None, None) => Ok(PublicKey::Ed25519(parse_key(k)?)),
        (Some(KeyText::Named(NamedKey::MlDsa65(k))), None, None, None) => {
            let b = hex::decode(k.trim()).map_err(|e| format!("id {id}: bad mlDsa65 hex: {e}"))?;
            let b = b.try_into().map_err(|_| format!("id {id}: an mlDsa65 public key is {PUBLIC_KEY_LEN} bytes"))?;
            Ok(PublicKey::MlDsa65(Box::new(b)))
        }
        (None, Some(a), None, None) => Ok(PublicKey::Eth(crate::eip712::parse_address(a.trim())?)),
        (None, None, Some(a), None) => Ok(PublicKey::Bitcoin(crate::bip322::parse_address(a.trim())?)),
        (None, None, None, Some(p)) => {
            if p.rp_id.is_empty() || p.origins.is_empty() {
                return Err(format!("id {id}: a passkey needs its rpId and at least one origin"));
            }
            for o in &p.origins {
                if !(o.starts_with("https://") || is_local_http_origin(o)) || o.ends_with('/') {
                    return Err(format!("id {id}: passkey origin {o} must be an exact https:// origin (no path, no trailing /)"));
                }
            }
            Ok(PublicKey::Passkey(crate::webauthn::Passkey {
                key: crate::webauthn::parse_public_key(&p.public_key)?,
                rp_id: p.rp_id.clone(),
                origins: p.origins.clone(),
            }))
        }
        _ => Err(format!("id {id} needs exactly one of key (Ed25519 or mlDsa65), ethAddress or bitcoinAddress (wallets) or passkey")),
    }
}

/// `http://localhost`, `http://127.0.0.1` or `http://[::1]`, optionally with a port, and nothing
/// else: `http://localhost.example.com` is someone else's site, not this machine.
pub fn is_local_http_origin(o: &str) -> bool {
    ["http://localhost", "http://127.0.0.1", "http://[::1]"].iter().any(|p| {
        o.strip_prefix(p).is_some_and(|r| r.is_empty() || r.strip_prefix(':').is_some_and(|port| {
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
        }))
    })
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
    /// Most accounts the ledger may hold, genesis ones included (0, the default: no opening).
    #[serde(default, deserialize_with = "de_u128", skip_serializing_if = "is_zero")]
    pub max_accounts: N,
    /// Velocity groups: each list is one group (group 1, 2, … in order) of account ids, which may
    /// include ids not opened yet. A transfer's hold counts what the payer's whole group moved and
    /// queued, not everyone's; every account not listed is in group 0. None (the default): one
    /// group for everyone, the hold and fingerprint from before groups existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Vec<Id>>,
    /// On: only ML-DSA keys may open accounts, pay, approve, act as the clock or advise. Every key
    /// listed here must then be one, and an account can only be opened with one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pq_signatures_only: bool,
}

fn is_zero(n: &N) -> bool {
    *n == 0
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
            .map(|a| ("account", a.id, a.key_ref()))
            .chain(self.approvers.iter().map(|a| ("approver", a.id, a.key_ref())))
            .chain(std::iter::once(("clock", self.clock.id, self.clock.key_ref())))
            .chain(self.advisor.iter().map(|a| ("advisor", a.id, a.key_ref())));
        if self.advisor.is_some() != (self.max_advice > 0) {
            return Err("an advisor and a positive maxAdvice go together: set both, or neither".into());
        }
        let special: Vec<N> = self.approvers.iter().map(|a| a.id).chain([self.clock.id])
            .chain(self.advisor.iter().map(|a| a.id)).collect();
        let mut grouped = std::collections::BTreeSet::new();
        for (i, g) in self.groups.iter().enumerate() {
            if g.is_empty() {
                return Err(format!("group {} is empty", i + 1));
            }
            for &Id(k) in g {
                if special.contains(&k) {
                    return Err(format!("id {k} in group {} is an approver, the clock or the advisor: only accounts pay", i + 1));
                }
                if !grouped.insert(k) {
                    return Err(format!("account {k} is in more than one group (or twice in one)"));
                }
            }
        }
        for (role, id, key) in all {
            let pk = public_key(id, key)?;
            if self.pq_signatures_only && !matches!(pk, PublicKey::MlDsa65(_)) {
                return Err(format!("pqSignaturesOnly is on, but the {role} {id} has a classical key: every key must be {{\"mlDsa65\": …}}"));
            }
            // A passkey's identity is its key alone: the same passkey can't hide behind two ids
            // by listing different origins.
            let tagged = pk.identity();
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
            max_accounts: self.max_accounts,
            groups: {
                let mut v: Vec<(N, N)> = self.groups.iter().enumerate()
                    .flat_map(|(i, g)| g.iter().map(move |k| (k.0, i as N + 1))).collect();
                v.sort_unstable();
                v
            },
            pq_only: self.pq_signatures_only,
            fingerprint: 0,
        }
    }

    /// BLAKE3 over Lean's `configHash` input plus every (id, public key), truncated to 128 bits.
    /// Deployments with only Ed25519 keys hash exactly as before (v1); any other kind of key switches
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
        self.registry()?; // its errors name the id (groups included) before the engine's generic checks
        let mut c = self.config_unhashed();
        c.validate().map_err(|e| format!("invalid configuration: {e:?}"))?;
        c.fingerprint = self.fingerprint()?;
        Ok(c)
    }

    pub fn auth(&self) -> Result<KeyAuth, String> {
        Ok(KeyAuth::new(self.registry()?))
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
    match load_secret(path)? {
        SecretKey::Ed25519(k) => Ok(*k),
        SecretKey::MlDsa65(_) => Err(format!("{path} is an ML-DSA key; this needs an Ed25519 one")),
    }
}

/// A secret key from a key file, of either kind a file can hold.
#[cfg(feature = "native")]
pub enum SecretKey {
    Ed25519(Box<SigningKey>),
    MlDsa65(crate::mldsa::SecretKey),
}

/// What an ML-DSA key file starts with: the file says which kind of key its 32 bytes make, so
/// one secret is never used for both.
#[cfg(feature = "native")]
pub const MLDSA_FILE_TAG: &str = "mlDsa65:";

/// Reads a key file: 32 bytes in hex (Ed25519), or `mlDsa65:` and a 32-byte seed in hex.
#[cfg(feature = "native")]
pub fn load_secret(path: &str) -> Result<SecretKey, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (pq, digits) = match s.trim().strip_prefix(MLDSA_FILE_TAG) {
        Some(d) => (true, d),
        None => (false, s.trim()),
    };
    let b = hex::decode(digits).map_err(|e| format!("{path}: bad hex: {e}"))?;
    let a: [u8; 32] = b.try_into().map_err(|_| format!("{path}: secret key must be 32 bytes"))?;
    Ok(if pq { SecretKey::MlDsa65(crate::mldsa::SecretKey::from_seed(&a)) } else { SecretKey::Ed25519(SigningKey::from_bytes(&a).into()) })
}

#[cfg(feature = "native")]
impl SecretKey {
    pub fn public(&self) -> PublicKey {
        match self {
            SecretKey::Ed25519(k) => PublicKey::Ed25519(k.verifying_key()),
            SecretKey::MlDsa65(k) => PublicKey::MlDsa65(Box::new(*k.public())),
        }
    }
    pub fn sign(&self, msg: &[N]) -> Sig {
        match self {
            SecretKey::Ed25519(k) => sign(k, msg),
            SecretKey::MlDsa65(k) => k.sign(msg),
        }
    }
}
