//! Bitcoin wallet signatures (BIP-322 "simple"), so people approve Zeptoverse events in Unisat,
//! Xverse, Leather or any Bitcoin wallet and the private key never enters a web page.
//!
//! Wallets sign text, so each Zeptoverse message is written out as the same fields a wallet shows
//! for Ethereum (`eip712`), one per line, and nothing else:
//!   [1, fp, payer, payee, amount, nonce] →
//!     Zeptoverse Transfer
//!     deployment: 0x<fp, 32 hex digits>
//!     payer: 111
//!     …
//! Different messages give different texts, and the fingerprint is one of the lines, so a
//! signature is bound to one deployment and one event, as with every other key.
//!
//! BIP-322 then hashes the text with its own tag and puts the hash in a made-up transaction that
//! can never be spent; the signature is that transaction's witness, checked here in full:
//!   bc1q… (P2WPKH): two items, a strict DER, low-s ECDSA signature with SIGHASH_ALL and the public
//!                   key, whose hash must be the address; the BIP-143 digest.
//!   bc1p… (P2TR):   one item, a BIP-340 signature by the address's own key (SIGHASH_DEFAULT, or an
//!                   explicit SIGHASH_ALL); the BIP-341 digest.
//! Refused although Bitcoin allows them: scripts (P2WSH, taproot script paths), which need a script
//! interpreter and aren't one person's one key; the "full" and "proof of funds" forms; and the old
//! signmessage format, whose 65 bytes don't say what was signed for which address.

use crate::engine::N;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, SigningKey, VerifyingKey};
use k256::schnorr;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// The two kinds of address one key controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    P2wpkh,
    P2tr,
}

/// A mainnet address, by its program: the hash of a public key, or a (tweaked) public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    P2wpkh([u8; 20]),
    P2tr([u8; 32]),
}

impl Address {
    /// The address's script: what a payment to it is locked with, and what BIP-322 signs for.
    pub fn script(&self) -> Vec<u8> {
        match self {
            Address::P2wpkh(h) => [&[0x00, 0x14][..], h].concat(),
            Address::P2tr(x) => [&[0x51, 0x20][..], x].concat(),
        }
    }
    /// Inverse of `script`. A P2TR program that is no point on the curve is nobody's key.
    pub fn from_script(b: &[u8]) -> Option<Address> {
        match b {
            [0x00, 0x14, h @ ..] => h.try_into().ok().map(Address::P2wpkh),
            [0x51, 0x20, x @ ..] => {
                let x: [u8; 32] = x.try_into().ok()?;
                schnorr::VerifyingKey::from_slice(&x).ok().map(|_| Address::P2tr(x))
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let s = match self {
            Address::P2wpkh(h) => bech32::segwit::encode_v0(bech32::hrp::BC, h),
            Address::P2tr(x) => bech32::segwit::encode_v1(bech32::hrp::BC, x),
        };
        f.write_str(&s.map_err(|_| std::fmt::Error)?)
    }
}

/// Parses `bc1q…` (P2WPKH) or `bc1p…` (P2TR). The checksum catches a typo in a copied address.
pub fn parse_address(s: &str) -> Result<Address, String> {
    let (hrp, version, program) = bech32::segwit::decode(s)
        .map_err(|e| format!("{s}: not a bc1… Bitcoin address ({e})"))?;
    if hrp != bech32::hrp::BC {
        return Err(format!("{s}: not a Bitcoin mainnet address (bc1…)"));
    }
    match (version.to_u8(), program.len()) {
        (0, 20) => Address::from_script(&[&[0x00, 0x14][..], &program].concat()),
        (1, 32) => Address::from_script(&[&[0x51, 0x20][..], &program].concat()),
        _ => return Err(format!("{s}: only bc1q… (P2WPKH) and bc1p… (P2TR) addresses, which one key signs for")),
    }
    .ok_or(format!("{s}: this address holds no public key"))
}

/// The text a wallet shows and signs for this message.
pub fn text(msg: &[N]) -> Option<String> {
    crate::eip712::plain(msg)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn sha256d(parts: &[&[u8]]) -> [u8; 32] {
    sha256(&[&sha256(parts)])
}
/// BIP-340's tagged hash.
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = sha256(&[tag.as_bytes()]);
    sha256(&[&[&t[..], &t[..]], parts].concat())
}

pub fn message_hash(message: &[u8]) -> [u8; 32] {
    tagged("BIP0322-signed-message", &[message])
}

/// `to_sign`'s only output: no value, OP_RETURN.
const OUTPUT: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6a];

/// The spec's two virtual transactions' ids, in hashing order: `to_spend` commits to the message
/// and the address, and `to_sign` spends it.
pub fn virtual_txids(message: &[u8], a: &Address) -> ([u8; 32], [u8; 32]) {
    let script = a.script();
    let to_spend = sha256d(&[
        &[0; 4], // version
        &[1], &[0; 32], &[0xff; 4], &[34, 0x00, 0x20], &message_hash(message), &[0; 4], // one input: OP_0 PUSH32[hash]
        &[1], &[0; 8], &[script.len() as u8], &script, // one output, to the address
        &[0; 4], // locktime
    ]);
    let to_sign = sha256d(&[&[0; 4], &[1], &to_spend, &[0; 4], &[0], &[0; 4], &[1], &OUTPUT, &[0; 4]]);
    (to_spend, to_sign)
}

/// What the key signs (`to_sign`'s only input): BIP-143 for P2WPKH, BIP-341 key path for P2TR.
fn sighash(message: &[u8], a: &Address, hash_type: u8) -> [u8; 32] {
    let outpoint = [&virtual_txids(message, a).0[..], &[0; 4]].concat();
    match a {
        Address::P2wpkh(h) => sha256d(&[
            &[0; 4],
            &sha256d(&[&outpoint]),
            &sha256d(&[&[0; 4]]), // sequences
            &outpoint,
            &[0x19, 0x76, 0xa9, 0x14], h, &[0x88, 0xac], // the script code of a key hash
            &[0; 8], // amount
            &[0; 4], // sequence
            &sha256d(&[&OUTPUT]),
            &[0; 4], // locktime
            &(hash_type as u32).to_le_bytes(),
        ]),
        Address::P2tr(_) => tagged("TapSighash", &[
            &[0, hash_type], // epoch, hash type
            &[0; 4], &[0; 4], // version, locktime
            &sha256(&[&outpoint]),
            &sha256(&[&[0; 8]]), // amounts
            &sha256(&[&[34], &a.script()]),
            &sha256(&[&[0; 4]]), // sequences
            &sha256(&[&OUTPUT]),
            &[0], // key path, no annex
            &[0; 4], // input index
        ]),
    }
}

const SIGHASH_ALL: u8 = 1;

/// The witness of a "simple" signature, in one of the two forms one key makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Witness {
    /// DER signature with its sighash byte, and the public key.
    P2wpkh { sig: Vec<u8>, key: Vec<u8> },
    /// BIP-340 signature, 64 bytes, or 65 with an explicit sighash byte.
    P2tr { sig: Vec<u8> },
}

impl Witness {
    fn parse(b: &[u8]) -> Option<Witness> {
        // Every item is under 253 bytes, so each length is one byte: no second way to write it.
        let (&count, mut rest) = b.split_first()?;
        let mut items = vec![];
        for _ in 0..count.min(3) {
            let (&n, after) = rest.split_first()?;
            if n >= 0xfd {
                return None;
            }
            items.push(after.get(..n as usize)?.to_vec());
            rest = &after[n as usize..];
        }
        if !rest.is_empty() || items.len() != count as usize {
            return None;
        }
        match (items.pop()?, items.pop(), items.is_empty()) {
            (key, Some(sig), true) if (9..=73).contains(&sig.len()) && matches!((key.first()?, key.len()), (2 | 3, 33) | (4, 65)) => {
                Some(Witness::P2wpkh { sig, key })
            }
            (sig, None, true) if matches!(sig.len(), 64 | 65) => Some(Witness::P2tr { sig }),
            _ => None,
        }
    }

    fn stack(&self) -> Vec<u8> {
        match self {
            Witness::P2wpkh { sig, key } => [&[2, sig.len() as u8][..], sig, &[key.len() as u8], key].concat(),
            Witness::P2tr { sig } => [&[1, sig.len() as u8][..], sig].concat(),
        }
    }

    /// The form in events and the log: 0x04, then the witness stack as Bitcoin writes it.
    pub fn encode(&self) -> Vec<u8> {
        [&[4][..], &self.stack()].concat()
    }

    pub fn decode(b: &[u8]) -> Result<Witness, String> {
        b.strip_prefix(&[4]).and_then(Witness::parse).ok_or("not a Bitcoin wallet's BIP-322 signature by one key".into())
    }

    /// What wallets return: the stack in base64, with the spec's `smp` prefix or (older wallets)
    /// without it.
    pub fn from_base64(s: &str) -> Result<Witness, String> {
        let decode = |t: &str| B64.decode(t).ok();
        // A stack of one or two items starts with "AQ" or "Ag", so the prefix is never ambiguous.
        let b = s.strip_prefix("smp").map_or_else(|| decode(s), decode).ok_or("the wallet's signature is not base64")?;
        if b.len() == 65 && (27..=42).contains(&b[0]) {
            return Err("this is an old signmessage signature; the wallet must sign with BIP-322".into());
        }
        Witness::parse(&b).ok_or("the wallet's signature is not a BIP-322 \"simple\" signature by one key".into())
    }
}

impl std::fmt::Display for Witness {
    /// As a wallet returns it (`from_base64`), with the spec's prefix.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "smp{}", B64.encode(self.stack()))
    }
}

/// Did the address's key sign exactly these bytes?
pub fn verify_bytes(a: &Address, message: &[u8], w: &Witness) -> bool {
    match (a, w) {
        (Address::P2wpkh(hash), Witness::P2wpkh { sig, key }) => {
            let Some((&hash_type, der)) = sig.split_last() else { return false };
            let (Ok(s), Ok(vk)) = (Signature::from_der(der), VerifyingKey::from_sec1_bytes(key)) else { return false };
            hash_type == SIGHASH_ALL
                && hash160(key) == *hash
                // One encoding per signature: exactly the DER we would write, and low-s.
                && s.to_der().as_bytes() == der
                && s.normalize_s() == s
                && vk.verify_prehash(&sighash(message, a, hash_type), &s).is_ok()
        }
        (Address::P2tr(x), Witness::P2tr { sig }) => {
            let (raw, hash_type) = match sig.len() {
                64 => (&sig[..], 0),
                65 if sig[64] == SIGHASH_ALL => (&sig[..64], SIGHASH_ALL),
                _ => return false,
            };
            let (Ok(s), Ok(vk)) = (schnorr::Signature::from_slice(raw), schnorr::VerifyingKey::from_slice(x)) else { return false };
            vk.verify_raw(&sighash(message, a, hash_type), &s).is_ok()
        }
        _ => false,
    }
}

/// Did the address's key sign this Zeptoverse message?
pub fn verify(a: &Address, msg: &[N], w: &Witness) -> bool {
    text(msg).is_some_and(|t| verify_bytes(a, t.as_bytes(), w))
}

fn hash160(b: &[u8]) -> [u8; 20] {
    <Ripemd160 as ripemd::Digest>::digest(sha256(&[b])).into()
}

/// The key behind a P2TR address: the wallet's own, tweaked to commit to having no scripts (BIP-86).
fn taproot_key(key: &SigningKey) -> schnorr::SigningKey {
    let inner = schnorr::SigningKey::from(*key.as_nonzero_scalar());
    let tweak = tagged("TapTweak", &[&inner.verifying_key().to_bytes()]);
    // A tweak past the group order, or one that cancels the key, is as likely as guessing a key.
    let t = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::from_repr(tweak.into())).expect("tweak in range");
    let sum = **inner.as_nonzero_scalar() + *t;
    schnorr::SigningKey::from(Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::new(sum)).expect("tweaked key"))
}

/// The address a wallet shows for this key.
pub fn address_of(key: &SigningKey, kind: Kind) -> Address {
    match kind {
        Kind::P2wpkh => Address::P2wpkh(hash160(key.verifying_key().to_sec1_point(true).as_bytes())),
        Kind::P2tr => Address::P2tr(taproot_key(key).verifying_key().to_bytes().into()),
    }
}

/// Signs a Zeptoverse message as a wallet would (for tests and tools; real users sign in their
/// wallet).
pub fn sign(key: &SigningKey, kind: Kind, msg: &[N]) -> Option<Witness> {
    sign_bytes(key, kind, text(msg)?.as_bytes())
}

pub fn sign_bytes(key: &SigningKey, kind: Kind, message: &[u8]) -> Option<Witness> {
    let a = address_of(key, kind);
    Some(match kind {
        Kind::P2wpkh => {
            let (s, _) = key.sign_prehash_recoverable(&sighash(message, &a, SIGHASH_ALL));
            let sig = [s.to_der().as_bytes(), &[SIGHASH_ALL]].concat();
            Witness::P2wpkh { sig, key: key.verifying_key().to_sec1_point(true).as_bytes().to_vec() }
        }
        Kind::P2tr => {
            let s = taproot_key(key).sign_raw(&sighash(message, &a, 0), &[0; 32]).ok()?;
            Witness::P2tr { sig: s.to_bytes().to_vec() }
        }
    })
}

/// Forgeries that need the inside of a signature: each is made correctly over the bytes the check
/// hashes, so only the rule it breaks can refuse it.
#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"Zeptoverse Transfer";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_slice(&[n; 32]).unwrap()
    }
    fn ecdsa(k: &SigningKey, a: &Address, hash_type: u8) -> Witness {
        let (s, _) = k.sign_prehash_recoverable(&sighash(MSG, a, hash_type));
        let sig = [s.normalize_s().to_der().as_bytes(), &[hash_type]].concat();
        Witness::P2wpkh { sig, key: k.verifying_key().to_sec1_point(true).as_bytes().to_vec() }
    }
    fn bip340(k: &SigningKey, a: &Address, hash_type: u8, byte: Option<u8>) -> Witness {
        let s = taproot_key(k).sign_raw(&sighash(MSG, a, hash_type), &[0; 32]).unwrap();
        Witness::P2tr { sig: [&s.to_bytes()[..], byte.as_slice()].concat() }
    }

    #[test]
    fn a_thiefs_key_cannot_sign_for_your_address() {
        let (mine, thief) = (key(7), key(8));
        let a = address_of(&mine, Kind::P2wpkh);
        assert!(verify_bytes(&a, MSG, &ecdsa(&mine, &a, SIGHASH_ALL)));
        assert!(!verify_bytes(&a, MSG, &ecdsa(&thief, &a, SIGHASH_ALL)));
        let a = address_of(&mine, Kind::P2tr);
        assert!(verify_bytes(&a, MSG, &bip340(&mine, &a, 0, None)));
        assert!(!verify_bytes(&a, MSG, &bip340(&thief, &a, 0, None)));
    }

    #[test]
    fn only_signatures_over_everything_count() {
        let k = key(7);
        let (a, t) = (address_of(&k, Kind::P2wpkh), address_of(&k, Kind::P2tr));
        assert!(verify_bytes(&t, MSG, &bip340(&k, &t, SIGHASH_ALL, Some(SIGHASH_ALL))));
        for ty in (0..=255).filter(|ty| *ty != SIGHASH_ALL) {
            assert!(!verify_bytes(&a, MSG, &ecdsa(&k, &a, ty)), "ECDSA, sighash type {ty}");
            assert!(!verify_bytes(&t, MSG, &bip340(&k, &t, ty, Some(ty))), "BIP-340, sighash type {ty}");
        }
    }

    #[test]
    fn the_malleated_copy_and_loose_der_are_refused() {
        let k = key(7);
        let a = address_of(&k, Kind::P2wpkh);
        let Witness::P2wpkh { sig, key } = ecdsa(&k, &a, SIGHASH_ALL) else { unreachable!() };
        let s = Signature::from_der(&sig[..sig.len() - 1]).unwrap();
        let high = Signature::from_scalars(s.r().to_bytes(), (-*s.s()).to_bytes()).unwrap();
        assert!(high.normalize_s() == s && high != s);
        let w = |der: &[u8]| Witness::P2wpkh { sig: [der, &[SIGHASH_ALL]].concat(), key: key.clone() };
        assert!(verify_bytes(&a, MSG, &w(s.to_der().as_bytes())));
        assert!(!verify_bytes(&a, MSG, &w(high.to_der().as_bytes())), "high-s");
        // A needless zero in front of r: the same number, written another way.
        let der = s.to_der();
        let d = der.as_bytes();
        let padded = [&[0x30, d[1] + 1, 2, d[3] + 1, 0], &d[4..]].concat();
        assert!(!verify_bytes(&a, MSG, &w(&padded)), "padded DER");
    }
}
