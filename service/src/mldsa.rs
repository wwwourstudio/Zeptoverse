//! ML-DSA-65 (FIPS 204, once called Dilithium): signatures a quantum computer isn't known to break.
//!
//! The messages are the ones every other key type signs (`crypto::msg_bytes`), signed whole
//! ("pure" ML-DSA) under the context string "zeptoverse v1", so a signature this key made for
//! any other program is worth nothing here and the other way round. Signing is deterministic
//! (FIPS 204 allows it), as our Ed25519 signing is: the same transfer always gives the same bytes.
//!
//! The arithmetic is the RustCrypto `ml-dsa` crate. It also builds for the browser, so one
//! implementation checks signatures everywhere. It has not been independently audited (its own
//! README says so); tests/kat.rs checks it against NIST's vectors and a second implementation.

use crate::crypto::{msg_bytes, Sig};
use crate::engine::N;
use ml_dsa::{ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};

pub const CONTEXT: &[u8] = b"zeptoverse v1";
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// Does `sig` by `pk` sign `msg` under `context`?
pub fn verify_with_context(pk: &[u8; PUBLIC_KEY_LEN], msg: &[u8], context: &[u8], sig: &[u8; SIGNATURE_LEN]) -> bool {
    let Ok(sig) = Signature::<MlDsa65>::try_from(&sig[..]) else { return false };
    VerifyingKey::<MlDsa65>::decode(&(*pk).into()).verify_with_context(msg, context, &sig)
}

/// Does `sig` by `pk` sign this Zeptoverse message?
pub fn verify(pk: &[u8; PUBLIC_KEY_LEN], msg: &[N], sig: &[u8; SIGNATURE_LEN]) -> bool {
    verify_with_context(pk, &msg_bytes(msg), CONTEXT, sig)
}

/// A secret key, made from a 32-byte seed (the seed is what is stored). Wiped when dropped.
pub struct SecretKey {
    key: Box<ExpandedSigningKey<MlDsa65>>,
    public: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl SecretKey {
    pub fn from_seed(seed: &[u8; 32]) -> SecretKey {
        let key = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(&(*seed).into()));
        let public = Box::new(key.verifying_key().encode().into());
        SecretKey { key, public }
    }

    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    pub fn sign(&self, msg: &[N]) -> Sig {
        let sig = self.key.sign_deterministic(&msg_bytes(msg), CONTEXT).expect("the context is under 256 bytes");
        Sig::MlDsa65(Box::new(sig.encode().into()))
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("SecretKey(ML-DSA-65)")
    }
}
