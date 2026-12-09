//! Known-answer tests for the signature crates, against references that aren't those crates:
//! RFC 8032's published Ed25519 vectors, and Ed25519 / P-256 vectors made by OpenSSL
//! (kat-vectors.json, via Node's crypto). secp256k1 is pinned the same way by tests/eth.rs
//! (vectors from ethers.js). If a dependency update changes what verifies, these fail — and the
//! log, which is replayed by re-verifying every signature, would otherwise stop replaying or,
//! worse, accept something it used to refuse.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn a32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}
fn a64(s: &str) -> [u8; 64] {
    h(s).try_into().unwrap()
}

/// RFC 8032 §7.1, tests 1–3.
const RFC8032: [(&str, &str, &str, &str); 3] = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
];

fn check_ed25519(seed: &str, public: &str, msg: &str, sig: &str, label: &str) {
    let k = SigningKey::from_bytes(&a32(seed));
    assert_eq!(hex::encode(k.verifying_key().to_bytes()), public, "{label}: public key");
    let m = h(msg);
    assert_eq!(hex::encode(k.sign(&m).to_bytes()), sig, "{label}: deterministic signature");
    let vk = VerifyingKey::from_bytes(&a32(public)).unwrap();
    assert!(vk.verify_strict(&m, &Signature::from_bytes(&a64(sig))).is_ok(), "{label}: verifies");
    let mut bad = m.clone();
    bad.push(0);
    assert!(vk.verify_strict(&bad, &Signature::from_bytes(&a64(sig))).is_err(), "{label}: altered message refused");
}

#[test]
fn ed25519_rfc8032() {
    for (i, (s, p, m, g)) in RFC8032.iter().enumerate() {
        check_ed25519(s, p, m, g, &format!("RFC 8032 test {}", i + 1));
    }
}

#[test]
fn ed25519_openssl() {
    let v: Value = serde_json::from_str(include_str!("kat-vectors.json")).unwrap();
    for (i, x) in v["ed25519"].as_array().unwrap().iter().enumerate() {
        let s = |k: &str| x[k].as_str().unwrap().to_string();
        check_ed25519(&s("seed"), &s("public"), &s("msg"), &s("sig"), &format!("OpenSSL vector {i}"));
    }
}

/// What `verify_strict` must keep refusing: malleable and degenerate signatures and keys.
#[test]
fn ed25519_strictness() {
    let (seed, public, msg, sig) = RFC8032[1];
    let vk = VerifyingKey::from_bytes(&a32(public)).unwrap();
    let m = h(msg);
    let _ = seed;
    // S + L (the group order): same point, non-canonical scalar — a second valid-looking signature.
    let l: [u8; 32] = a32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut s2 = a64(sig);
    let mut carry = 0u16;
    for i in 0..32 {
        let t = s2[32 + i] as u16 + l[i] as u16 + carry;
        s2[32 + i] = t as u8;
        carry = t >> 8;
    }
    assert!(vk.verify_strict(&m, &Signature::from_bytes(&s2)).is_err(), "S + L refused");
    // A small-order public key (the identity point) can't be anyone's key.
    let identity = a32("0100000000000000000000000000000000000000000000000000000000000000");
    if let Ok(weak) = VerifyingKey::from_bytes(&identity) {
        let mut r = [0u8; 64];
        r[0] = 1; // R = identity, S = 0
        assert!(weak.verify_strict(&m, &Signature::from_bytes(&r)).is_err(), "small-order key refused");
    }
    assert!(vk.verify_strict(&m, &Signature::from_bytes(&[0u8; 64])).is_err(), "all-zero signature refused");
}

#[test]
fn p256_openssl() {
    use p256::ecdsa::{signature::Verifier, Signature as PSig, VerifyingKey as PKey};
    let v: Value = serde_json::from_str(include_str!("kat-vectors.json")).unwrap();
    for (i, x) in v["p256"].as_array().unwrap().iter().enumerate() {
        let vk = PKey::from_sec1_bytes(&h(x["public"].as_str().unwrap())).unwrap();
        let sig = PSig::from_der(&h(x["sig_der"].as_str().unwrap())).unwrap();
        let m = h(x["msg"].as_str().unwrap());
        // Passkeys sign with either s; we normalise to low-s before verifying (webauthn.rs).
        let sig = sig.normalize_s();
        assert!(vk.verify(&m, &sig).is_ok(), "OpenSSL P-256 vector {i}");
        let mut bad = m.clone();
        bad[0] ^= 1;
        assert!(vk.verify(&bad, &sig).is_err(), "P-256 vector {i}: altered message refused");
    }
}
