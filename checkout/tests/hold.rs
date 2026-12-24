//! The hold contract (`contracts/CheckoutHold.sol`) on a local chain, in front of Coinbase's real
//! escrow. The attacker has our service's key throughout: whatever it could do, `THIEF` can try.
//!
//! Needs the local chain tool: `npm ci --prefix contracts`, then
//! `cargo test --release --features chain --test hold`.
mod common;
use checkout::chain::*;
use checkout::escrow::{fee_of, PaymentId, PaymentInfo};
use checkout::Addr;
use common::*;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const DOLLAR: u64 = 1_000_000;
const WEEK: u64 = 7 * DAY;
const SHOP: Addr = Addr::test(0x20);
const SHOP2: Addr = Addr::test(0x21);
const FEES: Addr = Addr::test(0x02);
/// Our own service's key, in the attacker's hands.
const THIEF: Addr = Addr::test(0x66);
const START: u64 = 100_000 * DOLLAR;
const INFO: &str = "(address,address,address,address,uint120,uint48,uint48,uint48,uint16,uint16,address,uint256)";
const AUTH: &str = "(bytes,string,uint256,uint256,bytes32,bytes32)";

fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}
fn p256(n: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap()
}
const BUYER_KEY: u8 = 1;
const GUARDIAN_KEY: u8 = 2;

/// Pads bytes to whole words, after their length.
fn blob(b: &[u8]) -> Vec<u8> {
    let mut out = word(b.len() as u64).to_vec();
    out.extend(b);
    out.resize(out.len().next_multiple_of(32), 0);
    out
}

/// The passkeys of a payment: buyer's, guardian's, and a random number that keeps them private.
#[derive(Clone)]
struct Keys([[u8; 32]; 5]);
impl Keys {
    fn new(buyer: Option<u8>, guardian: Option<u8>, nonce: u64) -> Keys {
        let xy = |k: Option<u8>| {
            k.map_or([[0; 32]; 2], |k| {
                let p = p256(k).verifying_key().to_sec1_point(false);
                [p.as_bytes()[1..33].try_into().unwrap(), p.as_bytes()[33..].try_into().unwrap()]
            })
        };
        let (b, g) = (xy(buyer), xy(guardian));
        Keys([b[0], b[1], g[0], g[1], word(nonce)])
    }
    fn salt(&self) -> [u8; 32] {
        keccak(&self.0.concat())
    }
}

/// What a phone returns when it signs `digest`, in the contract's form.
fn passkey_sign(k: u8, digest: &[u8; 32], flags: u8, kind: &str) -> Vec<u8> {
    use base64::Engine;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use sha2::{Digest, Sha256};
    let mut ad = Sha256::digest(b"pay.example").to_vec();
    ad.push(flags);
    ad.extend([0; 4]);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let cd = format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://pay.example","crossOrigin":false}}"#);
    let h = Sha256::digest([&ad[..], &Sha256::digest(cd.as_bytes())].concat());
    let sig: p256::ecdsa::Signature = p256(k).sign_prehash(&h).unwrap();
    let sig = sig.normalize_s();
    let (ad, cdj) = (blob(&ad), blob(cd.as_bytes()));
    let mut out = Vec::new();
    for w in [word(6 * 32), word(6 * 32 + ad.len() as u64), word(cd.find("\"challenge\"").unwrap() as u64), word(cd.find("\"type\"").unwrap() as u64)] {
        out.extend(w);
    }
    out.extend(sig.to_bytes());
    out.extend(ad);
    out.extend(cdj);
    out
}

struct World {
    rpc: Rpc,
    _node: Anvil,
    escrow: Contracts,
    token: Addr,
    hold: Addr,
    buyer: SigningKey,
    n: std::cell::Cell<u64>,
}

/// The settings from the plan. Order: escrow, collector, token, fee receiver, fee, first-order
/// hold, large hold, large-over, daily limit.
fn settings(c: Contracts, token: Addr) -> Vec<[u8; 32]> {
    vec![word_addr(c.escrow), word_addr(c.collector), word_addr(token), word_addr(FEES), word(40), word(WEEK), word(DAY), word(500 * DOLLAR), word(1_000 * DOLLAR)]
}

fn world_with(hostile: bool) -> World {
    let node = anvil_on("osaka");
    let rpc = Rpc::new(&node.1);
    let w = Wallet::new(key(77), LOCAL);
    rpc.call("anvil_setBalance", json!([w.address.to_string(), "0x56bc75e2d63100000"])).unwrap();
    let (escrow, mut token) = deploy(&rpc, &w);
    if hostile {
        token = w.deploy(&rpc, &bytecode("HostileUsd")).unwrap();
    }
    let hold = w.deploy(&rpc, &[bytecode("CheckoutHold"), settings(escrow, token).concat()].concat()).unwrap();
    // From here on, tests act as any address without needing its key.
    rpc.call("anvil_autoImpersonateAccount", json!([true])).unwrap();
    let w = World { rpc, _node: node, escrow, token, hold, buyer: key(12), n: 0.into() };
    w.mint(w.buyer_addr());
    w
}
fn world() -> World {
    world_with(false)
}

fn name_of(revert: &str) -> String {
    let Some(d) = revert.split("reverted 0x").nth(1) else { return revert.to_string() };
    for n in [
        "BadTerms()", "BadExpiry()", "HoldRunning()", "NotHeld()", "NotBuyer()", "WrongKeys()", "BadPasskey()", "BadSettings()",
        "InvalidSender(address,address)", "PaymentAlreadyCollected(bytes32)", "AfterPreApprovalExpiry(uint48,uint48)",
        "BeforeAuthorizationExpiry(uint48,uint48)", "InsufficientAuthorization(bytes32,uint256,uint256)", "ZeroAuthorization(bytes32)",
        "AfterAuthorizationExpiry(uint48,uint48)", "P256VerificationFailed()", "Reentrancy()",
    ] {
        if d.starts_with(&hex::encode(&keccak(n.as_bytes())[..4])) {
            return n.split('(').next().unwrap().into();
        }
    }
    if d.starts_with("08c379a0") {
        let b = hex::decode(d).unwrap();
        let n = b[67] as usize;
        return String::from_utf8_lossy(&b[68..68 + n]).into();
    }
    format!("reverted {d}")
}

impl World {
    fn mint(&self, to: Addr) {
        self.send(THIEF, self.token, &call_data("mint(address,uint256)", &[word_addr(to), word(START)]), None).unwrap();
    }
    fn buyer_addr(&self) -> Addr {
        address_of(&self.buyer)
    }
    fn now(&self) -> u64 {
        self.rpc.now().unwrap()
    }
    fn bal(&self, a: Addr) -> u64 {
        self.rpc.balance(self.token, a).unwrap()
    }
    /// Sends a real transaction from any address, in a block at time `at` if given. The gas used, or
    /// the reason it failed.
    fn send(&self, from: Addr, to: Addr, data: &[u8], at: Option<u64>) -> Result<u64, String> {
        if let Some(t) = at {
            self.rpc.call("evm_setNextBlockTimestamp", json!([t])).unwrap();
        }
        let tx = json!({"from": from.to_string(), "to": to.to_string(), "data": format!("0x{}", hex::encode(data)), "gas": "0x2dc6c0", "gasPrice": "0x0"});
        self.rpc.call("anvil_setBalance", json!([from.to_string(), "0x56bc75e2d63100000"])).unwrap();
        self.rpc.call("anvil_setNextBlockBaseFeePerGas", json!(["0x0"])).unwrap();
        let hash = self.rpc.call("eth_sendTransaction", json!([tx])).unwrap();
        let r = (0..2_000).find_map(|_| {
            let r = self.rpc.call("eth_getTransactionReceipt", json!([hash])).unwrap();
            if r.is_null() {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            (!r.is_null()).then_some(r)
        });
        let r = r.expect("the transaction is in a block");
        if let Some(t) = at {
            assert_eq!(self.now(), t, "the block is at the asked time");
        }
        if r["status"] == "0x1" {
            let g = r["gasUsed"].as_str().unwrap();
            return Ok(u64::from_str_radix(&g[2..], 16).unwrap());
        }
        // A failed transaction changes nothing, so the same call on the same block fails the same way.
        let why = self.rpc.call("eth_call", json!([tx, r["blockNumber"]]));
        Err(name_of(&why.err().unwrap_or_else(|| "failed only as a transaction".into())))
    }
    fn info(&self, payer: Addr, shop: Addr, amount: u64, keys: &Keys) -> PaymentInfo {
        let now = self.now();
        PaymentInfo {
            operator: self.hold,
            payer,
            receiver: shop,
            token: self.token,
            max_amount: amount,
            pre_approval_expiry: now + HOUR,
            authorization_expiry: now + 8 * DAY,
            refund_expiry: now + 8 * DAY,
            min_fee_bps: 40,
            max_fee_bps: 40,
            fee_receiver: FEES,
            salt: keys.salt(),
        }
    }
    fn next_keys(&self) -> Keys {
        self.n.set(self.n.get() + 1);
        Keys::new(Some(BUYER_KEY), Some(GUARDIAN_KEY), self.n.get())
    }
    fn words(&self, i: &PaymentInfo) -> Vec<u8> {
        self.escrow.reclaim_call(i)[4..].to_vec()
    }
    fn with_bytes(&self, name: &str, i: &PaymentInfo, b: &[u8]) -> Vec<u8> {
        [call_data(&format!("{name}({INFO},bytes)"), &[]), self.words(i), word(13 * 32).to_vec(), blob(b)].concat()
    }
    fn pay_sig(&self, by: &SigningKey, i: &PaymentInfo) -> Vec<u8> {
        sign_digest(by, &self.escrow.buyer_digest(&self.rpc, LOCAL, i).unwrap()).to_vec()
    }
    fn pay_call(&self, by: &SigningKey, i: &PaymentInfo) -> Vec<u8> {
        self.with_bytes("pay", i, &self.pay_sig(by, i))
    }
    fn id(&self, i: &PaymentInfo) -> PaymentId {
        self.escrow.payment_id(LOCAL, i)
    }
    /// The buyer signs, and anyone (here our service) puts the money in.
    fn buy(&self, shop: Addr, amount: u64, at: Option<u64>) -> (PaymentInfo, Keys) {
        let keys = self.next_keys();
        let i = self.info(self.buyer_addr(), shop, amount, &keys);
        let late = at.map_or(0, |t| t - self.now());
        let (auth, pre) = (i.authorization_expiry + late, i.pre_approval_expiry + late);
        let i = PaymentInfo { pre_approval_expiry: pre, authorization_expiry: auth, refund_expiry: auth, ..i };
        self.send(THIEF, self.hold, &self.pay_call(&self.buyer, &i), at).unwrap();
        (i, keys)
    }
    fn release(&self, by: Addr, i: &PaymentInfo, at: Option<u64>) -> Result<u64, String> {
        self.send(by, self.hold, &[call_data(&format!("release({INFO})"), &[]), self.words(i)].concat(), at)
    }
    /// What a wallet or passkey signs to cancel (`"Cancel"`) or pay early (`"ReleaseEarly"`).
    fn digest(&self, what: &str, id: PaymentId) -> [u8; 32] {
        digest_for(self.hold, LOCAL, what, id)
    }
    fn wallet_sig(&self, by: &SigningKey, what: &str, i: &PaymentInfo) -> Vec<u8> {
        sign_digest(by, &self.digest(what, self.id(i))).to_vec()
    }
    fn cancel(&self, by: Addr, i: &PaymentInfo, sig: &[u8], at: Option<u64>) -> Result<u64, String> {
        self.send(by, self.hold, &self.with_bytes("cancel", i, sig), at)
    }
    fn release_early(&self, by: Addr, i: &PaymentInfo, sig: &[u8]) -> Result<u64, String> {
        self.send(by, self.hold, &self.with_bytes("releaseEarly", i, sig), None)
    }
    fn passkey_call(&self, i: &PaymentInfo, keys: &Keys, guardian: bool, auth: &[u8]) -> Vec<u8> {
        [
            call_data(&format!("cancelWithPasskey({INFO},(bytes32,bytes32,bytes32,bytes32,uint256),bool,{AUTH})"), &[]),
            self.words(i),
            keys.0.concat(),
            word(guardian as u64).to_vec(),
            word(19 * 32).to_vec(),
            auth.to_vec(),
        ]
        .concat()
    }
    fn cancel_with(&self, i: &PaymentInfo, keys: &Keys, guardian: bool, auth: &[u8]) -> Result<u64, String> {
        self.send(THIEF, self.hold, &self.passkey_call(i, keys, guardian, auth), None)
    }
    fn release_at(&self, i: &PaymentInfo) -> u64 {
        let out = self.rpc.read(self.hold, &call_data("releaseAt(bytes32)", &[self.id(i)])).unwrap();
        u64::from_be_bytes(out[24..32].try_into().unwrap())
    }
    /// How long the hold on a payment made just now is.
    fn hold_of(&self, i: &PaymentInfo) -> u64 {
        self.release_at(i).saturating_sub(self.now())
    }
    /// Goes through a whole hold with `shop`, so the buyer knows it.
    fn meet(&self, shop: Addr) {
        let (i, _) = self.buy(shop, DOLLAR, None);
        self.release(THIEF, &i, Some(self.release_at(&i))).unwrap();
    }
    fn go(&self, secs: u64) {
        self.rpc.call("evm_increaseTime", json!([secs])).unwrap();
        self.rpc.call("evm_mine", json!([])).unwrap();
    }
}

fn digest_for(hold: Addr, chain: u64, what: &str, id: PaymentId) -> [u8; 32] {
    let typ = keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    let domain = keccak(&[typ, keccak(b"Zeptoverse Checkout"), keccak(b"1"), word(chain), word_addr(hold)].concat());
    let body = keccak(&[keccak(format!("{what}(bytes32 payment)").as_bytes()), id].concat());
    keccak(&[&b"\x19\x01"[..], &domain, &body].concat())
}

const NO: &str = "";
fn err(r: Result<u64, String>) -> String {
    r.err().unwrap_or(NO.into())
}

// ---------- what should work ----------

#[test]
fn a_hold_ends_and_anyone_can_pay_the_shop() {
    let w = world();
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    assert_eq!(w.hold_of(&i), WEEK, "first order from a shop");
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP)), (START - 50 * DOLLAR, 0));
    // The shop itself collects: our service isn't needed.
    w.release(SHOP, &i, Some(w.release_at(&i))).unwrap();
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (49_800_000, 200_000));
    // The buyer knows the shop now: paid at once, in the same transaction.
    let (j, _) = w.buy(SHOP, 10 * DOLLAR, None);
    assert_eq!(w.hold_of(&j), 0);
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (59_760_000, 240_000));
    // A large order from a known shop waits a day; from a new one, the longer hold wins.
    w.go(DAY);
    let (k, _) = w.buy(SHOP, 501 * DOLLAR, None);
    assert_eq!(w.hold_of(&k), DAY);
    w.go(DAY);
    let (k, _) = w.buy(SHOP2, 501 * DOLLAR, None);
    assert_eq!(w.hold_of(&k), WEEK);
    w.go(DAY);
    let (k, _) = w.buy(SHOP, 500 * DOLLAR, None);
    assert_eq!(w.hold_of(&k), 0, "exactly the limit isn't over it");
}

#[test]
fn the_buyer_or_guardian_cancels_and_gets_everything_back() {
    let w = world();
    let b = w.buyer_addr();
    // From the buyer's own wallet, with our service gone.
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    w.cancel(b, &i, &[], None).unwrap();
    assert_eq!(w.bal(b), START);
    // Signed by the wallet, sent by anyone.
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    w.cancel(THIEF, &i, &w.wallet_sig(&w.buyer, "Cancel", &i), None).unwrap();
    assert_eq!(w.bal(b), START);
    // With the buyer's passkey, then the guardian's.
    for (k, guardian) in [(BUYER_KEY, false), (GUARDIAN_KEY, true)] {
        let (i, keys) = w.buy(SHOP, 50 * DOLLAR, None);
        w.cancel_with(&i, &keys, guardian, &passkey_sign(k, &w.digest("Cancel", w.id(&i)), 5, "webauthn.get")).unwrap();
        assert_eq!(w.bal(b), START);
    }
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (0, 0));
}

#[test]
fn the_buyers_wallet_pays_the_shop_early() {
    let w = world();
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    w.release_early(w.buyer_addr(), &i, &[]).unwrap();
    let (j, _) = w.buy(SHOP, 50 * DOLLAR, None);
    w.release_early(THIEF, &j, &w.wallet_sig(&w.buyer, "ReleaseEarly", &j)).unwrap();
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (99_600_000, 400_000));
}

#[test]
fn if_everyone_disappears_the_buyer_takes_the_money_back() {
    let w = world();
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let (b, call) = (w.buyer_addr(), w.escrow.reclaim_call(&i));
    assert_eq!(err(w.send(b, w.escrow.escrow, &call, None)), "BeforeAuthorizationExpiry");
    w.send(b, w.escrow.escrow, &call, Some(i.authorization_expiry)).unwrap();
    assert_eq!(w.bal(b), START);
}

/// Smart wallets have no key of their own: the contract asks the wallet.
#[test]
fn a_smart_wallet_can_cancel_and_pay_early() {
    let w = world_with(true);
    let d = Wallet::new(key(77), LOCAL);
    let me = d.deploy(&w.rpc, &[&bytecode("SmartWallet")[..], &word_addr(w.buyer_addr())].concat()).unwrap();
    w.mint(me);
    let buy = || {
        let i = w.info(me, SHOP, 50 * DOLLAR, &w.next_keys());
        w.send(THIEF, w.hold, &w.with_bytes("pay", &i, &[]), None).unwrap();
        i
    };
    let i = buy();
    assert_eq!(err(w.cancel(THIEF, &i, &w.wallet_sig(&key(66), "Cancel", &i), None)), "NotBuyer");
    w.cancel(THIEF, &i, &w.wallet_sig(&w.buyer, "Cancel", &i), None).unwrap();
    assert_eq!(w.bal(me), START);
    let i = buy();
    assert_eq!(err(w.release_early(THIEF, &i, &w.wallet_sig(&key(66), "ReleaseEarly", &i))), "NotBuyer");
    w.release_early(THIEF, &i, &w.wallet_sig(&w.buyer, "ReleaseEarly", &i)).unwrap();
    assert_eq!(w.bal(SHOP), 49_800_000);
}

// ---------- the attacks in the plan, with our service's key stolen ----------

#[test]
fn attack_01_paying_the_shop_a_second_early() {
    let w = world();
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let end = w.release_at(&i);
    assert_eq!(err(w.release(THIEF, &i, None)), "HoldRunning");
    assert_eq!(err(w.release(THIEF, &i, Some(end - 1))), "HoldRunning");
    assert_eq!(w.bal(SHOP), 0);
    w.release(THIEF, &i, Some(end)).unwrap();
    // The buyer can cancel up to that same second, and not from then on: never both, never neither.
    let (i, _) = w.buy(SHOP2, 50 * DOLLAR, None);
    let (j, _) = w.buy(SHOP2, 50 * DOLLAR, None);
    w.cancel(w.buyer_addr(), &i, &[], Some(w.release_at(&i) - 1)).unwrap();
    assert_eq!(err(w.cancel(w.buyer_addr(), &j, &[], Some(w.release_at(&j)))), "NotHeld");
}

#[test]
fn attack_02_paying_twice_or_after_a_cancel() {
    let w = world();
    let (b, t) = (w.buyer_addr(), w.now());
    let (paid, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let (early, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let (back, keys) = w.buy(SHOP, 50 * DOLLAR, None);
    w.buy(SHOP2, 50 * DOLLAR, None); // someone else's money sits in the same pot
    w.release_early(b, &early, &[]).unwrap();
    w.cancel(b, &back, &[], None).unwrap();
    let sig = passkey_sign(BUYER_KEY, &w.digest("Cancel", w.id(&back)), 5, "webauthn.get");
    let (shop, buyer) = (w.bal(SHOP), w.bal(b));
    let again = |i: &PaymentInfo| {
        assert_eq!(err(w.cancel(b, i, &[], None)), "NotHeld");
        assert_eq!(err(w.release_early(b, i, &[])), "NotHeld");
        assert_eq!(err(w.release(THIEF, i, None)), "NotHeld");
        assert_eq!(err(w.send(THIEF, w.hold, &w.pay_call(&w.buyer, i), None)), "PaymentAlreadyCollected");
    };
    again(&early);
    again(&back);
    assert_eq!(err(w.cancel_with(&back, &keys, false, &sig)), "NotHeld");
    assert_eq!((w.bal(SHOP), w.bal(b)), (shop, buyer));
    w.release(THIEF, &paid, Some(t + WEEK + HOUR)).unwrap();
    let shop = w.bal(SHOP);
    for i in [&paid, &early, &back] {
        assert_eq!(err(w.release(THIEF, i, None)), "NotHeld");
        assert_eq!(err(w.cancel(b, i, &[], None)), "NotHeld");
    }
    assert_eq!(w.bal(SHOP), shop);
}

#[test]
fn attack_03_refunding_or_paying_early_without_the_buyer() {
    let w = world();
    let (i, keys) = w.buy(SHOP, 50 * DOLLAR, None);
    let d = w.digest("Cancel", w.id(&i));
    let forged = w.wallet_sig(&key(66), "Cancel", &i);
    for sig in [&[][..], &forged, &[0; 64], &[0; 65]] {
        for who in [THIEF, SHOP, w.hold] {
            assert_eq!(err(w.cancel(who, &i, sig, None)), "NotBuyer");
            assert_eq!(err(w.release_early(who, &i, sig)), "NotBuyer");
        }
    }
    // Someone else's passkey; the guardian's as the buyer's; the buyer's as the guardian's.
    let bad = |r: Result<u64, String>| assert!(["BadPasskey", "P256VerificationFailed"].contains(&&err(r.clone())[..]), "{r:?}");
    bad(w.cancel_with(&i, &keys, false, &passkey_sign(9, &d, 5, "webauthn.get")));
    bad(w.cancel_with(&i, &keys, false, &passkey_sign(GUARDIAN_KEY, &d, 5, "webauthn.get")));
    bad(w.cancel_with(&i, &keys, true, &passkey_sign(BUYER_KEY, &d, 5, "webauthn.get")));
    // The right passkey, but no Face ID or PIN; nobody there; or a sign-up instead of a sign-in.
    bad(w.cancel_with(&i, &keys, false, &passkey_sign(BUYER_KEY, &d, 1, "webauthn.get")));
    bad(w.cancel_with(&i, &keys, false, &passkey_sign(BUYER_KEY, &d, 4, "webauthn.get")));
    bad(w.cancel_with(&i, &keys, false, &passkey_sign(BUYER_KEY, &d, 5, "webauthn.create")));
    // The thief's own passkeys instead of the ones in the terms.
    let theirs = Keys::new(Some(9), Some(9), 1);
    assert_eq!(err(w.cancel_with(&i, &theirs, false, &passkey_sign(9, &d, 5, "webauthn.get"))), "WrongKeys");
    // No passkey and no guardian were given: nobody can act as one.
    let none = Keys::new(None, None, 7);
    let j = w.info(w.buyer_addr(), SHOP, DOLLAR, &none);
    w.send(THIEF, w.hold, &w.pay_call(&w.buyer, &j), None).unwrap();
    for guardian in [false, true] {
        let sig = passkey_sign(9, &w.digest("Cancel", w.id(&j)), 5, "webauthn.get");
        assert_eq!(err(w.cancel_with(&j, &none, guardian, &sig)), "BadPasskey");
        assert_eq!(err(w.cancel_with(&j, &none, guardian, &[word(192), word(224), word(0), word(0), word(0), word(0), word(0), word(0)].concat())), "BadPasskey");
    }
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP)), (START - 51 * DOLLAR, 0));
}

#[test]
fn attack_04_going_straight_to_coinbases_contract() {
    let w = world();
    let (i, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let a = 50 * DOLLAR;
    let e = w.escrow.escrow;
    let words = w.words(&i);
    let call = |f: &str, rest: &[[u8; 32]]| [call_data(&f.replace("INFO", INFO), &[]), words.clone(), rest.concat()].concat();
    for (what, data) in [
        ("capture", call("capture(INFO,uint256,uint256,address)", &[word(a), word(fee_of(a, 40)), word_addr(FEES)])),
        ("void", call("void(INFO)", &[])),
        ("reclaim", call("reclaim(INFO)", &[])),
        ("authorize", call("authorize(INFO,uint256,address,bytes)", &[word(a), word_addr(w.escrow.collector), word(15 * 32), word(0)])),
        ("charge", call("charge(INFO,uint256,address,bytes,uint256,address)", &[word(a), word_addr(w.escrow.collector), word(17 * 32), word(0), word_addr(FEES), word(0)])),
        ("refund", call("refund(INFO,uint256,address,bytes)", &[word(a), word_addr(w.escrow.collector), word(15 * 32), word(0)])),
    ] {
        assert_eq!(err(w.send(THIEF, e, &data, None)), "InvalidSender", "{what}");
        // Our contract doesn't pass any of these on either.
        assert_ne!(err(w.send(THIEF, w.hold, &data, None)), NO, "{what} through our contract");
    }
    // The thief names itself the operator: the buyer never signed that.
    let own = PaymentInfo { operator: THIEF, ..w.info(w.buyer_addr(), SHOP, a, &w.next_keys()) };
    let honest = PaymentInfo { operator: w.hold, ..own.clone() };
    let sig = w.pay_sig(&w.buyer, &honest);
    let mut d = [call_data(&format!("authorize({INFO},uint256,address,bytes)"), &[]), w.words(&own)].concat();
    d.extend([&word(a)[..], &word_addr(w.escrow.collector), &word(15 * 32), &blob(&sig)].concat());
    assert_eq!(err(w.send(THIEF, e, &d, None)), "invalid signature");
    assert_eq!((w.bal(SHOP), w.bal(FEES), w.bal(w.buyer_addr())), (0, 0, START - a));
}

#[test]
fn attack_05_changing_the_terms_after_the_buyer_signed() {
    let w = world();
    let keys = w.next_keys();
    let good = w.info(w.buyer_addr(), SHOP, 50 * DOLLAR, &keys);
    let sig = w.pay_sig(&w.buyer, &good);
    let pay = |i: &PaymentInfo| err(w.send(THIEF, w.hold, &w.with_bytes("pay", i, &sig), None));
    let theirs = Keys::new(Some(9), Some(9), 1);
    for bad in [
        PaymentInfo { receiver: THIEF, ..good.clone() },
        PaymentInfo { salt: theirs.salt(), ..good.clone() },
        PaymentInfo { max_amount: 60 * DOLLAR, ..good.clone() },
        PaymentInfo { max_amount: 40 * DOLLAR, ..good.clone() },
        PaymentInfo { authorization_expiry: good.authorization_expiry + 1, refund_expiry: good.refund_expiry + 1, ..good.clone() },
        PaymentInfo { pre_approval_expiry: good.pre_approval_expiry + 1, ..good.clone() },
    ] {
        assert_eq!(pay(&bad), "invalid signature", "{bad:?}");
    }
    // Terms this contract never accepts, whoever signs them.
    let other = Addr::test(0x99);
    for bad in [
        PaymentInfo { min_fee_bps: 0, ..good.clone() },
        PaymentInfo { max_fee_bps: 10_000, ..good.clone() },
        PaymentInfo { min_fee_bps: 41, max_fee_bps: 41, ..good.clone() },
        PaymentInfo { fee_receiver: THIEF, ..good.clone() },
        PaymentInfo { token: other, ..good.clone() },
        PaymentInfo { operator: THIEF, ..good.clone() },
    ] {
        let d = w.with_bytes("pay", &bad, &if bad.token == other { vec![0; 65] } else { w.pay_sig(&w.buyer, &bad) });
        assert_eq!(err(w.send(THIEF, w.hold, &d, None)), "BadTerms", "{bad:?}");
    }
    assert_eq!(w.bal(w.buyer_addr()), START);
    assert_eq!(pay(&good), NO);
    // Once paid, the same payment described differently is no payment at all.
    let end = w.release_at(&good);
    for bad in [PaymentInfo { receiver: THIEF, ..good.clone() }, PaymentInfo { payer: THIEF, ..good.clone() }, PaymentInfo { max_amount: 1, ..good.clone() }] {
        assert_eq!(err(w.cancel(THIEF, &bad, &[], None)), "NotHeld");
        assert_eq!(err(w.release_early(THIEF, &bad, &[])), "NotHeld");
    }
    let bad = PaymentInfo { receiver: THIEF, ..good.clone() };
    assert_eq!(err(w.release(THIEF, &bad, Some(end))), "NotHeld");
}

#[test]
fn attack_06_reusing_a_signature() {
    let w = world();
    let (i, ki) = w.buy(SHOP, 50 * DOLLAR, None);
    let (j, kj) = w.buy(SHOP, 50 * DOLLAR, None);
    // Another payment; a cancel used as an early release and the other way round.
    assert_eq!(err(w.cancel(THIEF, &j, &w.wallet_sig(&w.buyer, "Cancel", &i), None)), "NotBuyer");
    assert_eq!(err(w.release_early(THIEF, &j, &w.wallet_sig(&w.buyer, "ReleaseEarly", &i))), "NotBuyer");
    assert_eq!(err(w.release_early(THIEF, &i, &w.wallet_sig(&w.buyer, "Cancel", &i))), "NotBuyer");
    assert_eq!(err(w.cancel(THIEF, &i, &w.wallet_sig(&w.buyer, "ReleaseEarly", &i), None)), "NotBuyer");
    // The signature that paid.
    assert_eq!(err(w.release_early(THIEF, &i, &w.pay_sig(&w.buyer, &i))), "NotBuyer");
    // Another copy of this contract, or another network.
    for (hold, chain) in [(Addr::test(0x88), LOCAL), (w.hold, 8453)] {
        for what in ["Cancel", "ReleaseEarly"] {
            let sig = sign_digest(&w.buyer, &digest_for(hold, chain, what, w.id(&i)));
            assert_eq!(err(w.cancel(THIEF, &i, &sig, None)), "NotBuyer");
            assert_eq!(err(w.release_early(THIEF, &i, &sig)), "NotBuyer");
        }
    }
    // The same for passkeys.
    let pass = |d: [u8; 32]| passkey_sign(BUYER_KEY, &d, 5, "webauthn.get");
    assert_eq!(err(w.cancel_with(&j, &kj, false, &pass(w.digest("Cancel", w.id(&i))))), "BadPasskey");
    assert_eq!(err(w.cancel_with(&i, &ki, false, &pass(w.digest("ReleaseEarly", w.id(&i))))), "BadPasskey");
    assert_eq!(err(w.cancel_with(&i, &ki, false, &pass(digest_for(Addr::test(0x88), LOCAL, "Cancel", w.id(&i))))), "BadPasskey");
    assert_eq!(err(w.cancel_with(&i, &kj, false, &pass(w.digest("Cancel", w.id(&i))))), "WrongKeys");
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP)), (START - 100 * DOLLAR, 0));
}

#[test]
fn attack_07_making_a_shop_look_familiar() {
    let w = world();
    let still_new = |why: &str| {
        let (i, _) = w.buy(SHOP, DOLLAR, None);
        assert_eq!(w.hold_of(&i), WEEK, "{why}");
        i
    };
    let i = still_new("never bought here");
    still_new("a hold that is still running");
    w.release_early(w.buyer_addr(), &i, &[]).unwrap();
    let i = still_new("paid early");
    w.cancel(w.buyer_addr(), &i, &[], None).unwrap();
    let last = still_new("cancelled");
    // Another buyer's experience with the shop doesn't count, nor this buyer's with another shop.
    let other = World { buyer: key(13), ..world() };
    other.mint(other.buyer_addr());
    other.meet(SHOP);
    let same = World { buyer: key(12), ..other };
    let (i, _) = same.buy(SHOP, DOLLAR, None);
    assert_eq!(same.hold_of(&i), WEEK, "another buyer knows it");
    w.meet(SHOP2);
    still_new("another shop is known");
    w.release(THIEF, &last, None).unwrap();
    let (i, _) = w.buy(SHOP, DOLLAR, None);
    assert_eq!(w.hold_of(&i), 0, "a whole hold went by");
}

#[test]
fn attack_08_splitting_an_order_or_timing_it_around_midnight() {
    let w = world();
    w.meet(SHOP);
    w.meet(SHOP2);
    // Ten seconds before midnight (UTC), in two shops, small enough each.
    let night = (w.now() / DAY + 2) * DAY - 10;
    let shop0 = w.bal(SHOP) + w.bal(SHOP2);
    for (n, shop) in [SHOP, SHOP2].into_iter().enumerate() {
        let (i, _) = w.buy(shop, 500 * DOLLAR, Some(night + n as u64));
        assert_eq!(w.hold_of(&i), 0);
    }
    // $1,000 is gone. Midnight changes nothing.
    for t in [2, 5, 10, 11, 60] {
        let (i, _) = w.buy(SHOP, 10 * DOLLAR, Some(night + t));
        assert_eq!(w.hold_of(&i), DAY, "{t}s later");
    }
    assert_eq!(w.bal(SHOP) + w.bal(SHOP2) - shop0, 996 * DOLLAR);
    // The room comes back evenly: half of it after half a day.
    let t = w.now() + 12 * HOUR;
    let (i, _) = w.buy(SHOP, 500 * DOLLAR, Some(t));
    assert_eq!(w.hold_of(&i), 0);
    let (i, _) = w.buy(SHOP, DOLLAR, None);
    assert_eq!(w.hold_of(&i), DAY);
    // An order over the limit uses all of it up, but no more than all.
    let (i, _) = w.buy(SHOP, 50_000 * DOLLAR, None);
    assert_eq!(w.hold_of(&i), DAY);
    let (i, _) = w.buy(SHOP, 500 * DOLLAR, Some(w.now() + 12 * HOUR));
    assert_eq!(w.hold_of(&i), 0);
    // A cancelled order doesn't give its room back.
    w.go(DAY);
    let (i, _) = w.buy(SHOP, 501 * DOLLAR, None);
    w.cancel(w.buyer_addr(), &i, &[], None).unwrap();
    let (i, _) = w.buy(SHOP, 500 * DOLLAR, None);
    assert_eq!(w.hold_of(&i), DAY);
}

#[test]
fn one_buyers_spending_never_slows_down_another() {
    let mut w = world();
    w.meet(SHOP);
    let first = std::mem::replace(&mut w.buyer, key(13));
    w.mint(w.buyer_addr());
    w.meet(SHOP);
    for hold in [0, 0, DAY] {
        assert_eq!(w.hold_of(&w.buy(SHOP, 500 * DOLLAR, None).0), hold);
    }
    w.buyer = first;
    assert_eq!(w.hold_of(&w.buy(SHOP, 500 * DOLLAR, None).0), 0, "someone else's limit is full, not this buyer's");
}

#[test]
fn attack_09_a_passkey_never_pays_the_shop() {
    let w = world();
    let (i, keys) = w.buy(SHOP, 50 * DOLLAR, None);
    let sign = |k, what| passkey_sign(k, &w.digest(what, w.id(&i)), 5, "webauthn.get");
    for k in [BUYER_KEY, GUARDIAN_KEY] {
        for what in ["ReleaseEarly", "Cancel"] {
            assert_eq!(err(w.release_early(THIEF, &i, &sign(k, what))), "NotBuyer");
        }
        assert_eq!(err(w.cancel_with(&i, &keys, k == GUARDIAN_KEY, &sign(k, "ReleaseEarly"))), "BadPasskey");
    }
    w.cancel_with(&i, &keys, true, &sign(GUARDIAN_KEY, "Cancel")).unwrap();
    assert_eq!((w.bal(SHOP), w.bal(w.buyer_addr())), (0, START), "all a passkey did was refund");
}

/// Money moving can run someone else's code: through a dollar that calls out, or through the part
/// of Coinbase's collector that sets up new smart wallets. Nothing gets back in.
#[test]
fn attack_10_calling_back_in_while_money_moves() {
    let w = world_with(true);
    let count = |at: Addr, f: &str| w.rpc.read(at, &call_data(f, &[])).unwrap()[31];
    let evil = |data: Vec<u8>| {
        let d = [call_data("arm(address,bytes)", &[word_addr(w.hold), word(64)]), blob(&data)].concat();
        w.send(THIEF, w.token, &d, None).unwrap();
    };
    let release = |i: &PaymentInfo| [call_data(&format!("release({INFO})"), &[]), w.words(i)].concat();
    let (first, _) = w.buy(SHOP, 50 * DOLLAR, None);
    let end = w.release_at(&first);
    w.go(end - w.now());
    let (held, _) = w.buy(SHOP2, 50 * DOLLAR, None);
    let mid = |act: &dyn Fn()| {
        act();
        assert!(count(w.token, "tried()") > 0 && count(w.token, "worked()") == 0);
    };
    // Paying in calls back to pay `first` out; paying `first` out calls back to do it again.
    evil(release(&first));
    mid(&|| { w.buy(SHOP2, DOLLAR, None); });
    evil(release(&first));
    mid(&|| { w.release(THIEF, &first, None).unwrap(); });
    // A cancel calls back with a signed early release of the same payment, and with a second cancel.
    evil(w.with_bytes("releaseEarly", &held, &w.wallet_sig(&w.buyer, "ReleaseEarly", &held)));
    let before = w.bal(w.buyer_addr());
    mid(&|| { w.cancel(w.buyer_addr(), &held, &[], None).unwrap(); });
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP2), w.bal(SHOP)), (before + 50 * DOLLAR, 0, 49_800_000));

    // The other way in, with an honest dollar: the submitter adds a call to the buyer's signature.
    let w = world();
    let multicall = Addr([0xca; 20]);
    let d = Wallet::new(key(77), LOCAL).deploy(&w.rpc, &bytecode("Multicall")).unwrap();
    let code = w.rpc.call("eth_getCode", json!([d.to_string(), "latest"])).unwrap();
    w.rpc.call("anvil_setCode", json!([multicall.to_string(), code])).unwrap();
    let (first, _) = w.buy(SHOP, 50 * DOLLAR, None);
    w.go(WEEK);
    let i = w.info(w.buyer_addr(), SHOP, 50 * DOLLAR, &w.next_keys());
    let inner = [call_data(&format!("release({INFO})"), &[]), w.words(&first)].concat();
    let (inner, sig) = (blob(&inner), blob(&w.pay_sig(&w.buyer, &i)));
    let mut wrapped = [&word_addr(w.hold)[..], &word(96), &word(96 + inner.len() as u64), &inner, &sig].concat();
    wrapped.extend([0x64, 0x92].repeat(16));
    w.send(THIEF, w.hold, &w.with_bytes("pay", &i, &wrapped), None).unwrap();
    let count = |f: &str| w.rpc.read(multicall, &call_data(f, &[])).unwrap()[31];
    assert_eq!((count("tried()"), count("worked()")), (1, 0));
    // Had the call gone through first, the shop would already have been familiar.
    assert_eq!(w.hold_of(&i), WEEK);
    assert_eq!(w.bal(SHOP), 0);
}

#[test]
fn attack_11_paying_in_too_late_or_locking_the_money_for_years() {
    let w = world();
    let pay = |i: &PaymentInfo, at: u64| err(w.send(THIEF, w.hold, &w.pay_call(&w.buyer, i), Some(at)));
    let base = || w.info(w.buyer_addr(), SHOP, 50 * DOLLAR, &w.next_keys());
    let ends = |i: PaymentInfo, t: u64| PaymentInfo { authorization_expiry: t, refund_expiry: t, ..i };
    // At least 12 hours must be left to pay the shop once the hold ends.
    let t = w.now() + 60;
    assert_eq!(pay(&ends(base(), t + WEEK + 12 * HOUR - 1), t), "BadExpiry");
    assert_eq!(pay(&ends(base(), t + WEEK + 12 * HOUR), t + 1), "BadExpiry");
    assert_eq!(pay(&ends(base(), t + 2 + WEEK + 12 * HOUR), t + 2), NO);
    // And the buyer can take the money back within 30 days, whatever happens.
    let t = w.now() + 60;
    assert_eq!(pay(&ends(base(), t + 30 * DAY + 1), t), "BadExpiry");
    assert_eq!(pay(&ends(base(), t + 1 + 30 * DAY), t + 1), NO);
    // After the quote ran out, the signature is worth nothing.
    let i = base();
    assert_eq!(pay(&i, i.pre_approval_expiry), "AfterPreApprovalExpiry");
}

// ---------- the whole contract ----------

/// No owner, no pause, no upgrade, no way to pass calls on: the functions are these and no others.
#[test]
fn there_is_nothing_to_steal() {
    let built: Value = serde_json::from_str(include_str!("../contracts/contracts.json")).unwrap();
    let c = &built["contracts"]["CheckoutHold"];
    let have: BTreeSet<&str> = c["selectors"].as_object().unwrap().keys().map(|k| k.split('(').next().unwrap()).collect();
    let want = [
        "pay", "release", "releaseEarly", "cancel", "cancelWithPasskey", // act
        "releaseAt", "familiar", "spending", "digestToCancel", "digestToReleaseEarly", // read
        "ESCROW", "COLLECTOR", "TOKEN", "FEE_RECEIVER", "FEE_BPS", "FIRST_ORDER_HOLD", "LARGE_HOLD", "LARGE_OVER", "DAILY_LIMIT",
        "TO_PAY", "LONGEST", "eip712Domain",
    ];
    assert_eq!(have, want.into_iter().collect());
    let w = world();
    let (i, _) = w.buy(SHOP, DOLLAR, None);
    for (f, what) in [("digestToCancel(bytes32)", "Cancel"), ("digestToReleaseEarly(bytes32)", "ReleaseEarly")] {
        assert_eq!(w.rpc.read(w.hold, &call_data(f, &[w.id(&i)])).unwrap(), w.digest(what, w.id(&i)));
    }
    // It takes no plain payments, and never holds a cent itself.
    assert!(w.send(THIEF, w.hold, &[], None).is_err());
    assert_eq!(w.bal(w.hold), 0);
}

#[test]
fn settings_that_make_no_sense_are_refused() {
    let w = world();
    let d = Wallet::new(key(77), LOCAL);
    let good = settings(w.escrow, w.token);
    let make = |at: usize, v: [u8; 32]| {
        let mut s = good.clone();
        s[at] = v;
        d.deploy(&w.rpc, &[bytecode("CheckoutHold"), s.concat()].concat()).is_ok()
    };
    assert!(make(4, word(40)));
    for (at, v, why) in [
        (0, word(5), "no escrow there"),
        (1, word(5), "no collector there"),
        (2, word(5), "no token there"),
        (3, word(0), "fees to nobody"),
        (4, word(101), "a fee over 1%"),
        (5, word(DAY - 1), "a first hold shorter than the large one"),
        (5, word(29 * DAY + 12 * HOUR + 1), "a hold that can't end in 30 days"),
        (6, word(0), "no hold for large orders"),
        (8, word(0), "no daily limit"),
    ] {
        assert!(!make(at, v), "{why}");
    }
}

/// Random steps by honest people and the thief, compared with the rules written out plainly.
#[test]
fn random_steps_match_the_rules() {
    let w = world();
    let buyers = [key(12), key(13)];
    let shops = [SHOP, SHOP2, Addr::test(0x22)];
    w.mint(address_of(&buyers[1]));
    struct Pay {
        info: PaymentInfo,
        keys: Keys,
        buyer: usize,
        until: u64,
        held: bool,
    }
    let mut r = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = move |n: u64| {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r % n
    };
    let (mut pays, mut known) = (Vec::<Pay>::new(), BTreeSet::new());
    let mut spent: BTreeMap<usize, (u64, u64)> = BTreeMap::new();
    let mut money: BTreeMap<Addr, u64> = buyers.iter().map(|b| (address_of(b), START)).collect();
    let steps: u64 = std::env::var("HOLD_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(1_500);
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    for _ in 0..steps {
        let t = w.now() + match below(8) { 0 => 1 + below(3 * DAY), 1..=3 => 1 + below(6 * HOUR), _ => 1 + below(120) };
        let kind = if pays.is_empty() { 0 } else { below(10) };
        let paid = |money: &mut BTreeMap<Addr, u64>, p: &PaymentInfo| {
            let fee = p.max_amount * 40 / 10_000;
            *money.entry(p.receiver).or_default() += p.max_amount - fee;
            *money.entry(FEES).or_default() += fee;
        };
        let (what, got, want) = if kind < 4 {
            let (b, shop) = (below(2) as usize, shops[below(3) as usize]);
            let amount = match below(4) { 0 => 1 + below(700 * DOLLAR), _ => 1 + below(120 * DOLLAR) };
            let keys = w.next_keys();
            let me = address_of(&buyers[b]);
            let info = PaymentInfo { pre_approval_expiry: t + 60, authorization_expiry: t + 8 * DAY, refund_expiry: t + 8 * DAY, ..w.info(me, shop, amount, &keys) };
            if money[&me] < amount {
                continue;
            }
            let got = w.send(THIEF, w.hold, &w.pay_call(&buyers[b], &info), Some(t));
            let (level, since) = spent.get(&b).copied().unwrap_or((0, 0));
            let level = level.saturating_sub((1_000 * DOLLAR as u128 * (t - since) as u128 / DAY as u128).min(u64::MAX as u128) as u64) + amount;
            let mut hold = if known.contains(&(b, shop)) { 0 } else { WEEK };
            if amount > 500 * DOLLAR || level > 1_000 * DOLLAR {
                hold = hold.max(DAY);
            }
            spent.insert(b, (level.min(1_000 * DOLLAR), t));
            *money.get_mut(&me).unwrap() -= amount;
            if hold == 0 {
                paid(&mut money, &info);
            } else {
                assert_eq!(w.release_at(&info), t + hold);
            }
            pays.push(Pay { info, keys, buyer: b, until: t + hold, held: hold > 0 });
            (if hold == 0 { "instant" } else { "held" }, got, "")
        } else {
            let n = pays.len() as u64;
            let p = &mut pays[(n - 1 - below(n.min(12))) as usize];
            let expired = t >= p.info.authorization_expiry;
            let (own, thief) = (&buyers[p.buyer], key(66));
            let honest = below(2) == 0;
            let signer = if honest { own } else { &thief };
            let mut refund = false;
            let (what, got, want) = match kind {
                4..=6 => {
                    let want = if !p.held { "NotHeld" } else if t < p.until { "HoldRunning" } else if expired { "AfterAuthorizationExpiry" } else { "" };
                    let got = w.release(THIEF, &p.info, Some(t));
                    if want.is_empty() {
                        known.insert((p.buyer, p.info.receiver));
                        paid(&mut money, &p.info);
                    }
                    ("release", got, want)
                }
                7 => {
                    let want = if !p.held || t >= p.until { "NotHeld" } else if !honest { "NotBuyer" } else { "" };
                    let d = w.with_bytes("releaseEarly", &p.info, &w.wallet_sig(signer, "ReleaseEarly", &p.info));
                    let got = w.send(THIEF, w.hold, &d, Some(t));
                    if want.is_empty() {
                        paid(&mut money, &p.info);
                    }
                    ("early", got, want)
                }
                8 => {
                    let want = if !p.held || t >= p.until { "NotHeld" } else if !honest { "NotBuyer" } else { "" };
                    refund = want.is_empty();
                    ("cancel", w.cancel(THIEF, &p.info, &w.wallet_sig(signer, "Cancel", &p.info), Some(t)), want)
                }
                _ => {
                    let want = if !p.held || t >= p.until { "NotHeld" } else if !honest { "BadPasskey" } else { "" };
                    refund = want.is_empty();
                    let guardian = below(2) == 0;
                    let k = if !honest { 9 } else if guardian { GUARDIAN_KEY } else { BUYER_KEY };
                    let sig = passkey_sign(k, &w.digest("Cancel", w.id(&p.info)), 5, "webauthn.get");
                    ("passkey", w.send(THIEF, w.hold, &w.passkey_call(&p.info, &p.keys, guardian, &sig), Some(t)), want)
                }
            };
            if want.is_empty() {
                p.held = false;
            }
            if refund {
                *money.get_mut(&p.info.payer).unwrap() += p.info.max_amount;
            }
            (what, got, want)
        };
        let got = err(got);
        let same = got == want || (want == "BadPasskey" && got == "P256VerificationFailed");
        assert!(same, "{what} at {t}: got {got:?}, the rules say {want:?}");
        *seen.entry(format!("{what} {}", if want.is_empty() { "ok" } else { want })).or_default() += 1;
        for (a, m) in &money {
            assert_eq!(w.bal(*a), *m, "{a} after {what}");
        }
    }
    println!("{steps} random steps: {seen:?}");
    for k in ["instant ok", "held ok", "release ok", "release HoldRunning", "early ok", "early NotBuyer", "cancel ok", "cancel NotBuyer", "passkey ok", "passkey BadPasskey"] {
        assert!(seen.get(k).is_some_and(|&n| n > 5), "too few of {k}: {seen:?}");
    }
}

/// Prints what each step costs, against the same step done straight on Coinbase's contract.
#[test]
fn what_it_costs() {
    let w = world();
    let (b, op) = (w.buyer_addr(), THIEF);
    let direct = |n: u64| {
        let i = PaymentInfo { operator: op, ..w.info(b, SHOP2, 50 * DOLLAR, &Keys::new(None, None, 1_000 + n)) };
        let sig = w.pay_sig(&w.buyer, &i);
        let mut d = [call_data(&format!("authorize({INFO},uint256,address,bytes)"), &[]), w.words(&i)].concat();
        d.extend([&word(i.max_amount)[..], &word_addr(w.escrow.collector), &word(15 * 32), &blob(&sig)].concat());
        (w.send(op, w.escrow.escrow, &d, None).unwrap(), i)
    };
    direct(0); // the first payment sets up the pot
    let (pay0, i) = direct(1);
    let void0 = w.send(op, w.escrow.escrow, &[call_data(&format!("void({INFO})"), &[]), w.words(&i)].concat(), None).unwrap();
    let (_, i) = direct(2);
    let cap = [call_data(&format!("capture({INFO},uint256,uint256,address)"), &[]), w.words(&i), word(i.max_amount).to_vec(), word(200_000).to_vec(), word_addr(FEES).to_vec()].concat();
    let capture0 = w.send(op, w.escrow.escrow, &cap, None).unwrap();
    w.buy(SHOP, DOLLAR, None);
    let gas = |i: &PaymentInfo| w.send(op, w.hold, &w.pay_call(&w.buyer, i), None).unwrap();
    let new = || w.info(b, SHOP, 50 * DOLLAR, &w.next_keys());
    let i = new();
    let pay = gas(&i);
    let cancel = w.cancel(b, &i, &[], None).unwrap();
    let keys = w.next_keys();
    let i = w.info(b, SHOP, 50 * DOLLAR, &keys);
    gas(&i);
    let passkey = w.cancel_with(&i, &keys, false, &passkey_sign(BUYER_KEY, &w.digest("Cancel", w.id(&i)), 5, "webauthn.get")).unwrap();
    let i = new();
    gas(&i);
    let release = w.release(op, &i, Some(w.release_at(&i))).unwrap();
    let instant = gas(&new());
    println!("gas: pay {pay} (Coinbase alone {pay0}), release {release} ({capture0}), cancel {cancel} / by passkey {passkey} ({void0}), instant {instant}");
    assert!(pay < pay0 + 100_000 && release < capture0 + 100_000 && passkey < void0 + 100_000);
}
