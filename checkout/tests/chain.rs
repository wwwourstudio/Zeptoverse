//! The release service against Coinbase's real escrow contract, on a local Ethereum chain.
//!
//! Needs the local chain tool: `npm ci --prefix contracts`, then
//! `cargo test --release --features chain --test chain`. The contract is compiled from Coinbase's
//! source (`contracts/build.mjs`); the dollar is our own test token.
use checkout::chain::*;
use checkout::escrow::{fee_of, Escrow, EscrowError, ModelEscrow, PaymentId, PaymentInfo};
use checkout::*;
use k256::ecdsa::SigningKey;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const DAY: u64 = 86_400;
const DOLLAR: u64 = 1_000_000;
const SHOP: Addr = Addr::test(0x20);
const FEES: Addr = Addr::test(0x02);

struct Anvil(Child, String);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn anvil() -> Anvil {
    let bin = std::env::var("ANVIL").unwrap_or_else(|_| {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let os = if cfg!(target_os = "macos") { "darwin" } else { "linux" };
        format!("{}/contracts/node_modules/@foundry-rs/anvil-{os}-{arch}/bin/anvil", env!("CARGO_MANIFEST_DIR"))
    });
    let mut child = Command::new(&bin)
        .args(["--port", "0", "--accounts", "1", "--hardfork", "cancun"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{bin}: {e}. Run `npm ci --prefix contracts` first."));
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let at = lines.by_ref().map_while(Result::ok).find_map(|l| l.strip_prefix("Listening on ").map(str::to_string)).expect("anvil started");
    // Keep reading, so anvil never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    Anvil(child, format!("http://{at}"))
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

struct World {
    esc: ChainEscrow,
    svc: Service,
    token: Addr,
    buyer: SigningKey,
    _node: Anvil,
}

fn passkey_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap()
}
fn sign(msg: &[u128]) -> Assertion {
    sign_for_test(&passkey_key(), "pay.example", "https://pay.example", 5, msg)
}

fn world() -> World {
    let node = anvil();
    let rpc = Rpc::new(&node.1);
    let (operator, buyer) = (key(11), key(12));
    for k in [&operator, &buyer, &key(66)] {
        rpc.call("anvil_setBalance", json!([address_of(k).to_string(), "0x56bc75e2d63100000"])).unwrap();
    }
    let built: serde_json::Value = serde_json::from_str(include_str!("../contracts/contracts.json")).unwrap();
    let code = |n: &str| hex::decode(built["contracts"][n]["bytecode"].as_str().unwrap()).unwrap();
    let w = Wallet::new(operator.clone(), LOCAL);
    let escrow = w.deploy(&rpc, &code("AuthCaptureEscrow")).unwrap();
    let args = [word_addr(escrow), word_addr(Addr([0xca; 20]))].concat();
    let collector = w.deploy(&rpc, &[code("ERC3009PaymentCollector"), args].concat()).unwrap();
    let token = w.deploy(&rpc, &code("TestUsd")).unwrap();
    w.transact(&rpc, token, &call_data("mint(address,uint256)", &[word_addr(address_of(&buyer)), word(10_000 * DOLLAR)])).unwrap();
    let esc = ChainEscrow::connect(&node.1, operator.clone(), Contracts { escrow, collector }).unwrap();
    let mut svc = Service::new(Config::default_for(address_of(&operator), FEES, token, DOLLAR, [9; 32]));
    let pk = Passkey { key: *passkey_key().verifying_key(), rp_id: "pay.example".into(), origins: vec!["https://pay.example".into()] };
    svc.add_buyer(address_of(&buyer), pk, None).unwrap();
    svc.add_merchant(SHOP, 0);
    World { esc, svc, token, buyer, _node: node }
}

impl World {
    fn now(&self) -> u64 {
        self.esc.rpc.now().unwrap()
    }
    fn bal(&self, a: Addr) -> u64 {
        self.esc.rpc.balance(self.token, a).unwrap()
    }
    fn buyer_addr(&self) -> Addr {
        address_of(&self.buyer)
    }
    /// Moves the chain's clock so the next blocks are at `t` or just after.
    fn go_to(&self, t: u64) {
        self.esc.rpc.call("evm_setNextBlockTimestamp", json!([t])).unwrap();
        self.esc.rpc.call("evm_mine", json!([])).unwrap();
    }
    fn sign_terms(&self, by: &SigningKey, i: &PaymentInfo) -> [u8; 65] {
        sign_digest(by, &self.esc.contracts.buyer_digest(&self.esc.rpc, LOCAL, i).unwrap())
    }
    /// Checkout quotes, the buyer's wallet signs, the service puts it in escrow and decides.
    fn buy(&mut self, amount: u64) -> (u64, PaymentInfo, PaymentId) {
        let now = self.now();
        let info = self.svc.quote(self.buyer_addr(), SHOP, amount, now).unwrap();
        let sig = self.sign_terms(&self.buyer, &info);
        let id = self.esc.authorize(&info, amount, &sig).unwrap();
        (self.svc.open(&mut self.esc, id, now).unwrap(), info, id)
    }
}

#[test]
fn hold_then_release_then_instant_with_exact_fees() {
    let mut w = world();
    let (o, info, id) = w.buy(50 * DOLLAR);
    // Our payment id is the contract's own.
    let hash = w.esc.rpc.read(w.esc.contracts.escrow, &{
        let mut d = call_data("getHash((address,address,address,address,uint120,uint48,uint48,uint48,uint16,uint16,address,uint256))", &[]);
        d.extend(&w.esc.contracts.reclaim_call(&info)[4..]);
        d
    });
    assert_eq!(hash.unwrap(), id);
    assert!(matches!(w.svc.order(o).unwrap().status, Status::Held { reason: HoldReason::FirstOrder, .. }));
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP)), (9_950 * DOLLAR, 0));
    w.go_to(w.now() + 7 * DAY + 60);
    let now = w.now();
    assert_eq!(w.svc.tick(&mut w.esc, now), vec![o]);
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (49_800_000, 200_000));
    // The shop is familiar now: the next order is paid at once.
    let (o2, _, _) = w.buy(10 * DOLLAR);
    assert_eq!(w.svc.order(o2).unwrap().status, Status::Released);
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (59_760_000, 240_000));
}

#[test]
fn cancel_returns_everything_and_delivery_releases_early() {
    let mut w = world();
    let (a, _, _) = w.buy(50 * DOLLAR);
    let (b, _, _) = w.buy(30 * DOLLAR);
    let now = w.now();
    let m = w.svc.order(a).unwrap().cancel_message();
    w.svc.cancel(&mut w.esc, a, Canceller::Buyer, &sign(&m), now).unwrap();
    assert_eq!(w.svc.order(a).unwrap().status, Status::Cancelled(CancelReason::Buyer));
    let m = w.svc.order(b).unwrap().release_message();
    w.svc.release_early(&mut w.esc, b, &sign(&m), now).unwrap();
    assert_eq!((w.bal(w.buyer_addr()), w.bal(SHOP), w.bal(FEES)), (9_970 * DOLLAR, 29_880_000, 120_000));
}

#[test]
fn if_we_disappear_the_buyer_takes_the_money_back_alone() {
    let mut w = world();
    let (o, info, _) = w.buy(50 * DOLLAR);
    let buyer = Wallet::new(w.buyer.clone(), LOCAL);
    let call = w.esc.contracts.reclaim_call(&info);
    assert_eq!(buyer.transact(&w.esc.rpc, w.esc.contracts.escrow, &call), Err(EscrowError::NotExpired));
    w.go_to(info.authorization_expiry);
    buyer.transact(&w.esc.rpc, w.esc.contracts.escrow, &call).unwrap();
    assert_eq!(w.bal(w.buyer_addr()), 10_000 * DOLLAR);
    let now = w.now();
    w.svc.tick(&mut w.esc, now);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Cancelled(CancelReason::Reclaimed));
}

#[test]
fn attacks_on_the_real_contract_fail() {
    let mut w = world();
    let (op, thief) = (w.esc.wallet.address, key(66));
    let (_, info, id) = w.buy(50 * DOLLAR);
    let amount = 50 * DOLLAR;
    // A stranger with their own key: capture, void and reclaim.
    let mut stranger = ChainEscrow::connect(&w._node.1, thief.clone(), w.esc.contracts).unwrap();
    assert_eq!(stranger.authorize(&info, amount, &[0; 65]), Err(EscrowError::NotOperator));
    assert_eq!(stranger.capture(address_of(&thief), id, amount, 0, 0), Err(EscrowError::NotOperator));
    assert_eq!(stranger.void(address_of(&thief), id), Err(EscrowError::NotOperator));
    let call = w.esc.contracts.reclaim_call(&info);
    assert_eq!(stranger.wallet.transact(&w.esc.rpc, w.esc.contracts.escrow, &call), Err(EscrowError::NotOperator));
    // The operator key itself, if stolen: too much, or too high a fee.
    assert_eq!(w.esc.capture(op, id, amount + 1, 0, 0), Err(EscrowError::OverCapturable));
    assert_eq!(w.esc.capture(op, id, amount, fee_of(amount, 50) + 1, 0), Err(EscrowError::FeeTooHigh));
    // The same signed payment again.
    let sig = w.sign_terms(&w.buyer, &info);
    assert_eq!(w.esc.authorize(&info, amount, &sig), Err(EscrowError::AlreadyExists));
    // Terms changed after the buyer signed: receiver, fee address, fee cap, amount, operator's clock.
    let fresh = PaymentInfo { salt: [5; 32], ..info.clone() };
    let sig = w.sign_terms(&w.buyer, &fresh);
    for bad in [
        PaymentInfo { receiver: address_of(&thief), ..fresh.clone() },
        PaymentInfo { fee_receiver: address_of(&thief), ..fresh.clone() },
        PaymentInfo { max_fee_bps: 10_000, ..fresh.clone() },
        PaymentInfo { max_amount: 2 * amount, ..fresh.clone() },
        PaymentInfo { authorization_expiry: fresh.authorization_expiry + DAY, refund_expiry: fresh.refund_expiry + DAY, ..fresh.clone() },
    ] {
        assert_eq!(w.esc.authorize(&bad, amount, &sig), Err(EscrowError::Rejected), "{bad:?}");
    }
    // Someone else's signature.
    let forged = w.sign_terms(&thief, &fresh);
    assert_eq!(w.esc.authorize(&fresh, amount, &forged), Err(EscrowError::Rejected));
    // The untouched terms still work: the refusals above were about the changes.
    let id2 = w.esc.authorize(&fresh, amount, &sig).unwrap();
    // Refund, then try to pay the shop; pay the shop, then try again.
    w.esc.void(op, id2).unwrap();
    assert_eq!(w.esc.capture(op, id2, amount, 0, 0), Err(EscrowError::OverCapturable));
    w.esc.capture(op, id, amount, 0, 0).unwrap();
    assert_eq!(w.esc.capture(op, id, amount, 0, 0), Err(EscrowError::OverCapturable));
    assert_eq!(w.esc.void(op, id), Err(EscrowError::NothingHeld));
    // Too late.
    let (_, late, id3) = w.buy(amount);
    w.go_to(late.authorization_expiry);
    assert_eq!(w.esc.capture(op, id3, amount, 0, 0), Err(EscrowError::Expired));
    assert_eq!(w.bal(address_of(&thief)), 0);
}

#[test]
fn a_payment_confirmed_late_is_paid_once_and_recorded_right() {
    let mut w = world();
    let (o, _, _) = w.buy(50 * DOLLAR);
    w.go_to(w.now() + 7 * DAY + 60);
    let now = w.now();
    // Blocks stop: our transaction is sent but nobody confirms it in time.
    w.esc.rpc.call("evm_setAutomine", json!([false])).unwrap();
    w.esc.wallet.wait = Duration::from_millis(300);
    w.svc.tick(&mut w.esc, now);
    assert!(matches!(w.svc.order(o).unwrap().status, Status::Held { .. }), "no answer isn't a release");
    w.svc.tick(&mut w.esc, now); // retried while the first is still waiting
    w.esc.rpc.call("evm_mine", json!([])).unwrap();
    w.esc.rpc.call("evm_setAutomine", json!([true])).unwrap();
    w.svc.tick(&mut w.esc, now);
    assert_eq!(w.svc.order(o).unwrap().status, Status::Released);
    assert_eq!((w.bal(SHOP), w.bal(FEES)), (49_800_000, 200_000), "paid exactly once");
}

#[test]
fn real_money_networks_are_refused() {
    let node = anvil();
    Rpc::new(&node.1).call("anvil_setChainId", json!([8453])).unwrap(); // Base mainnet
    let e = ChainEscrow::connect(&node.1, key(11), Contracts::V1_1).err().unwrap();
    assert!(e.contains("not a test network"), "{e}");
}

/// The simulation used by the other tests is only worth something if it behaves like the
/// contract. Run the same random steps on both and compare every answer and every balance.
#[test]
fn the_model_and_the_real_contract_agree() {
    let mut w = world();
    let (op, buyer) = (w.esc.wallet.address, w.buyer_addr());
    let mut model = ModelEscrow::new();
    model.mint(buyer, 10_000 * DOLLAR);
    let mut r = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = move |n: u64| {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r % n
    };
    let mut live: Vec<(PaymentInfo, PaymentId, PaymentId)> = Vec::new();
    let buyer_wallet = Wallet::new(w.buyer.clone(), LOCAL);
    let (mut agreed_ok, mut agreed_no) = (0, 0);
    for step in 0..400u64 {
        let kind = if live.is_empty() { 0 } else { below(10) };
        let (real, sim) = if kind < 3 {
            let now = w.now();
            let (auth, min) = (now + 100 + below(3_000), below(30) as u16);
            let mut salt = [0; 32];
            salt[..8].copy_from_slice(&step.to_be_bytes());
            let max = 1 + below(20 * DOLLAR);
            let info = PaymentInfo { operator: op, payer: buyer, receiver: SHOP, token: w.token, max_amount: max, pre_approval_expiry: now + 100, authorization_expiry: auth, refund_expiry: auth, min_fee_bps: min, max_fee_bps: min + below(60) as u16, fee_receiver: FEES, salt };
            let amount = match below(6) { 0 => 0, 1 => max + 1, _ => 1 + below(max) };
            let sig = w.sign_terms(&w.buyer, &info);
            let (a, b) = (w.esc.authorize(&info, amount, &sig), model.pay(buyer, &info, amount));
            if let (Ok(x), Ok(y)) = (a, b) {
                live.push((info, x, y));
            }
            (a.map(|_| ()), b.map(|_| ()))
        } else {
            let (info, x, y) = live[below(live.len() as u64) as usize].clone();
            let held = model.payment(y).unwrap().unwrap().held;
            let amount = match below(5) { 0 => held + 1, 1 => 0, 2 => held, _ => below(held + 1) };
            let fee = fee_of(amount, info.min_fee_bps) + below(3) * (fee_of(amount, info.max_fee_bps) - fee_of(amount, info.min_fee_bps) + below(2)) / 2;
            let fee = if below(6) == 0 { fee_of(amount, info.min_fee_bps).saturating_sub(1) } else { fee };
            // Stay clear of the expiry second itself: the contract uses the next block's time.
            let (t, exp) = (w.now(), info.authorization_expiry);
            if t < exp && exp <= t + 5 {
                w.go_to(exp + 1);
            }
            let now = w.now();
            match kind {
                3..=6 => (w.esc.capture(op, x, amount, fee, now), model.capture(op, y, amount, fee, now)),
                7 => (w.esc.void(op, x), model.void(op, y)),
                8 => (buyer_wallet.transact(&w.esc.rpc, w.esc.contracts.escrow, &w.esc.contracts.reclaim_call(&info)), model.reclaim(buyer, y, now)),
                _ => {
                    w.go_to(now + 1 + below(600));
                    (Ok(()), Ok(()))
                }
            }
        };
        assert_eq!(real, sim, "step {step}, kind {kind}");
        if real.is_ok() { agreed_ok += 1 } else { agreed_no += 1 }
        for a in [buyer, SHOP, FEES] {
            assert_eq!(w.bal(a), model.balance(a), "balance of {a} after step {step}, kind {kind}");
        }
    }
    println!("model and contract agreed on 400 steps: {agreed_ok} accepted, {agreed_no} refused");
    assert!(agreed_ok > 100 && agreed_no > 50);
}
