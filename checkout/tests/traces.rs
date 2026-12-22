//! Replays the traces exported by the proved Lean machine (`Conformance.lean`) as real purchases,
//! through the release service, on the model escrow and on Coinbase's contract. After every step
//! that reaches the escrow, the money must be exactly where the Lean state says.
//!
//! What a Lean event becomes here:
//! - `submit`: the buyer's wallet signs the terms, the money goes into escrow, the service holds it;
//! - `cancel`: a passkey-signed cancel through the service, which refunds the buyer;
//! - `settle`: a passkey-signed release through the service, which pays the shop;
//! - `open`: a new buyer and shop. Freezes, advice and the clock only affect what Lean accepts.
//!
//! Lean decides *when* a payment may settle; its hold lengths differ from the checkout's, so those
//! aren't compared (`tests/rules.rs` checks the checkout's own). Fees are 0, as in Lean.
//!
//! Default: the 12 traces in `service/tests/vectors-small.jsonl`. All 300, as CI runs them:
//! `lake env lean --run Conformance.lean 300 200 vectors.jsonl`, then set `ZV_VECTORS` to the file.
mod common;
use checkout::chain::*;
use checkout::escrow::{Escrow, EscrowError, ModelEscrow, PaymentId, PaymentInfo};
use checkout::*;
use common::*;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zeptoverse::webauthn::{sign_for_test, Assertion, Passkey};

const YEAR: u64 = 365 * 86_400;
const RP: &str = "pay.example";
const ORIGIN: &str = "https://pay.example";

/// What the replay needs besides the service's own view of an escrow.
trait Backend: Escrow {
    fn mint(&mut self, to: Addr, amount: u64);
    fn bal(&self, a: Addr) -> u64;
    fn time(&self) -> u64;
    /// Puts a payment in escrow with `signer`'s signature over the terms.
    fn pay_in(&mut self, signer: &SigningKey, info: &PaymentInfo) -> Result<PaymentId, EscrowError>;
}

impl Backend for ModelEscrow {
    fn mint(&mut self, to: Addr, amount: u64) {
        ModelEscrow::mint(self, to, amount)
    }
    fn bal(&self, a: Addr) -> u64 {
        self.balance(a)
    }
    fn time(&self) -> u64 {
        1_000_000
    }
    fn pay_in(&mut self, signer: &SigningKey, info: &PaymentInfo) -> Result<PaymentId, EscrowError> {
        self.pay(address_of(signer), info, info.max_amount)
    }
}

struct OnChain {
    esc: ChainEscrow,
    token: Addr,
    _node: Anvil,
}
impl Escrow for OnChain {
    fn remember(&mut self, info: &escrow::PaymentInfo) -> PaymentId {
        self.esc.remember(info)
    }
    fn payment(&self, id: PaymentId) -> Result<Option<escrow::PaymentState>, EscrowError> {
        self.esc.payment(id)
    }
    fn capture(&mut self, c: Addr, id: PaymentId, amount: u64, fee: u64, now: u64) -> Result<(), EscrowError> {
        self.esc.capture(c, id, amount, fee, now)
    }
    fn void(&mut self, c: Addr, id: PaymentId) -> Result<(), EscrowError> {
        self.esc.void(c, id)
    }
}
impl Backend for OnChain {
    fn mint(&mut self, to: Addr, amount: u64) {
        let call = call_data("mint(address,uint256)", &[word_addr(to), word(amount)]);
        self.esc.wallet.transact(&self.esc.rpc, self.token, &call).unwrap();
    }
    fn bal(&self, a: Addr) -> u64 {
        self.esc.rpc.balance(self.token, a).unwrap()
    }
    fn time(&self) -> u64 {
        self.esc.rpc.now().unwrap()
    }
    fn pay_in(&mut self, signer: &SigningKey, info: &PaymentInfo) -> Result<PaymentId, EscrowError> {
        let digest = self.esc.contracts.buyer_digest(&self.esc.rpc, LOCAL, info).unwrap();
        self.esc.authorize(info, info.max_amount, &sign_digest(signer, &digest))
    }
}

fn operator() -> SigningKey {
    SigningKey::from_slice(&[11; 32]).unwrap()
}

fn on_chain() -> OnChain {
    let node = anvil();
    let rpc = Rpc::new(&node.1);
    let op = operator();
    rpc.call("anvil_setBalance", json!([address_of(&op).to_string(), "0x56bc75e2d631000000"])).unwrap();
    let (contracts, token) = deploy(&rpc, &Wallet::new(op.clone(), LOCAL));
    OnChain { esc: ChainEscrow::connect(&node.1, op, contracts).unwrap(), token, _node: node }
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}
fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}

#[derive(Default, Debug, Clone, Copy, PartialEq)]
struct Count {
    storms: u64,
    steps: u64,
    paid_in: u64,
    released: u64,
    refunded: u64,
    /// Refused by Lean, tried here anyway, and refused here too.
    forged_payments: u64,
    overdrafts: u64,
    bad_cancels: u64,
    early_settles: u64,
    unknown_accounts: u64,
    /// Not in the traces: every finished payment released and refunded a second time.
    second_tries: u64,
    /// Refused by a rule only Lean has (freeze, nonce, queue length, paying yourself): never sent.
    policy: u64,
}

/// One trace, on accounts of its own.
struct Storm<'a, B: Backend> {
    b: &'a mut B,
    svc: Service,
    seed: u64,
    who: BTreeMap<u64, Addr>,
    payments: Vec<PaymentId>,
    c: Count,
}

impl<'a, B: Backend> Storm<'a, B> {
    fn new(b: &'a mut B, token: Addr, seed: u64, genesis: &Value) -> Self {
        let mut salt = [7; 32];
        salt[..8].copy_from_slice(&seed.to_be_bytes());
        // Every order is held for a year, so nothing moves unless the trace says so.
        let cfg = Config { fee_bps: 0, first_order_hold: YEAR, large_hold: YEAR, large_over: 0, ..Config::default_for(address_of(&operator()), Addr::test(2), token, 1_000_000, salt) };
        let mut s = Storm { b, svc: Service::new(cfg), seed, who: BTreeMap::new(), payments: Vec::new(), c: Count { storms: 1, ..Count::default() } };
        for (k, bal) in list(&genesis["accounts"]).iter().zip(list(&genesis["bal"])) {
            let a = s.add(n(k));
            if n(bal) > 0 {
                s.b.mint(a, n(bal));
            }
        }
        s.check(genesis);
        s
    }

    fn secret(&self, k: u64) -> [u8; 32] {
        keccak(&[self.seed.to_be_bytes(), k.to_be_bytes()].concat())
    }
    fn wallet(&self, k: u64) -> SigningKey {
        SigningKey::from_slice(&self.secret(k)).unwrap()
    }
    fn passkey(&self, k: u64, msg: &[u128]) -> Assertion {
        sign_for_test(&p256::ecdsa::SigningKey::from_slice(&self.secret(k)).unwrap(), RP, ORIGIN, 5, msg)
    }
    fn add(&mut self, k: u64) -> Addr {
        let a = address_of(&self.wallet(k));
        let pk = p256::ecdsa::SigningKey::from_slice(&self.secret(k)).unwrap();
        self.svc.add_buyer(a, Passkey { key: *pk.verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }, None).unwrap();
        self.svc.add_merchant(a, 0).unwrap();
        self.who.insert(k, a);
        a
    }

    /// The money is where Lean says. In Lean a queued amount stays in the payer's balance until it
    /// settles; here it's in escrow.
    fn check(&self, s: &Value) {
        let queued = |k: u64| list(&s["queue"]).iter().filter(|e| n(&e[1]) == k).map(|e| n(&e[3])).sum::<u64>();
        assert_eq!(list(&s["accounts"]).len(), self.who.len());
        for (k, bal) in list(&s["accounts"]).iter().zip(list(&s["bal"])) {
            assert_eq!(self.b.bal(self.who[&n(k)]) + queued(n(k)), n(bal), "balance of {k}");
        }
        for e in list(&s["queue"]) {
            self.payment_is(n(&e[0]), n(&e[3]), 0);
            assert!(matches!(self.svc.order(n(&e[0])).unwrap().status, Status::Held { .. }));
        }
    }
    fn payment_is(&self, id: u64, held: u64, captured: u64) {
        let p = self.b.payment(self.payments[id as usize]).unwrap().unwrap();
        assert_eq!((p.held, p.captured), (held, captured), "payment {id}");
    }
    /// A finished payment can't be paid out or refunded again, even by the operator key.
    fn try_again(&mut self, id: u64, amount: u64) {
        let (op, p, now) = (address_of(&operator()), self.payments[id as usize], self.b.time());
        assert!(self.b.capture(op, p, amount, 0, now).is_err());
        assert_eq!(self.b.void(op, p), Err(EscrowError::NothingHeld));
        self.c.second_tries += 2;
    }

    fn step(&mut self, ev: &Value, old: &Value, new: &Value) {
        self.c.steps += 1;
        let id = || n(&ev["id"]);
        let queued = |i: u64| list(&old["queue"]).iter().find(|e| n(&e[0]) == i);
        let grew = |f: &str| list(&new[f]).len() > list(&old[f]).len();
        match ev["t"].as_str().unwrap() {
            "submit" => {
                let (payer, payee, amount, signer) = (n(&ev["payer"]), n(&ev["payee"]), n(&ev["amount"]), n(&ev["sig"][0]));
                let accepted = n(&new["nextId"]) > n(&old["nextId"]);
                let (Some(&from), Some(&to)) = (self.who.get(&payer), self.who.get(&payee)) else {
                    assert!(!accepted);
                    let a = |k| address_of(&self.wallet(k));
                    let r = self.svc.quote(a(payer), a(payee), amount, 1);
                    assert!(matches!(r, Err(Error::UnknownBuyer | Error::UnknownMerchant)));
                    self.c.unknown_accounts += 1;
                    return;
                };
                let (forged, over) = (signer != payer, amount > self.b.bal(from));
                if !accepted && !forged && !over {
                    self.c.policy += 1;
                    return;
                }
                let now = self.b.time();
                let info = self.svc.quote(from, to, amount, now).unwrap();
                let signer = self.wallet(signer);
                let paid = self.b.pay_in(&signer, &info);
                if accepted {
                    let p = paid.expect("Lean accepted this payment");
                    self.payments.push(p);
                    assert_eq!(self.svc.open(self.b, p, now).unwrap(), n(&old["nextId"]), "same order number as Lean");
                    self.c.paid_in += 1;
                } else {
                    assert!(paid.is_err(), "Lean refused this payment");
                    *(if forged { &mut self.c.forged_payments } else { &mut self.c.overdrafts }) += 1;
                }
            }
            "cancel" => {
                let accepted = grew("cancelled");
                let now = self.b.time();
                let Some(o) = self.svc.order(id()).cloned() else {
                    assert!(!accepted);
                    let any = self.passkey(n(&ev["sig"][0]), &[]);
                    assert_eq!(self.svc.cancel(self.b, id(), Canceller::Buyer, &any, now), Err(Error::UnknownOrder));
                    self.c.bad_cancels += 1;
                    return;
                };
                let sig = self.passkey(n(&ev["sig"][0]), &o.cancel_message());
                let r = self.svc.cancel(self.b, id(), Canceller::Buyer, &sig, now);
                if accepted {
                    r.unwrap();
                    assert_eq!(self.svc.order(id()).unwrap().status, Status::Cancelled(CancelReason::Buyer));
                    self.payment_is(id(), 0, 0);
                    self.try_again(id(), o.amount);
                    self.c.refunded += 1;
                } else {
                    assert!(matches!(r, Err(Error::BadPasskey | Error::NotHeld)), "{r:?}");
                    self.c.bad_cancels += 1;
                }
            }
            "settle" => {
                let now = self.b.time();
                if grew("settled") {
                    let payer = n(&queued(id()).unwrap()[1]);
                    let o = self.svc.order(id()).unwrap().clone();
                    let sig = self.passkey(payer, &o.release_message());
                    self.svc.release_early(self.b, id(), &sig, now).unwrap();
                    self.payment_is(id(), 0, o.amount);
                    self.try_again(id(), o.amount);
                    self.c.released += 1;
                } else {
                    assert!(self.svc.tick(self.b, now).is_empty(), "released something Lean didn't");
                    self.c.early_settles += 1;
                }
            }
            "open" if grew("accounts") => {
                self.add(id());
            }
            _ => return,
        }
        self.check(new);
    }

    fn finish(self, last: &Value) -> Count {
        for e in list(&last["settled"]) {
            self.payment_is(n(&e[0][0]), 0, n(&e[0][3]));
        }
        for id in list(&last["cancelled"]) {
            self.payment_is(n(id), 0, 0);
        }
        let finished = list(&last["settled"]).len() + list(&last["cancelled"]).len() + list(&last["queue"]).len();
        assert_eq!(finished, self.payments.len(), "every payment accounted for");
        verify_receipts(self.svc.receipts()).unwrap();
        self.c
    }
}

/// The traces, split into storms. The header line carries the starting state.
fn traces() -> (Value, Vec<Vec<Value>>) {
    let path = std::env::var("ZV_VECTORS").unwrap_or_else(|_| "../service/tests/vectors-small.jsonl".into());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut lines = text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap());
    let genesis = lines.next().unwrap()["genesis"].take();
    let mut storms = Vec::new();
    for v in lines {
        if v.get("storm").is_some() {
            storms.push(Vec::new());
        } else {
            storms.last_mut().unwrap().push(v);
        }
    }
    (genesis, storms)
}

fn replay<B: Backend>(name: &str, make: impl Fn() -> (B, Addr) + Sync) -> Count {
    let (genesis, storms) = traces();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(1, |x| x.get()).min(storms.len());
    let counts: Vec<Count> = std::thread::scope(|s| {
        let run = || {
            let (mut b, token) = make();
            let mut done = Vec::new();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(events) = storms.get(i) else { return done };
                let mut storm = Storm::new(&mut b, token, i as u64, &genesis);
                let mut old = &genesis;
                for v in events {
                    storm.step(&v["event"], old, &v["state"]);
                    old = &v["state"];
                }
                done.push(storm.finish(old));
            }
        };
        let hs: Vec<_> = (0..workers).map(|_| s.spawn(run)).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let mut t = Count::default();
    for c in counts {
        t.storms += c.storms;
        t.steps += c.steps;
        t.paid_in += c.paid_in;
        t.released += c.released;
        t.refunded += c.refunded;
        t.forged_payments += c.forged_payments;
        t.overdrafts += c.overdrafts;
        t.bad_cancels += c.bad_cancels;
        t.early_settles += c.early_settles;
        t.unknown_accounts += c.unknown_accounts;
        t.second_tries += c.second_tries;
        t.policy += c.policy;
    }
    println!("Lean traces on {name}: {t:?}");
    assert_eq!(t.storms as usize, storms.len());
    assert_eq!(t.steps as usize, storms.iter().map(Vec::len).sum::<usize>());
    assert!(t.released > 0 && t.refunded > 0 && t.forged_payments > 0 && t.overdrafts > 0 && t.bad_cancels > 0 && t.early_settles > 0);
    t
}

#[test]
fn every_lean_trace_passes_on_the_escrow_and_the_model() {
    let model = replay("the model", || (ModelEscrow::new(), Addr::test(9)));
    let real = replay("Coinbase's contract", || {
        let c = on_chain();
        let token = c.token;
        (c, token)
    });
    assert_eq!(model, real);
}
