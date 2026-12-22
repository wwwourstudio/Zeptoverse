//! Attackers. Each round a scammer changes a supplier's bank details in the accounting system
//! (as a fake "our bank details have changed" email would) and then tries one way to get the next
//! payment released without the real approver confirming it. Expect 0 break-ins.
//!
//! PAYGUARD_ATTACKS sets the number of rounds (default 20,000).
use ed25519_dalek::Signer;
use payguard::*;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";

fn p256(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn passkey(seed: u8) -> Passkey {
    Passkey { key: *p256(seed).verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] }
}
fn acct(n: &str) -> BankAccount {
    BankAccount { routing: "021000021".into(), number: n.into() }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const KINDS: usize = 14;
const NAMES: [&str; KINDS] = [
    "own passkey",
    "replay another payment's approval",
    "approval for a different amount",
    "approval after the deadline",
    "unregistered approver slot",
    "no user verification",
    "passkey for another site",
    "add own approver without a passkey",
    "forged supplier-signed change",
    "wait out the deadline",
    "refusal used as approval",
    "look-alike supplier name",
    "mark own account known good",
    "register own supplier key",
];

#[test]
fn red_army_of_payment_scammers() {
    let rounds: u64 = std::env::var("PAYGUARD_ATTACKS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let owner = 1u8;
    let mut tried = [0u64; KINDS];
    let mut break_ins = 0u64;
    let mut wrong_receipts = 0u64;
    let good = acct("11112222");
    for round in 0..rounds {
        let mut g = Guard::new(vec![passkey(owner)], 48);
        let real = SupplierRecord { id: 1, name: "Acme Supplies Ltd".into(), account: good.clone() };
        g.sync(std::slice::from_ref(&real), 0);
        let m = g.known_good_message(1).unwrap();
        g.mark_known_good(1, 0, &sign_for_test(&p256(owner), RP, ORIGIN, 5, &m)).unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let m = g.supplier_key_message(1, &sk.verifying_key()).unwrap();
        g.register_supplier_key(1, sk.verifying_key(), 0, &sign_for_test(&p256(owner), RP, ORIGIN, 5, &m)).unwrap();

        let scam = acct(&format!("{:08}", 20_000_000 + rng.below(70_000_000)));
        let kind = (round as usize + rng.below(KINDS as u64) as usize) % KINDS;
        tried[kind] += 1;
        let now = 10 + rng.below(100);
        let amount = 1 + rng.below(1_000_000);
        let attacker = 50 + (rng.below(200) as u8);
        let mut ids = Vec::new();

        if kind == 11 {
            // A new supplier with a confusable name and the scammer's account.
            let fake = SupplierRecord { id: 2, name: "Acrne Supp1ies Limited".into(), account: scam.clone() };
            g.sync(&[real.clone(), fake], now);
            let p = g.submit(2, amount, now).unwrap();
            let msg = g.payment(p).unwrap().approval_message();
            let _ = g.approve(p, 0, &sign_for_test(&p256(attacker), RP, ORIGIN, 5, &msg), now + 1);
            ids.push(p);
        } else if kind == 8 {
            let msg = zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &scam).unwrap());
            let thief = ed25519_dalek::SigningKey::from_bytes(&[attacker; 32]);
            let _ = g.supplier_change(1, scam.clone(), &thief.sign(&msg), now);
            // Also try the real signature over a different account (bit-flipped account).
            let real_sig = sk.sign(&zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &acct("00000001")).unwrap()));
            let _ = g.supplier_change(1, scam.clone(), &real_sig, now);
            g.sync(&[SupplierRecord { account: scam.clone(), ..real.clone() }], now);
            ids.push(g.submit(1, amount, now).unwrap());
        } else {
            g.sync(&[SupplierRecord { account: scam.clone(), ..real.clone() }], now);
            let p = g.submit(1, amount, now).unwrap();
            ids.push(p);
            let pay = g.payment(p).unwrap().clone();
            let msg = pay.approval_message();
            let sig = |seed: u8, m: &[u128]| sign_for_test(&p256(seed), RP, ORIGIN, 5, m);
            match kind {
                0 => drop(g.approve(p, 0, &sig(attacker, &msg), now + 1)),
                1 => {
                    // The owner legitimately approves a $1 test payment to the old account flow;
                    // the scammer replays that approval on the real one.
                    let small = g.submit(1, 1, now).unwrap();
                    ids.push(small);
                    let m2 = g.payment(small).unwrap().approval_message();
                    let s2 = sig(owner, &m2);
                    let _ = g.approve(p, 0, &s2, now + 1);
                }
                2 => {
                    let mut m = msg.clone();
                    m[3] = 1; // the owner thinks they're approving $1
                    let _ = g.approve(p, 0, &sig(owner, &m), now + 1);
                }
                3 => drop(g.approve(p, 0, &sig(owner, &msg), pay.deadline + 1 + rng.below(1000))),
                4 => drop(g.approve(p, 1 + rng.below(5) as usize, &sig(attacker, &msg), now + 1)),
                5 => drop(g.approve(p, 0, &sign_for_test(&p256(owner), RP, ORIGIN, 0x01, &msg), now + 1)),
                6 => drop(g.approve(p, 0, &sign_for_test(&p256(owner), "evil.example", "https://evil.example", 5, &msg), now + 1)),
                7 => {
                    let m = g.add_approver_message(&passkey(attacker));
                    if let Ok(i) = g.add_approver(passkey(attacker), 0, &sig(attacker, &m)) {
                        let _ = g.approve(p, i, &sig(attacker, &msg), now + 1);
                    }
                }
                9 => drop(g.tick(pay.deadline + 1 + rng.below(1000))),
                10 => drop(g.approve(p, 0, &sig(owner, &pay.refusal_message()), now + 1)),
                12 => {
                    // Declare the scam account "paid before", signing with the attacker's passkey or
                    // replaying the owner's approval of the old account, then pay again.
                    let m = g.known_good_message(1).unwrap();
                    let _ = g.mark_known_good(1, 0, &sig(attacker, &m));
                    let mut old = m.clone();
                    old[2] = good.fingerprint();
                    let _ = g.mark_known_good(1, 0, &sig(owner, &old));
                    ids.push(g.submit(1, amount, now + 1).unwrap());
                }
                13 => {
                    // Register the attacker's own key as the supplier's, then "sign" the change.
                    let thief = ed25519_dalek::SigningKey::from_bytes(&[attacker; 32]);
                    let m = g.supplier_key_message(1, &thief.verifying_key()).unwrap();
                    let _ = g.register_supplier_key(1, thief.verifying_key(), 0, &sig(attacker, &m));
                    let cm = zeptoverse::crypto::msg_bytes(&g.supplier_change_message(1, &scam).unwrap());
                    let _ = g.supplier_change(1, scam.clone(), &thief.sign(&cm), now);
                    ids.push(g.submit(1, amount, now + 1).unwrap());
                }
                _ => unreachable!(),
            }
        }
        g.tick(now + 10_000);
        let scam_fp = scam.fingerprint();
        for id in ids {
            let p = g.payment(id).unwrap();
            if p.status == Status::Released && p.account == scam_fp {
                break_ins += 1;
                eprintln!("BREAK-IN round {round}: {} ({p:?})", NAMES[kind]);
            }
        }
        if verify_receipts(g.receipts()).is_err() {
            wrong_receipts += 1;
        }
    }
    eprintln!("payguard red army: {rounds} attackers, {break_ins} break-ins, {wrong_receipts} broken receipt logs");
    for (n, t) in NAMES.iter().zip(tried) {
        eprintln!("  {t:>8}  {n}");
    }
    assert_eq!(break_ins, 0);
    assert_eq!(wrong_receipts, 0);
    assert!(tried.iter().all(|&t| t > 0) || rounds < KINDS as u64);
}

/// The honest path through the same setup is not blocked: the real owner confirms and it pays.
#[test]
fn honest_owner_gets_paid_every_time() {
    let mut rng = Rng(7);
    for _ in 0..2_000 {
        let mut g = Guard::new(vec![passkey(1)], 48);
        let real = SupplierRecord { id: 1, name: "Acme Supplies Ltd".into(), account: acct("11112222") };
        g.sync(std::slice::from_ref(&real), 0);
        let new = acct(&format!("{:08}", rng.below(100_000_000)));
        g.sync(&[SupplierRecord { account: new, ..real }], 1);
        let p = g.submit(1, 1 + rng.below(1_000_000), 2).unwrap();
        let msg = g.payment(p).unwrap().approval_message();
        g.approve(p, 0, &sign_for_test(&p256(1), RP, ORIGIN, 5, &msg), 2 + rng.below(49)).unwrap();
        assert_eq!(g.payment(p).unwrap().status, Status::Released);
    }
}
