//! A walk-through in plain words: `cargo run --release --example demo`.
use payguard::*;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const RP: &str = "payguard.example";
const ORIGIN: &str = "https://payguard.example";

fn owner_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap()
}
fn acct(n: &str) -> BankAccount {
    BankAccount { routing: "021000021".into(), number: n.into() }
}
fn rec(id: u64, name: &str, n: &str) -> SupplierRecord {
    SupplierRecord { id, name: name.into(), account: acct(n) }
}
fn say(g: &Guard, p: u64, what: &str) {
    let pay = g.payment(p).unwrap();
    let status = match pay.status {
        Status::Released => "PAID".to_string(),
        Status::Held { deadline } => format!("HELD until hour {deadline}, waiting for the owner"),
        Status::Cancelled(r) => format!("CANCELLED ({r:?})"),
    };
    println!("  ${:>7} {what}: {status}", pay.amount);
}

fn main() {
    let owner = Passkey { key: *owner_key().verifying_key(), rp_id: RP.into(), origins: vec![ORIGIN.into()] };
    let mut g = Guard::new(vec![owner], 48); // 48 hours to answer

    println!("1. Connect to the accounting system. Acme and Northwind were paid before.");
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "33334444")], 0);
    for id in [1, 2] {
        let m = g.known_good_message(id).unwrap();
        g.mark_known_good(id, 0, &sign_for_test(&owner_key(), RP, ORIGIN, 5, &m)).unwrap();
    }
    let p = g.submit(1, 48_200, 1).unwrap();
    say(&g, p, "to Acme, usual account");

    println!("2. An email says \"Acme's bank details have changed\". Someone updates the record.");
    g.sync(&[rec(1, "Acme Supplies Ltd", "99998888"), rec(2, "Northwind Traders", "33334444")], 2);
    let p = g.submit(1, 48_200, 3).unwrap();
    say(&g, p, "to Acme, NEW account");
    let q = g.submit(2, 900, 3).unwrap();
    say(&g, q, "to Northwind, unchanged");

    println!("3. The owner phones Acme on the number they already had: Acme changed nothing. They refuse with Face ID.");
    let msg = g.payment(p).unwrap().refusal_message();
    g.refuse(p, 0, &sign_for_test(&owner_key(), RP, ORIGIN, 5, &msg), 4).unwrap();
    say(&g, p, "to Acme, NEW account");
    println!("   The scammer's account is now flagged for every supplier.");

    println!("4. A new supplier appears: \"Acrne Supplies Limited\" (rn, not m).");
    g.sync(&[rec(1, "Acme Supplies Ltd", "11112222"), rec(2, "Northwind Traders", "33334444"), rec(3, "Acrne Supplies Limited", "12345678")], 5);
    let r = g.submit(3, 15_000, 6).unwrap();
    println!("   Hold reasons: {:?}", g.payment(r).unwrap().reasons);
    say(&g, r, "to the look-alike");
    g.tick(6 + 48 + 1);
    say(&g, r, "to the look-alike, after 48 hours with no answer");

    println!("5. Every step above is in a hash-chained receipt log: {} entries, check = {:?}.", g.receipts().len(), verify_receipts(g.receipts()));
}
