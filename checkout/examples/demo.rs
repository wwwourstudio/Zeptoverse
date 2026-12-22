//! A walkthrough in plain words: `cargo run --release --example demo`. Test money, a model escrow.
use checkout::escrow::ModelEscrow;
use checkout::*;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const DAY: u64 = 86_400;
const BUYER: Addr = Addr::test(10);
const SHOP: Addr = Addr::test(20);
const FAKE: Addr = Addr::test(30);
const FEES: Addr = Addr::test(2);

fn main() {
    let key = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
    let (rp, origin) = ("pay.example", "https://pay.example");
    let passkey = Passkey { key: *key.verifying_key(), rp_id: rp.into(), origins: vec![origin.into()] };
    let mut svc = Service::new(Config::default_for(Addr::test(1), FEES, Addr::test(3), 100, [7; 32]));
    svc.add_buyer(BUYER, passkey, None).unwrap();
    svc.add_merchant(SHOP, 0).unwrap();
    svc.add_merchant(FAKE, 0).unwrap();
    let mut esc = ModelEscrow::new();
    esc.mint(BUYER, 100_000);
    let buy = |svc: &mut Service, esc: &mut ModelEscrow, shop, cents, now| {
        let terms = svc.quote(BUYER, shop, cents, now).unwrap();
        let paid = esc.pay(BUYER, &terms, cents).unwrap();
        svc.open(esc, paid, now).unwrap()
    };

    println!("1. First order from a new shop, $50: the money waits in escrow.");
    let a = buy(&mut svc, &mut esc, SHOP, 5_000, 0);
    println!("   It arrives. The buyer confirms with a passkey and the shop is paid.");
    let m = svc.order(a).unwrap().release_message();
    svc.release_early(&mut esc, a, &sign_for_test(&key, rp, origin, 5, &m), 2 * DAY).unwrap();

    println!("2. Second order from the same shop, $30: paid at once.");
    let b = buy(&mut svc, &mut esc, SHOP, 3_000, 3 * DAY);
    assert_eq!(svc.order(b).unwrap().status, Status::Released);

    println!("3. A fake shop asks $400. The buyer cancels and gets all of it back.");
    let c = buy(&mut svc, &mut esc, FAKE, 40_000, 4 * DAY);
    let m = svc.order(c).unwrap().cancel_message();
    svc.cancel(&mut esc, c, Canceller::Buyer, &sign_for_test(&key, rp, origin, 5, &m), 4 * DAY + 60).unwrap();

    for (who, addr) in [("Buyer", BUYER), ("Shop", SHOP), ("Fake shop", FAKE), ("Our fee", FEES)] {
        println!("   {who}: ${:.2}", esc.balance(addr) as f64 / 100.0);
    }
    println!("\nReceipts:");
    svc.receipts().iter().for_each(|r| println!("   {} {}", &r.hash[..8], r.event));
    verify_receipts(svc.receipts()).unwrap();
}
